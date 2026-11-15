use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{CString, c_char},
    ptr, slice, str,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use fcp_abi as abi;
use parking_lot::Mutex;

#[allow(non_camel_case_types)]
pub type fcp_ffi_handle = u64;

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug)]
#[repr(i32)]
#[allow(clippy::exhaustive_enums)]
pub enum fcp_ffi_state {
    Unknown = -1,
    Stopped = 0,
    Running = 1,
    Failed = 2,
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug)]
#[repr(i32)]
#[allow(clippy::exhaustive_enums)]
pub enum fcp_ffi_status {
    Ok = 0,
    InvalidArgument = 1,
    InvalidHandle = 2,
    TransportError = 3,
    InternalError = 4,
}

static TRANSPORTS: OnceLock<Mutex<HashMap<fcp_ffi_handle, Arc<abi::Transport>>>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn fail(error: &abi::Error) -> fcp_ffi_status {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(error.message.as_str()).ok();
    });
    match error.status {
        abi::STATUS_INVALID_ARGUMENT => fcp_ffi_status::InvalidArgument,
        abi::STATUS_INVALID_HANDLE => fcp_ffi_status::InvalidHandle,
        abi::STATUS_TRANSPORT_ERROR => fcp_ffi_status::TransportError,
        _ => fcp_ffi_status::InternalError,
    }
}

fn finish<T>(result: abi::Result<T>, commit: impl FnOnce(T)) -> fcp_ffi_status {
    match result {
        Ok(value) => {
            commit(value);
            fcp_ffi_status::Ok
        }
        Err(error) => fail(&error),
    }
}

#[unsafe(no_mangle)]
pub const extern "C" fn fcp_ffi_abi_version() -> u32 {
    abi::ABI_VERSION
}

#[unsafe(no_mangle)]
pub const extern "C" fn fcp_ffi_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn fcp_ffi_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| {
        slot.borrow()
            .as_ref()
            .map_or(ptr::null(), |error| error.as_ptr())
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn fcp_ffi_start(
    config_json: *const u8,
    config_json_len: usize,
    out_handle: *mut fcp_ffi_handle,
) -> fcp_ffi_status {
    if out_handle.is_null() {
        return fail(&abi::Error::new(
            abi::STATUS_INVALID_ARGUMENT,
            "out_handle pointer is null",
        ));
    }
    unsafe { out_handle.write(0) };
    if config_json.is_null() {
        return fail(&abi::Error::new(
            abi::STATUS_INVALID_ARGUMENT,
            "config JSON pointer is null",
        ));
    }
    if !(1..=(16 * 1024 * 1024)).contains(&config_json_len) {
        return fail(&abi::Error::new(
            abi::STATUS_INVALID_ARGUMENT,
            "config JSON length must be between 1 byte and 16 MiB",
        ));
    }
    let config_json =
        match str::from_utf8(unsafe { slice::from_raw_parts(config_json, config_json_len) }) {
            Ok(config_json) => config_json,
            Err(error) => {
                return fail(&abi::Error::new(
                    abi::STATUS_INVALID_ARGUMENT,
                    format!("config JSON is not valid UTF-8: {error}"),
                ));
            }
        };
    finish(
        abi::Transport::from_config_json(config_json).and_then(|transport| {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            if id == 0 {
                return Err(abi::Error::new(
                    abi::STATUS_INTERNAL_ERROR,
                    "handle space exhausted",
                ));
            }
            TRANSPORTS
                .get_or_init(Mutex::default)
                .lock()
                .insert(id, transport);
            Ok(id)
        }),
        |handle| unsafe { out_handle.write(handle) },
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn fcp_ffi_transport_state(handle: fcp_ffi_handle) -> fcp_ffi_state {
    TRANSPORTS
        .get_or_init(Mutex::default)
        .lock()
        .get(&handle)
        .map_or(fcp_ffi_state::Unknown, |transport| {
            match transport.state() {
                abi::STATE_STOPPED => fcp_ffi_state::Stopped,
                abi::STATE_RUNNING => fcp_ffi_state::Running,
                abi::STATE_FAILED => fcp_ffi_state::Failed,
                _ => fcp_ffi_state::Unknown,
            }
        })
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn fcp_ffi_stop(handle: fcp_ffi_handle) -> fcp_ffi_status {
    let transport = TRANSPORTS
        .get_or_init(Mutex::default)
        .lock()
        .remove(&handle);
    let Some(transport) = transport else {
        return fail(&abi::Error::new(
            abi::STATUS_INVALID_HANDLE,
            "transport handle is invalid or already stopped",
        ));
    };
    finish(transport.stop(), |_| {})
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn fcp_ffi_error(
    handle: fcp_ffi_handle,
    out_error: *mut *const c_char,
) -> fcp_ffi_status {
    if out_error.is_null() {
        return fail(&abi::Error::new(
            abi::STATUS_INVALID_ARGUMENT,
            "out_error pointer is null",
        ));
    }
    unsafe { out_error.write(ptr::null()) };
    let result = TRANSPORTS
        .get_or_init(Mutex::default)
        .lock()
        .get(&handle)
        .map(|transport| transport.error())
        .ok_or_else(|| {
            abi::Error::new(
                abi::STATUS_INVALID_HANDLE,
                "transport handle is invalid or already stopped",
            )
        })
        .and_then(|error| {
            error.map_or(Ok(None), |message| {
                CString::new(message).map(Some).map_err(|_| {
                    abi::Error::new(
                        abi::STATUS_INTERNAL_ERROR,
                        "transport error message contains NUL",
                    )
                })
            })
        });
    finish(result, |error| {
        if let Some(error) = error {
            let pointer = error.as_ptr();
            LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(error));
            unsafe { out_error.write(pointer) };
        }
    })
}
