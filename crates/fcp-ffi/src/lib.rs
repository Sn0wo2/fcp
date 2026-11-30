use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{CString, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice, str,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use fcp::{config::Config, router::run};
use parking_lot::Mutex;
use tokio::sync::oneshot;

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

struct Transport {
    stop: oneshot::Sender<()>,
    outcome: Arc<OnceLock<Result<(), String>>>,
    worker: thread::JoinHandle<()>,
}

static TRANSPORTS: LazyLock<Mutex<HashMap<fcp_ffi_handle, Transport>>> =
    LazyLock::new(Mutex::default);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn fail(status: fcp_ffi_status, message: impl Into<Vec<u8>>) -> fcp_ffi_status {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = CString::new(message).ok());
    status
}

#[unsafe(no_mangle)]
pub const extern "C" fn fcp_ffi_abi_version() -> u32 {
    3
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
        return fail(
            fcp_ffi_status::InvalidArgument,
            "out_handle pointer is null",
        );
    }
    unsafe { out_handle.write(0) };
    if config_json.is_null() {
        return fail(
            fcp_ffi_status::InvalidArgument,
            "config JSON pointer is null",
        );
    }
    if !(1..=(16 * 1024 * 1024)).contains(&config_json_len) {
        return fail(
            fcp_ffi_status::InvalidArgument,
            "config JSON length must be between 1 byte and 16 MiB",
        );
    }
    let config: Config =
        match str::from_utf8(unsafe { slice::from_raw_parts(config_json, config_json_len) }) {
            Err(error) => {
                return fail(
                    fcp_ffi_status::InvalidArgument,
                    format!("config JSON is not valid UTF-8: {error}"),
                );
            }
            Ok(config_json) => match serde_json::from_str(config_json) {
                Ok(config) => config,
                Err(error) => {
                    return fail(
                        fcp_ffi_status::InvalidArgument,
                        format!("invalid config JSON: {error}"),
                    );
                }
            },
        };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                fcp_ffi_status::TransportError,
                format!("failed to build runtime: {error}"),
            );
        }
    };
    let (stop, stopped) = oneshot::channel();
    let outcome = Arc::new(OnceLock::new());
    let worker = thread::Builder::new()
        .name("fcp-transport".to_owned())
        .spawn({
            let outcome = outcome.clone();
            move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    runtime.block_on(run(config, async { stopped.await.unwrap_or_default() }))
                }));
                runtime.shutdown_timeout(Duration::from_secs(1));
                outcome.get_or_init(|| match result {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(format!("{error:#}")),
                    Err(_) => Err("transport worker panicked".to_owned()),
                });
            }
        });
    let worker = match worker {
        Ok(worker) => worker,
        Err(error) => {
            return fail(
                fcp_ffi_status::TransportError,
                format!("failed to spawn transport worker: {error}"),
            );
        }
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    TRANSPORTS.lock().insert(
        id,
        Transport {
            stop,
            outcome,
            worker,
        },
    );
    unsafe { out_handle.write(id) };
    fcp_ffi_status::Ok
}

#[unsafe(no_mangle)]
pub extern "C" fn fcp_ffi_transport_state(handle: fcp_ffi_handle) -> fcp_ffi_state {
    TRANSPORTS
        .lock()
        .get(&handle)
        .map_or(fcp_ffi_state::Unknown, |transport| {
            match transport.outcome.get() {
                None => fcp_ffi_state::Running,
                Some(Ok(())) => fcp_ffi_state::Stopped,
                Some(Err(_)) => fcp_ffi_state::Failed,
            }
        })
}

#[unsafe(no_mangle)]
pub extern "C" fn fcp_ffi_stop(handle: fcp_ffi_handle) -> fcp_ffi_status {
    let Some(transport) = TRANSPORTS.lock().remove(&handle) else {
        return fail(
            fcp_ffi_status::InvalidHandle,
            "transport handle is invalid or already stopped",
        );
    };
    drop(transport.stop);
    if transport.worker.join().is_err() {
        return fail(
            fcp_ffi_status::InternalError,
            "transport worker thread failed to join",
        );
    }
    fcp_ffi_status::Ok
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn fcp_ffi_error(
    handle: fcp_ffi_handle,
    out_error: *mut *const c_char,
) -> fcp_ffi_status {
    if out_error.is_null() {
        return fail(fcp_ffi_status::InvalidArgument, "out_error pointer is null");
    }
    unsafe { out_error.write(ptr::null()) };
    let Some(outcome) = TRANSPORTS
        .lock()
        .get(&handle)
        .map(|transport| transport.outcome.clone())
    else {
        return fail(
            fcp_ffi_status::InvalidHandle,
            "transport handle is invalid or already stopped",
        );
    };
    let Some(Err(message)) = outcome.get() else {
        return fcp_ffi_status::Ok;
    };
    let Ok(message) = CString::new(message.as_str()) else {
        return fail(
            fcp_ffi_status::InternalError,
            "transport error message contains NUL",
        );
    };
    let pointer = message.as_ptr();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(message));
    unsafe { out_error.write(pointer) };
    fcp_ffi_status::Ok
}
