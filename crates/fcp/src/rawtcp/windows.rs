use std::{
    ffi::{CString, c_void},
    io,
    mem::size_of,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context as _, Result, bail};
use libloading::Library;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE};

use crate::{
    rawtcp::{Segment, Wire, fake_tcp},
    utils::{SEND_RETRY_DELAY, UDP_BUFFER},
};

#[derive(Debug)]
pub(crate) struct WireImpl {
    api: WinDivertApi,
    handle: HANDLE,
    stopped: AtomicBool,
    endpoint: SocketAddr,
}

#[derive(Debug)]
struct WinDivertApi {
    _library: Library,
    open: unsafe extern "C" fn(*const std::ffi::c_char, u32, i16, u64) -> HANDLE,
    recv: unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32,
    send:
        unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32,
    shutdown: unsafe extern "C" fn(HANDLE, u32) -> i32,
    close: unsafe extern "C" fn(HANDLE) -> i32,
}

#[repr(C, align(8))]
#[derive(Debug, Default)]
struct WinDivertAddress {
    timestamp: i64,
    bitfields: u32,
    reserved: u32,
    data: [u64; 8],
}

const _: [(); 80] = [(); size_of::<WinDivertAddress>()];

fn symbol<T: Copy>(library: &Library, name: &[u8], label: &str) -> Result<T> {
    Ok(*unsafe { library.get::<T>(name) }
        .with_context(|| format!("{label} is missing from WinDivert.dll"))?)
}

const WINDIVERT_OUTBOUND: u32 = 1 << 17;
const WINDIVERT_IMPOSTOR: u32 = 1 << 19;

unsafe impl Send for WireImpl {}
unsafe impl Sync for WireImpl {}

pub(crate) fn open_wire(address: SocketAddr) -> Result<WireImpl> {
    let library_path = std::env::current_exe()
        .context("failed to resolve the FCP executable path")?
        .with_file_name("WinDivert.dll");
    let library = unsafe { Library::new(library_path) }.context("failed to load WinDivert.dll")?;
    let api = WinDivertApi {
        open: symbol(&library, b"WinDivertOpen\0", "WinDivertOpen")?,
        recv: symbol(&library, b"WinDivertRecv\0", "WinDivertRecv")?,
        send: symbol(&library, b"WinDivertSend\0", "WinDivertSend")?,
        shutdown: symbol(&library, b"WinDivertShutdown\0", "WinDivertShutdown")?,
        close: symbol(&library, b"WinDivertClose\0", "WinDivertClose")?,
        _library: library,
    };
    let family = if address.is_ipv6() { "ipv6" } else { "ip" };
    let filter = CString::new(format!(
        "{family} and tcp and (tcp.DstPort == {} or tcp.SrcPort == {})",
        address.port(),
        address.port()
    ))
    .context("failed to build the FCP WinDivert filter")?;
    let handle = unsafe { (api.open)(filter.as_ptr(), 0, 0, 0) };
    if handle.is_invalid() {
        let error = io::Error::last_os_error();
        let code = error.raw_os_error();
        if code.is_some_and(|code| code == ERROR_ACCESS_DENIED.0 as i32) {
            bail!("FCP requires Administrator and WinDivert: {error}");
        }
        if code.is_some_and(|code| code == ERROR_FILE_NOT_FOUND.0 as i32) {
            bail!(
                "WinDivert.dll or {} not found next to the executable: {error}",
                if cfg!(target_arch = "x86") {
                    "WinDivert32.sys"
                } else {
                    "WinDivert64.sys"
                }
            );
        }
        return Err(error).context("failed to open the FCP WinDivert handle");
    }
    Ok(WireImpl {
        api,
        handle,
        stopped: AtomicBool::new(false),
        endpoint: address,
    })
}

impl Wire for WireImpl {
    fn send_packet(&self, packet: &[u8], _dst: SocketAddr) -> io::Result<()> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FCP wire stopped",
            ));
        }
        let mut address = WinDivertAddress::default();
        address.bitfields |= WINDIVERT_OUTBOUND;
        self.inject(packet, &address)
    }

    #[allow(clippy::indexing_slicing)]
    fn recv_segment(&self) -> Option<Segment> {
        let mut buffer = vec![0; UDP_BUFFER];
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            let mut received = 0;
            let mut address = WinDivertAddress::default();
            let received_ok = unsafe {
                (self.api.recv)(
                    self.handle,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    UDP_BUFFER as u32,
                    &mut received,
                    &mut address,
                )
            };
            if received_ok == 0 {
                if self.stopped.load(Ordering::Relaxed) {
                    return None;
                }
                std::thread::sleep(SEND_RETRY_DELAY);
                continue;
            }
            let Ok(received) = usize::try_from(received) else {
                continue;
            };
            let packet = &buffer[..received];
            let segment = fake_tcp::parse_ip(packet);
            let outbound = address.bitfields & WINDIVERT_OUTBOUND != 0;
            let impostor = address.bitfields & WINDIVERT_IMPOSTOR != 0;
            let owned = segment.as_ref().is_some_and(|segment| {
                let candidate = if outbound { segment.src } else { segment.dst };
                candidate.port() == self.endpoint.port()
                    && (self.endpoint.ip().is_unspecified() || candidate.ip() == self.endpoint.ip())
            });
            if owned {
                return segment;
            }
            if impostor {
                continue;
            }
            drop(self.inject(packet, &address));
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        unsafe {
            (self.api.shutdown)(self.handle, 1);
        }
    }
}

impl WireImpl {
    fn inject(&self, packet: &[u8], address: &WinDivertAddress) -> io::Result<()> {
        let mut sent = 0;
        let sent_ok = unsafe {
            (self.api.send)(
                self.handle,
                packet.as_ptr().cast::<c_void>(),
                packet.len() as u32,
                &mut sent,
                address,
            )
        };
        if sent_ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for WireImpl {
    fn drop(&mut self) {
        self.stop();
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}
