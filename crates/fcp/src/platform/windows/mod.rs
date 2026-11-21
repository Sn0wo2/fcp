use std::{
    ffi::{CString, c_void},
    io,
    mem::size_of,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context as _, Result, bail};
use etherparse::SlicedPacket;
use libloading::Library;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE};

use super::Wire;
use crate::{
    rawtcp::fake_tcp::{self, Segment},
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

fn endpoint_filter(family: &str, endpoint: SocketAddr) -> String {
    let port = endpoint.port();
    if endpoint.ip().is_unspecified() {
        format!("(tcp.SrcPort == {port} or tcp.DstPort == {port})")
    } else {
        let ip = match endpoint.ip() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => Ipv6Addr::from(ip.segments()).to_string(),
        };
        format!(
            "((tcp.SrcPort == {port} and {family}.SrcAddr == {ip}) or \
             (tcp.DstPort == {port} and {family}.DstAddr == {ip}))"
        )
    }
}

unsafe impl Send for WireImpl {}
unsafe impl Sync for WireImpl {}

pub(crate) fn open_wire(local: SocketAddr, remote: SocketAddr) -> Result<Arc<dyn Wire>> {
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
    let family = if local.is_ipv6() { "ipv6" } else { "ip" };
    let filter = CString::new(format!(
        "{family} and tcp and {} and {}",
        endpoint_filter(family, local),
        endpoint_filter(family, remote)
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
                "WinDivert.dll or the WinDivert driver (WinDivert64.sys on 64-bit Windows, \
                 WinDivert32.sys on 32-bit Windows) not found next to the executable: {error}"
            );
        }
        return Err(error).context("failed to open the FCP WinDivert handle");
    }
    Ok(Arc::new(WireImpl {
        api,
        handle,
        stopped: AtomicBool::new(false),
        endpoint: local,
    }))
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
        address.bitfields |= 1 << 17;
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
            let segment = SlicedPacket::from_ip(packet)
                .ok()
                .and_then(|sliced| fake_tcp::segment_from_sliced(&sliced, 0));
            let outbound = address.bitfields & (1 << 17) != 0;
            let loopback = address.bitfields & (1 << 18) != 0;
            let impostor = address.bitfields & (1 << 19) != 0;
            let endpoint = self.endpoint;
            let owned = segment.as_ref().is_some_and(|segment| {
                let matches_local = |candidate: &SocketAddr| {
                    candidate.port() == endpoint.port()
                        && (endpoint.ip().is_unspecified() || candidate.ip() == endpoint.ip())
                };
                if loopback {
                    matches_local(&segment.src) || matches_local(&segment.dst)
                } else {
                    matches_local(if outbound { &segment.src } else { &segment.dst })
                }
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
