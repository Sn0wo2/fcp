use std::{
    ffi::{CString, c_char, c_void},
    io,
    mem::size_of,
    net::SocketAddr,
    os::windows::io::RawHandle,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

use anyhow::{Context as _, Result, anyhow};
use etherparse::SlicedPacket;
use libloading::Library;

use crate::{
    rawtcp::fake_tcp::{self, Segment},
    utils::{RECV_BUFFER, RETRY_DELAY},
};

pub(crate) struct Wire {
    _library: Library,
    recv: unsafe extern "C" fn(RawHandle, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32,
    send: unsafe extern "C" fn(
        RawHandle,
        *const c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32,
    shutdown: unsafe extern "C" fn(RawHandle, u32) -> i32,
    close: unsafe extern "C" fn(RawHandle) -> i32,
    handle: RawHandle,
    stopped: AtomicBool,
    endpoint: SocketAddr,
}

unsafe impl Send for Wire {}
unsafe impl Sync for Wire {}

#[repr(C, align(8))]
#[derive(Default)]
struct WinDivertAddress {
    timestamp: i64,
    bitfields: u32,
    reserved: u32,
    data: [u64; 8],
}

const _: () = assert!(size_of::<WinDivertAddress>() == 80);

fn symbol<T: Copy>(library: &Library, name: &str) -> Result<T> {
    Ok(*unsafe { library.get::<T>(name) }
        .with_context(|| format!("{name} is missing from WinDivert.dll"))?)
}

fn endpoint_filter(family: &str, endpoint: SocketAddr) -> String {
    let (ip, port) = (endpoint.ip(), endpoint.port());
    if ip.is_unspecified() {
        format!("(tcp.SrcPort == {port} or tcp.DstPort == {port})")
    } else {
        format!(
            "((tcp.SrcPort == {port} and {family}.SrcAddr == {ip}) or \
             (tcp.DstPort == {port} and {family}.DstAddr == {ip}))"
        )
    }
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(local: SocketAddr, remote: SocketAddr) -> Result<Self> {
        let library_path = std::env::current_exe()
            .context("failed to resolve the FCP executable path")?
            .with_file_name("WinDivert.dll");
        let library =
            unsafe { Library::new(library_path) }.context("failed to load WinDivert.dll")?;
        let open: unsafe extern "C" fn(*const c_char, u32, i16, u64) -> RawHandle =
            symbol(&library, "WinDivertOpen")?;
        let recv = symbol(&library, "WinDivertRecv")?;
        let send = symbol(&library, "WinDivertSend")?;
        let shutdown = symbol(&library, "WinDivertShutdown")?;
        let close = symbol(&library, "WinDivertClose")?;
        let family = if local.is_ipv6() { "ipv6" } else { "ip" };
        let filter = CString::new(format!(
            "{family} and tcp and {} and {}",
            endpoint_filter(family, local),
            endpoint_filter(family, remote)
        ))
        .context("failed to build the FCP WinDivert filter")?;
        let handle = unsafe { open(filter.as_ptr(), 0, 0, 0) };
        if handle.is_null() || handle.addr() == usize::MAX {
            let error = io::Error::last_os_error();
            return Err(match error.kind() {
                io::ErrorKind::PermissionDenied => {
                    anyhow!("FCP requires Administrator and WinDivert: {error}")
                }
                io::ErrorKind::NotFound => anyhow!(
                    "WinDivert.dll or the WinDivert driver (WinDivert64.sys on 64-bit Windows, \
                     WinDivert32.sys on 32-bit Windows) not found next to the executable: {error}"
                ),
                _ => anyhow::Error::new(error).context("failed to open the FCP WinDivert handle"),
            });
        }
        Ok(Self {
            _library: library,
            recv,
            send,
            shutdown,
            close,
            handle,
            stopped: AtomicBool::new(false),
            endpoint: local,
        })
    }

    pub(crate) fn send_packet(&self, packet: &[u8], _dst: SocketAddr) -> io::Result<()> {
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

    pub(crate) fn capture(&self, mut deliver: impl FnMut(Segment) -> bool) {
        let mut buffer = vec![0_u8; RECV_BUFFER];
        let local = |candidate: SocketAddr| {
            candidate.port() == self.endpoint.port()
                && (self.endpoint.ip().is_unspecified() || candidate.ip() == self.endpoint.ip())
        };
        loop {
            let mut received = 0;
            let mut address = WinDivertAddress::default();
            let received_ok = unsafe {
                (self.recv)(
                    self.handle,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    RECV_BUFFER as u32,
                    &mut received,
                    &mut address,
                )
            };
            if received_ok == 0 {
                if self.stopped.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(RETRY_DELAY);
                continue;
            }
            let Some(packet) = usize::try_from(received)
                .ok()
                .and_then(|received| buffer.get(..received))
            else {
                continue;
            };
            let outbound = address.bitfields & (1 << 17) != 0;
            let loopback = address.bitfields & (1 << 18) != 0;
            let impostor = address.bitfields & (1 << 19) != 0;
            let owned = SlicedPacket::from_ip(packet)
                .ok()
                .and_then(|sliced| fake_tcp::segment_from_sliced(&sliced, 0))
                .filter(|segment| {
                    if loopback {
                        local(segment.src) || local(segment.dst)
                    } else {
                        local(if outbound { segment.src } else { segment.dst })
                    }
                });
            if let Some(segment) = owned {
                if !deliver(segment) {
                    return;
                }
            } else if !impostor {
                drop(self.inject(packet, &address));
            }
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        unsafe {
            (self.shutdown)(self.handle, 1);
        }
    }

    fn inject(&self, packet: &[u8], address: &WinDivertAddress) -> io::Result<()> {
        let mut sent = 0;
        let sent_ok = unsafe {
            (self.send)(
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

impl Drop for Wire {
    fn drop(&mut self) {
        self.stop();
        unsafe {
            (self.close)(self.handle);
        }
    }
}
