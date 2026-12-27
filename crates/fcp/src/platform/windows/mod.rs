use std::{
    ffi::{CString, c_char, c_void},
    io,
    mem::size_of,
    net::SocketAddr,
    os::windows::io::RawHandle,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::TransportError;
use etherparse::{Ipv4Header, Ipv6Header, SlicedPacket, TcpHeader};
use libloading::Library;
use tokio::sync::mpsc;

use crate::{
    rawtcp::fake_tcp::{self, Segment},
    utils::RECV_BUFFER,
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
}

pub(crate) struct Capture {
    wire: Arc<Wire>,
    segments: mpsc::Receiver<Segment>,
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

fn symbol<T: Copy>(library: &Library, name: &str) -> Result<T, TransportError> {
    Ok(*unsafe { library.get::<T>(name) }.map_err(|error| {
        TransportError::Setup(
            format!("{name} is missing from WinDivert.dll"),
            Box::new(error),
        )
    })?)
}

impl Wire {
    #[allow(clippy::single_call_fn)]
    pub(crate) fn open(
        local: SocketAddr,
        remote: SocketAddr,
        _network: crate::config::Network,
    ) -> Result<(Arc<Self>, Capture), TransportError> {
        let library_path = std::env::current_exe()
            .map_err(|error| {
                TransportError::Setup(
                    "failed to resolve the FCP executable path".into(),
                    Box::new(error),
                )
            })?
            .with_file_name("WinDivert.dll");
        let library = unsafe { Library::new(library_path) }.map_err(|error| {
            TransportError::Setup("failed to load WinDivert.dll".into(), Box::new(error))
        })?;
        let open: unsafe extern "C" fn(*const c_char, u32, i16, u64) -> RawHandle =
            symbol(&library, "WinDivertOpen")?;
        let recv = symbol(&library, "WinDivertRecv")?;
        let send = symbol(&library, "WinDivertSend")?;
        let shutdown = symbol(&library, "WinDivertShutdown")?;
        let close = symbol(&library, "WinDivertClose")?;
        let (family, options, ip_len) = if local.is_ipv6() {
            ("ipv6", "ipv6.NextHdr != 6", Ipv6Header::LEN)
        } else {
            ("ip", "ip.HdrLength != 5", Ipv4Header::MIN_LEN)
        };
        let offset = ip_len + TcpHeader::MIN_LEN;
        let mut filter = format!(
            "{family} and tcp and (inbound or loopback) and tcp.DstPort == {} \
             and tcp.Psh and tcp.HdrLength == {} and ({options} or packet32[{offset}b] == {:#x})",
            local.port(),
            fake_tcp::TCP_LEN / 4,
            u32::from_be_bytes(fake_tcp::MARKER)
        );
        if !local.ip().is_unspecified() {
            filter.push_str(&format!(" and {family}.DstAddr == {}", local.ip()));
        }
        if remote != local {
            filter.push_str(&format!(
                " and {family}.SrcAddr == {} and tcp.SrcPort == {}",
                remote.ip(),
                remote.port()
            ));
        }
        let filter = CString::new(filter).map_err(|error| {
            TransportError::Setup(
                "failed to build the FCP WinDivert filter".into(),
                Box::new(error),
            )
        })?;
        let handle = unsafe { open(filter.as_ptr(), 0, 0, 0) };
        if handle.is_null() || handle.addr() == usize::MAX {
            let error = io::Error::last_os_error();
            return Err(match error.kind() {
                io::ErrorKind::PermissionDenied => TransportError::Setup(
                    "FCP requires elevated privileges and WinDivert".into(),
                    Box::new(error),
                ),
                io::ErrorKind::NotFound => TransportError::Setup(
                    "WinDivert.dll or the WinDivert driver (WinDivert64.sys on 64-bit Windows, \
                     WinDivert32.sys on 32-bit Windows) not found next to the executable"
                        .into(),
                    Box::new(error),
                ),
                _ => TransportError::Setup(
                    "failed to open the FCP WinDivert handle".into(),
                    Box::new(error),
                ),
            });
        }
        let wire = Arc::new(Self {
            _library: library,
            recv,
            send,
            shutdown,
            close,
            handle,
            stopped: AtomicBool::new(false),
        });
        let (tx, segments) = mpsc::channel(256);
        std::thread::Builder::new()
            .name("fcp-capture".to_owned())
            .spawn({
                let wire = wire.clone();
                move || wire.capture(tx)
            })
            .map_err(|error| {
                TransportError::Setup(
                    "failed to spawn the FCP capture thread".into(),
                    Box::new(error),
                )
            })?;
        Ok((wire.clone(), Capture { wire, segments }))
    }

    #[allow(clippy::unused_async)]
    pub(crate) async fn send_packet(
        &self,
        packet: &[u8],
        payload: &[u8],
        _src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<()> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FCP wire stopped",
            ));
        }
        let address = WinDivertAddress {
            bitfields: (1 << 17)
                | (u32::from(dst.is_ipv6()) << 20)
                | (u32::from(dst.is_ipv4()) << 21)
                | (1 << 22),
            ..WinDivertAddress::default()
        };
        if payload.is_empty() {
            return self.inject(packet, &address);
        }
        thread_local! { static PACKET: std::cell::RefCell<Vec<u8>> = const {std::cell::RefCell::new(Vec::new())}; }
        PACKET.with_borrow_mut(|buffer| {
            buffer.clear();
            buffer.reserve(packet.len() + payload.len());
            buffer.extend_from_slice(packet);
            buffer.extend_from_slice(payload);
            self.inject(buffer, &address)
        })
    }

    fn capture(&self, tx: mpsc::Sender<Segment>) {
        let mut buffer = bytes::BytesMut::new();
        loop {
            if !buffer.try_reclaim(RECV_BUFFER) {
                buffer = bytes::BytesMut::with_capacity(RECV_BUFFER * 2);
            }
            let mut received = 0;
            let mut address = WinDivertAddress::default();
            let received_ok = unsafe {
                (self.recv)(
                    self.handle,
                    buffer.spare_capacity_mut().as_mut_ptr().cast::<c_void>(),
                    RECV_BUFFER as u32,
                    &mut received,
                    &mut address,
                )
            };
            if received_ok == 0 {
                let error = io::Error::last_os_error();
                if !self.stopped.load(Ordering::Relaxed) {
                    tracing::error!(%error,"WinDivert capture failed");
                }
                return;
            }
            let size = received as usize;
            if size > RECV_BUFFER {
                tracing::error!(size, "invalid WinDivert capture length");
                return;
            }
            unsafe {
                buffer.set_len(size);
            }
            let packet = buffer.split_to(size).freeze();
            let scope = address.data.first().copied().unwrap_or_default() as u32;
            let owned = SlicedPacket::from_ip(&packet).ok().and_then(|sliced| {
                fake_tcp::segment_from_sliced(&sliced, scope, |data| packet.slice_ref(data))
            });
            if let Some(segment) = owned {
                match tx.try_send(segment) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        crate::QueueOverflow::Datagram.record()
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            } else if let Err(error) = self.inject(&packet, &address) {
                tracing::warn!(%error, "WinDivert reinjection failed");
            }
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
        if sent as usize != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

impl Capture {
    pub(crate) async fn recv(&mut self) -> Option<Segment> {
        self.segments.recv().await
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.wire.stopped.store(true, Ordering::Relaxed);
        unsafe {
            (self.wire.shutdown)(self.wire.handle, 1);
        }
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.handle);
        }
    }
}
