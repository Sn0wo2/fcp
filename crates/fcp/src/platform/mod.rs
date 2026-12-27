cfg_if::cfg_if! {
    if #[cfg(any(target_os = "linux", target_os = "android"))] {
        mod linux;
        pub(crate) use linux::{Capture, Wire};
    } else if #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))] {
        mod bsd;
        pub(crate) use bsd::{Capture, Wire};
    } else if #[cfg(all(
        target_os = "windows",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    ))] {
        mod windows;
        pub(crate) use windows::{Capture, Wire};
    } else {
        mod unsupported;
        pub(crate) use unsupported::{Capture, Wire};
    }
}

use crate::config::Network;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::{io, net::SocketAddr, time::Duration};
use tokio::net::{TcpSocket, TcpStream};
pub(crate) fn tcp_socket(
    address: SocketAddr,
    network: Network,
    listener: bool,
) -> io::Result<TcpSocket> {
    let protocol = match network.mptcp {
        #[cfg(target_os = "linux")]
        true => Protocol::from(libc::IPPROTO_MPTCP),
        _ => Protocol::TCP,
    };
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, Some(protocol))?;
    socket.set_nonblocking(true)?;
    network.buffers(&socket)?;
    socket.set_tcp_nodelay(network.tcp_nodelay)?;
    if let Some(seconds) = network.keepalive_secs {
        socket.set_tcp_keepalive(
            &TcpKeepalive::new().with_time(Duration::from_secs(seconds.get().into())),
        )?;
    }
    if listener {
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        if network.tfo {
            use std::os::fd::AsRawFd;
            let backlog = 1024_i32;
            if unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN,
                    std::ptr::from_ref(&backlog).cast(),
                    4,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(TcpSocket::from_std_stream(socket.into()))
}

impl Network {
    pub(crate) fn buffers(self, socket: &Socket) -> io::Result<()> {
        if let Some(n) = self.recv_buffer {
            socket.set_recv_buffer_size(n.get() as usize)?;
        }
        if let Some(n) = self.send_buffer {
            socket.set_send_buffer_size(n.get() as usize)?;
        }
        Ok(())
    }

    #[allow(clippy::single_call_fn)]
    pub(crate) async fn copy_stream(
        self,
        client: &mut TcpStream,
        server: &mut TcpStream,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.splice {
            use rustix::pipe::{PipeFlags, SpliceFlags, pipe_with, splice};
            use tokio::io::Interest;
            let transfer = async |src: &TcpStream, dst: &TcpStream| -> io::Result<()> {
                let (read, write) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
                let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
                loop {
                    tokio::task::consume_budget().await;
                    let mut left = src
                        .async_io(Interest::READABLE, || {
                            rustix::io::retry_on_intr(|| {
                                splice(src, None, &write, None, 65536, flags)
                            })
                            .map_err(Into::into)
                        })
                        .await?;
                    if left == 0 {
                        return socket2::SockRef::from(dst).shutdown(std::net::Shutdown::Write);
                    }
                    while left > 0 {
                        let sent = dst
                            .async_io(Interest::WRITABLE, || {
                                rustix::io::retry_on_intr(|| {
                                    splice(&read, None, dst, None, left, flags)
                                })
                                .map_err(Into::into)
                            })
                            .await?;
                        if sent == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        left -= sent;
                    }
                }
            };
            tokio::try_join!(transfer(client, server), transfer(server, client))?;
            return Ok(());
        }

        tokio::io::copy_bidirectional(client, server).await?;
        Ok(())
    }
}
