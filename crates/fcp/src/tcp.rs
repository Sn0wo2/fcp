use crate::{
    config::{Network, OutboundConfig},
    router::RouterError,
};
use std::{io, time::Duration};
use tokio::net::TcpStream;
#[allow(clippy::single_call_fn)]
pub(crate) async fn relay(
    mut client: TcpStream,
    outbound: &OutboundConfig,
    network: Network,
) -> Result<(), RouterError> {
    client.set_nodelay(network.tcp_nodelay)?;
    let mut failures = Vec::new();
    for endpoint in &outbound.endpoints {
        let connect = async {
            let mut last = None;
            for addr in tokio::net::lookup_host(&endpoint.address).await? {
                match crate::platform::tcp_socket(addr, network, false)?
                    .connect(addr)
                    .await
                {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)))
        };
        let mut server =
            match tokio::time::timeout(Duration::from_millis(outbound.connect_timeout_ms), connect)
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    failures.push(format!("{endpoint}: {e}"));
                    continue;
                }
                Err(_) => {
                    failures.push(format!("{endpoint}: timeout"));
                    continue;
                }
            };
        network.copy_stream(&mut client, &mut server).await?;
        return Ok(());
    }
    Err(RouterError::AllFailed(failures.join("; ")))
}
