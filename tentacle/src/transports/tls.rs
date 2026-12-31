use super::Result;
use futures::{TryFutureExt, future::ok};
use std::{
    future::Future,
    io,
    pin::Pin,
    time::{Duration, Instant},
};

use crate::service::TlsConfig;
use crate::{
    error::TransportErrorKind,
    multiaddr::Multiaddr,
    service::config::TcpSocketConfig,
    session::AsyncRw,
    transports::{
        TransportDial, TransportFuture, parse_tls_domain_name, remaining_timeout, tcp_dial,
    },
    utils::{dns::DnsResolver, multiaddr_to_socketaddr},
};

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

pub type TlsStream = Box<dyn AsyncRw + Send + Unpin + 'static>;

/// Tls connect
async fn connect(
    address: impl Future<Output = Result<Multiaddr>>,
    timeout: Duration,
    original: Option<Multiaddr>,
    config: TlsConfig,
    domain_name: String,
    tcp_config: TcpSocketConfig,
) -> Result<(Multiaddr, TlsStream)> {
    let tls_client_config = config
        .tls_client_config
        .ok_or_else(|| TransportErrorKind::TlsError("client config not found".to_string()))?;

    let started_at = Instant::now();
    let addr = address.await?;
    match multiaddr_to_socketaddr(&addr) {
        Some(socket_address) => {
            let remaining = remaining_timeout(started_at, timeout)
                .ok_or_else(|| TransportErrorKind::Io(io::ErrorKind::TimedOut.into()))?;
            let stream = tcp_dial(socket_address, tcp_config, remaining).await?;

            let domain_name = ServerName::try_from(domain_name)
                .map_err(|_| TransportErrorKind::TlsError("invalid dnsname".to_string()))?;
            let connector = TlsConnector::from(tls_client_config);
            let remaining = remaining_timeout(started_at, timeout)
                .ok_or_else(|| TransportErrorKind::Io(io::ErrorKind::TimedOut.into()))?;
            let tls_stream =
                crate::runtime::timeout(remaining, connector.connect(domain_name, stream))
                    .await
                    .map_err(|_| TransportErrorKind::Io(io::ErrorKind::TimedOut.into()))?
                    .map_err(TransportErrorKind::Io)?;
            Ok((original.unwrap_or(addr), Box::new(tls_stream)))
        }
        None => Err(TransportErrorKind::NotSupported(original.unwrap_or(addr))),
    }
}

/// Tcp transport
pub struct TlsTransport {
    timeout: Duration,
    config: TlsConfig,
    tcp_config: TcpSocketConfig,
}

impl TlsTransport {
    pub fn new(timeout: Duration, config: TlsConfig, tcp_config: TcpSocketConfig) -> Self {
        TlsTransport {
            timeout,
            config,
            tcp_config,
        }
    }
}

pub type TlsDialFuture =
    TransportFuture<Pin<Box<dyn Future<Output = Result<(Multiaddr, TlsStream)>> + Send>>>;

impl TransportDial for TlsTransport {
    type DialFuture = TlsDialFuture;

    fn dial(self, address: Multiaddr) -> Result<Self::DialFuture> {
        if let Some(domain_name) = parse_tls_domain_name(&address) {
            match DnsResolver::new(address.clone()) {
                Some(dns) => {
                    // Why do this?
                    // Because here need to save the original address as an index to open the specified protocol.
                    let task = connect(
                        dns.with_timeout(self.timeout)
                            .map_err(|(multiaddr, io_error)| {
                                TransportErrorKind::DnsResolverError(multiaddr, io_error)
                            }),
                        self.timeout,
                        Some(address),
                        self.config,
                        domain_name,
                        self.tcp_config,
                    );
                    Ok(TransportFuture::new(Box::pin(task)))
                }
                None => {
                    let dial = connect(
                        ok(address),
                        self.timeout,
                        None,
                        self.config,
                        domain_name,
                        self.tcp_config,
                    );
                    Ok(TransportFuture::new(Box::pin(dial)))
                }
            }
        } else {
            Err(TransportErrorKind::NotSupported(address))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    #[test]
    fn tls_dial_times_out_when_tls_handshake_stalls() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Accept the TCP connection and stall forever without speaking TLS.
            let accept_task = crate::runtime::spawn(async move {
                let (_socket, _) = listener.accept().await.unwrap();
                std::future::pending::<()>().await;
            });

            let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
            let client_config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            let tls_config = TlsConfig::new(None, Some(client_config));
            let transport = TlsTransport::new(
                Duration::from_millis(120),
                tls_config,
                TcpSocketConfig::default(),
            );

            let dial_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/tls/localhost", addr.port())
                .parse()
                .unwrap();

            let t0 = Instant::now();
            let res = transport.dial(dial_addr).unwrap().await;
            let elapsed = t0.elapsed();

            match res {
                Err(TransportErrorKind::Io(err)) => {
                    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
                }
                Ok(_) => panic!("stalling TLS handshake unexpectedly succeeded"),
                Err(other) => panic!("expected TimedOut IO error, got {other:?}"),
            }
            assert!(elapsed >= Duration::from_millis(100));
            assert!(elapsed < Duration::from_secs(1));

            accept_task.abort();
        });
    }
}
