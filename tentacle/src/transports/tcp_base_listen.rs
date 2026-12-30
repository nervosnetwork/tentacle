use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::{
    SinkExt, Stream,
    channel::mpsc::{self, Receiver, Sender},
};
use log::debug;

#[cfg(any(feature = "ws", feature = "tls"))]
use crate::multiaddr::Protocol;
#[cfg(feature = "ws")]
use {crate::transports::ws::WsStream, tokio_tungstenite::accept_async};
#[cfg(feature = "tls")]
use {
    crate::{service::TlsConfig, transports::parse_tls_domain_name},
    std::borrow::Cow,
    tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, server::ResolvesServerCertUsingSni},
    },
};

use crate::{
    multiaddr::Multiaddr,
    runtime::{TcpListener, TcpStream},
    service::config::TcpSocketConfig,
    transports::proxy_protocol::{ProxyProtocolResult, parse_proxy_protocol},
    transports::{MultiStream, Result, TcpListenMode, TransportErrorKind, tcp_listen},
    utils::{multiaddr_to_socketaddr, socketaddr_to_multiaddr},
};

#[cfg(feature = "tls")]
fn default_tls_server_config() -> ServerConfig {
    ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .expect("the aws-lc-rs provider supports rustls default protocol versions")
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new()))
}

pub enum TcpBaseListenerEnum {
    Upgrade,
    New(TcpBaseListener),
}

/// Tcp listen bind
pub async fn bind(
    address: impl Future<Output = Result<Multiaddr>>,
    tcp_config: TcpSocketConfig,
    listen_mode: TcpListenMode,
    #[cfg(feature = "tls")] config: TlsConfig,
    global: Arc<crate::lock::Mutex<HashMap<SocketAddr, UpgradeMode>>>,
    timeout: Duration,
    trusted_proxies: Arc<Vec<IpAddr>>,
) -> Result<(Multiaddr, TcpBaseListenerEnum)> {
    let addr = address.await?;
    let upgrade_mode: UpgradeMode = listen_mode.into();
    match multiaddr_to_socketaddr(&addr) {
        Some(socket_address) => {
            let (local_addr, tcp) = if socket_address.port() == 0 {
                // this branch must be unique address
                let (local_addr, tcp) = tcp_listen(socket_address, tcp_config).await?;
                global
                    .clone()
                    .lock()
                    .insert(local_addr, upgrade_mode.clone());
                (local_addr, tcp)
            } else {
                // Global register global listener upgrade mode
                match global.clone().lock().entry(socket_address) {
                    Entry::Occupied(v) => {
                        #[allow(unused_mut)]
                        let mut tcp_base_addr: Multiaddr = socketaddr_to_multiaddr(socket_address);
                        let listen_addr = match listen_mode {
                            TcpListenMode::Tcp => tcp_base_addr,
                            #[cfg(feature = "ws")]
                            TcpListenMode::Ws => {
                                tcp_base_addr.push(Protocol::Ws);
                                tcp_base_addr
                            }
                            #[cfg(feature = "tls")]
                            TcpListenMode::Tls => {
                                match parse_tls_domain_name(&addr) {
                                    None => return Err(TransportErrorKind::NotSupported(addr)),
                                    Some(d) => {
                                        tcp_base_addr.push(Protocol::Tls(Cow::Owned(d)));
                                    }
                                }
                                tcp_base_addr
                            }
                        };
                        v.get().combine(listen_mode.into());
                        return Ok((listen_addr, TcpBaseListenerEnum::Upgrade));
                    }
                    Entry::Vacant(v) => {
                        v.insert(upgrade_mode.clone());
                    }
                }
                tcp_listen(socket_address, tcp_config).await?
            };
            #[allow(unused_mut)]
            let mut tcp_base_addr: Multiaddr = socketaddr_to_multiaddr(local_addr);
            let listen_addr = match listen_mode {
                TcpListenMode::Tcp => tcp_base_addr,
                #[cfg(feature = "ws")]
                TcpListenMode::Ws => {
                    tcp_base_addr.push(Protocol::Ws);
                    tcp_base_addr
                }
                #[cfg(feature = "tls")]
                TcpListenMode::Tls => {
                    match parse_tls_domain_name(&addr) {
                        None => return Err(TransportErrorKind::NotSupported(addr)),
                        Some(d) => {
                            tcp_base_addr.push(Protocol::Tls(Cow::Owned(d)));
                        }
                    }
                    tcp_base_addr
                }
            };
            #[cfg(feature = "tls")]
            let tls_server_config = config.tls_server_config.unwrap_or(
                // if enable tls but not set tls config, it will use a empty server config
                Arc::new(default_tls_server_config()),
            );

            Ok((
                listen_addr,
                TcpBaseListenerEnum::New({
                    let tcp_listen = TcpBaseListener::new(
                        timeout,
                        tcp,
                        local_addr,
                        upgrade_mode,
                        global,
                        trusted_proxies,
                    );
                    #[cfg(feature = "tls")]
                    let tcp_listen = tcp_listen.tls_config(tls_server_config);
                    tcp_listen
                }),
            ))
        }
        None => Err(TransportErrorKind::NotSupported(addr)),
    }
}

#[derive(Clone)]
pub(crate) struct UpgradeMode {
    inner: Arc<AtomicU8>,
}

impl UpgradeMode {
    pub fn combine(&self, other: UpgradeModeEnum) {
        let other = other as u8;
        self.inner.fetch_or(other, Ordering::AcqRel);
    }

    pub fn to_enum(&self) -> UpgradeModeEnum {
        self.inner.load(Ordering::Acquire).into()
    }
}

impl From<UpgradeModeEnum> for UpgradeMode {
    fn from(value: UpgradeModeEnum) -> Self {
        Self {
            inner: Arc::new(AtomicU8::from(value as u8)),
        }
    }
}

impl From<TcpListenMode> for UpgradeMode {
    fn from(value: TcpListenMode) -> Self {
        match value {
            TcpListenMode::Tcp => UpgradeModeEnum::OnlyTcp.into(),
            #[cfg(feature = "tls")]
            TcpListenMode::Tls => UpgradeModeEnum::OnlyTls.into(),
            #[cfg(feature = "ws")]
            TcpListenMode::Ws => UpgradeModeEnum::OnlyWs.into(),
        }
    }
}

impl From<TcpListenMode> for UpgradeModeEnum {
    fn from(value: TcpListenMode) -> Self {
        match value {
            TcpListenMode::Tcp => UpgradeModeEnum::OnlyTcp,
            #[cfg(feature = "tls")]
            TcpListenMode::Tls => UpgradeModeEnum::OnlyTls,
            #[cfg(feature = "ws")]
            TcpListenMode::Ws => UpgradeModeEnum::OnlyWs,
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum UpgradeModeEnum {
    OnlyTcp = 0b1,
    #[cfg(feature = "ws")]
    OnlyWs = 0b10,
    #[cfg(feature = "tls")]
    OnlyTls = 0b100,
    #[cfg(feature = "ws")]
    TcpAndWs = 0b11,
    #[cfg(feature = "tls")]
    TcpAndTls = 0b101,
    #[cfg(all(feature = "ws", feature = "tls"))]
    All = 0b111,
}

impl From<u8> for UpgradeModeEnum {
    fn from(value: u8) -> Self {
        match value {
            0b1 => UpgradeModeEnum::OnlyTcp,
            #[cfg(feature = "ws")]
            0b10 => UpgradeModeEnum::OnlyWs,
            #[cfg(feature = "ws")]
            0b11 => UpgradeModeEnum::TcpAndWs,
            #[cfg(feature = "tls")]
            0b100 => UpgradeModeEnum::OnlyTls,
            #[cfg(feature = "tls")]
            0b101 => UpgradeModeEnum::TcpAndTls,
            #[cfg(all(feature = "ws", feature = "tls"))]
            0b111 => UpgradeModeEnum::All,
            _ => unreachable!(),
        }
    }
}

pub struct TcpBaseListener {
    inner: TcpListener,
    upgrade_mode: UpgradeMode,
    timeout: Duration,
    local_addr: SocketAddr,
    sender: Sender<(Multiaddr, MultiStream)>,
    pending_stream: Receiver<(Multiaddr, MultiStream)>,
    global: Arc<crate::lock::Mutex<HashMap<SocketAddr, UpgradeMode>>>,
    #[cfg(feature = "tls")]
    tls_config: Arc<ServerConfig>,
    /// Trusted proxy addresses for HAProxy PROXY protocol and X-Forwarded-For header parsing.
    trusted_proxies: Arc<Vec<IpAddr>>,
}

impl Drop for TcpBaseListener {
    fn drop(&mut self) {
        self.global.lock().remove(&self.local_addr);
    }
}

impl TcpBaseListener {
    fn new(
        timeout: Duration,
        inner: TcpListener,
        local_addr: SocketAddr,
        upgrade_mode: UpgradeMode,
        global: Arc<crate::lock::Mutex<HashMap<SocketAddr, UpgradeMode>>>,
        trusted_proxies: Arc<Vec<IpAddr>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(128);

        Self {
            inner,
            timeout,
            upgrade_mode,
            local_addr,
            global,
            sender: tx,
            pending_stream: rx,
            #[cfg(feature = "tls")]
            tls_config: Arc::new(default_tls_server_config()),
            trusted_proxies,
        }
    }

    #[cfg(feature = "tls")]
    fn tls_config(mut self, tls_config: Arc<ServerConfig>) -> Self {
        self.tls_config = tls_config;
        self
    }

    fn poll_pending(&mut self, cx: &mut Context) -> Poll<(Multiaddr, MultiStream)> {
        match Pin::new(&mut self.pending_stream).as_mut().poll_next(cx) {
            Poll::Ready(Some(res)) => Poll::Ready(res),
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }

    fn poll_listen(&mut self, cx: &mut Context) -> Poll<std::result::Result<(), io::Error>> {
        match self.inner.poll_accept(cx)? {
            Poll::Ready((stream, _)) => {
                // Why can't get the peer address of the connected stream ?
                // Error will be "Transport endpoint is not connected",
                // so why incoming will appear unconnected stream ?
                match stream.peer_addr() {
                    Ok(remote_address) => {
                        let timeout = self.timeout;
                        let sender = self.sender.clone();
                        let upgrade_mode = self.upgrade_mode.to_enum();
                        let trusted_proxies = Arc::clone(&self.trusted_proxies);
                        #[cfg(feature = "tls")]
                        let acceptor = TlsAcceptor::from(Arc::clone(&self.tls_config));
                        crate::runtime::spawn(protocol_select(
                            stream,
                            timeout,
                            upgrade_mode,
                            sender,
                            remote_address,
                            trusted_proxies,
                            #[cfg(feature = "tls")]
                            acceptor,
                        ));
                    }
                    Err(err) => {
                        debug!("stream get peer address error: {:?}", err);
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Stream for TcpBaseListener {
    type Item = std::result::Result<(Multiaddr, MultiStream), io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Poll::Ready(res) = self.poll_pending(cx) {
            return Poll::Ready(Some(Ok(res)));
        }

        loop {
            let is_pending = self.poll_listen(cx)?.is_pending();
            match self.poll_pending(cx) {
                Poll::Ready(res) => return Poll::Ready(Some(Ok(res))),
                Poll::Pending => {
                    if is_pending {
                        break;
                    }
                }
            }
        }
        Poll::Pending
    }
}

fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn is_trusted_proxy(trusted_proxies: &[IpAddr], ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    trusted_proxies
        .iter()
        .any(|proxy| proxy.to_canonical() == canonical)
}

async fn peek_exact_16(stream: &TcpStream, timeout: Duration) -> std::result::Result<[u8; 16], ()> {
    let mut peek_buf = [0u8; 16];
    let now = std::time::Instant::now();
    loop {
        match stream.peek(&mut peek_buf).await {
            Ok(16) => return Ok(peek_buf),
            Ok(0) => {
                debug!("stream closed while peeking 16 bytes");
                return Err(());
            }
            Ok(_) => {
                if now.elapsed() > timeout {
                    debug!(
                        "In the timeout range, stream can't read more than 16 byte data, \
                         We need to give up this suspected offensive stream"
                    );
                    return Err(());
                }
            }
            Err(e) => {
                debug!("stream encountered err: {}, close unexpectedly", e);
                return Err(());
            }
        }
    }
}

#[cfg(any(feature = "ws", feature = "tls"))]
async fn maybe_parse_proxy_and_repeek(
    stream: &mut TcpStream,
    timeout: Duration,
    remote_address: &mut SocketAddr,
    trusted_proxies: &[IpAddr],
    proxy_parsed: &mut bool,
    peek_buf: [u8; 16],
) -> std::result::Result<[u8; 16], ()> {
    if *proxy_parsed || !is_trusted_proxy(trusted_proxies, remote_address.ip()) {
        return Ok(peek_buf);
    }

    match crate::runtime::timeout(timeout, parse_proxy_protocol(stream)).await {
        Ok(ProxyProtocolResult::Success(addr)) => {
            let addr = canonicalize_socket_addr(addr);
            debug!(
                "PROXY protocol parsed successfully: {} -> {}",
                remote_address, addr
            );
            *proxy_parsed = true;
            *remote_address = addr;
            peek_exact_16(stream, timeout).await
        }
        Ok(ProxyProtocolResult::NotProxyProtocol) => {
            debug!("Not a PROXY protocol connection from {}", remote_address);
            *proxy_parsed = true;
            Ok(peek_buf)
        }
        Ok(ProxyProtocolResult::Error(e)) => {
            log::warn!(
                "PROXY protocol parse error from trusted proxy {}: {}",
                remote_address,
                e
            );
            Err(())
        }
        Err(_) => {
            log::warn!(
                "PROXY protocol parse timeout from trusted proxy {}",
                remote_address
            );
            Err(())
        }
    }
}

async fn protocol_select(
    mut stream: TcpStream,
    timeout: Duration,
    #[allow(unused_mut)] mut upgrade_mode: UpgradeModeEnum,
    mut sender: Sender<(Multiaddr, MultiStream)>,
    mut remote_address: SocketAddr,
    trusted_proxies: Arc<Vec<IpAddr>>,
    #[cfg(feature = "tls")] acceptor: TlsAcceptor,
) {
    remote_address = canonicalize_socket_addr(remote_address);

    #[allow(unused_mut, unused_variables)]
    let mut peek_buf = match peek_exact_16(&stream, timeout).await {
        Ok(buf) => buf,
        Err(()) => return,
    };

    // Track whether PROXY protocol has been parsed (to avoid double parsing when
    // TcpAndWs / TcpAndTls / All continues to a narrower mode)
    #[allow(unused_mut)]
    let mut proxy_parsed = false;

    #[allow(clippy::never_loop)]
    loop {
        match upgrade_mode {
            UpgradeModeEnum::OnlyTcp => {
                // Check if connection is from trusted proxy and try to parse PROXY protocol
                if !proxy_parsed
                    && is_trusted_proxy(&trusted_proxies, remote_address.ip())
                    && try_parse_proxy_protocol(&mut stream, timeout, &mut remote_address)
                        .await
                        .is_err()
                {
                    return;
                }

                if sender
                    .send((
                        socketaddr_to_multiaddr(remote_address),
                        MultiStream::Tcp(stream),
                    ))
                    .await
                    .is_err()
                {
                    debug!("receiver closed unexpectedly")
                }
                return;
            }
            #[cfg(feature = "ws")]
            UpgradeModeEnum::OnlyWs => {
                // If PROXY protocol has not been checked yet (direct OnlyWs listener behind an
                // L4 PROXY forwarder), strip it before WebSocket upgrade / X-Forwarded-For parsing.
                if !proxy_parsed
                    && is_trusted_proxy(&trusted_proxies, remote_address.ip())
                    && try_parse_proxy_protocol(&mut stream, timeout, &mut remote_address)
                        .await
                        .is_err()
                {
                    return;
                }

                // Check if connection is from trusted proxy and try to extract X-Forwarded-For
                if is_trusted_proxy(&trusted_proxies, remote_address.ip()) {
                    remote_address =
                        extract_forwarded_for_from_ws_handshake(&stream, remote_address).await;
                }

                match crate::runtime::timeout(timeout, accept_async(stream)).await {
                    Err(_) => {
                        debug!("accept websocket stream timeout");
                    }
                    Ok(res) => match res {
                        Ok(stream) => {
                            let mut addr = socketaddr_to_multiaddr(remote_address);
                            addr.push(Protocol::Ws);
                            if sender
                                .send((addr, MultiStream::Ws(Box::new(WsStream::new(stream)))))
                                .await
                                .is_err()
                            {
                                debug!("receiver closed unexpectedly")
                            }
                        }
                        Err(err) => {
                            debug!("accept websocket stream err: {:?}", err);
                        }
                    },
                }
                return;
            }
            #[cfg(feature = "tls")]
            UpgradeModeEnum::OnlyTls => {
                // Check if connection is from trusted proxy and try to parse PROXY protocol
                if !proxy_parsed
                    && is_trusted_proxy(&trusted_proxies, remote_address.ip())
                    && try_parse_proxy_protocol(&mut stream, timeout, &mut remote_address)
                        .await
                        .is_err()
                {
                    return;
                }

                match crate::runtime::timeout(timeout, acceptor.accept(stream)).await {
                    Err(_) => debug!("accept tls server stream timeout"),
                    Ok(res) => match res {
                        Ok(stream) => {
                            let mut addr = socketaddr_to_multiaddr(remote_address);
                            addr.push(Protocol::Tls(Cow::Borrowed("")));
                            if sender
                                .send((addr, MultiStream::Tls(Box::new(stream))))
                                .await
                                .is_err()
                            {
                                debug!("receiver closed unexpectedly")
                            }
                        }
                        Err(err) => {
                            debug!("accept tls server stream err: {:?}", err);
                        }
                    },
                }
                return;
            }
            #[cfg(feature = "tls")]
            UpgradeModeEnum::TcpAndTls => {
                // Parse PROXY protocol first if from trusted proxy, then re-peek for protocol detection
                peek_buf = match maybe_parse_proxy_and_repeek(
                    &mut stream,
                    timeout,
                    &mut remote_address,
                    &trusted_proxies,
                    &mut proxy_parsed,
                    peek_buf,
                )
                .await
                {
                    Ok(buf) => buf,
                    Err(()) => return,
                };

                // The first sixteen bytes of secio's Propose message's mode is fixed
                // it's bytes like follow:
                //
                // | 4 byte | 4 byte | 4 byte | 4 byte | 4 byte |...
                // |--|--|--|--|--|
                // | LengthDelimitedCodec header| molecule propose header | rand start | rand end/pubkey start | pubkey end/exchange start |...
                //
                // LengthDelimitedCodec header is big-end total len
                // molecule propose header is little-end total len
                // rand start offset is 24 = (5(feild count) + 1(total len))* 4
                let length_delimited_header =
                    u32::from_be_bytes(TryInto::<[u8; 4]>::try_into(&peek_buf[..4]).unwrap());
                let molecule_header =
                    u32::from_le_bytes(TryInto::<[u8; 4]>::try_into(&peek_buf[4..8]).unwrap());
                let rand_start =
                    u32::from_le_bytes(TryInto::<[u8; 4]>::try_into(&peek_buf[8..12]).unwrap());
                let rand_end =
                    u32::from_le_bytes(TryInto::<[u8; 4]>::try_into(&peek_buf[12..16]).unwrap());

                // The first twelve bytes of yamux's message's mode is fixed
                // it's bytes like follow:
                // | byte | byte | 2 byte | 4 byte | 4 byte | ...
                // |--|--|--|--|--|
                // | version | type | flags(big-end) | steam_id(big-end) | header_len(big-end) |...
                //
                // yamux version is fixed = 0x0
                // open window message type = 0x1, ping message type = 0x2
                // flags is Syn = 0x1
                // open window message stream id = 0x1(client standard implementation, but does not check, but can't be zero), ping message steam id = 0x0
                // header_len is not a fixed value.
                // It may be the ping_id or the window length value expressed in windowupdate.
                let yamux_version = peek_buf[0];
                let yamux_ty = peek_buf[1];
                let yamux_flags =
                    u16::from_be_bytes(TryInto::<[u8; 2]>::try_into(&peek_buf[2..4]).unwrap());
                let yamux_stream_id =
                    u32::from_be_bytes(TryInto::<[u8; 4]>::try_into(&peek_buf[4..8]).unwrap());

                if (length_delimited_header == molecule_header
                    && rand_start == 24
                    && rand_start < rand_end
                    && rand_end < molecule_header)
                    || (yamux_version == 0
                        && ((yamux_ty == 0x1 && yamux_stream_id != 0)
                            || (yamux_ty == 0x2 && yamux_stream_id == 0))
                        && yamux_flags == 0x1)
                {
                    upgrade_mode = UpgradeModeEnum::OnlyTcp;
                    continue;
                } else {
                    upgrade_mode = UpgradeModeEnum::OnlyTls;
                    continue;
                }
            }
            #[cfg(feature = "ws")]
            UpgradeModeEnum::TcpAndWs => {
                // Parse PROXY protocol first if from trusted proxy, then re-peek for HTTP/WS detection
                peek_buf = match maybe_parse_proxy_and_repeek(
                    &mut stream,
                    timeout,
                    &mut remote_address,
                    &trusted_proxies,
                    &mut proxy_parsed,
                    peek_buf,
                )
                .await
                {
                    Ok(buf) => buf,
                    Err(()) => return,
                };

                let mut headers = [httparse::EMPTY_HEADER; 16];
                let mut req = httparse::Request::new(&mut headers);

                match req.parse(&peek_buf) {
                    Ok(_) => {
                        upgrade_mode = UpgradeModeEnum::OnlyWs;
                        continue;
                    }
                    Err(_) => {
                        upgrade_mode = UpgradeModeEnum::OnlyTcp;
                        continue;
                    }
                }
            }
            #[cfg(all(feature = "ws", feature = "tls"))]
            UpgradeModeEnum::All => {
                // Parse PROXY protocol first if from trusted proxy, then re-peek for protocol detection
                peek_buf = match maybe_parse_proxy_and_repeek(
                    &mut stream,
                    timeout,
                    &mut remote_address,
                    &trusted_proxies,
                    &mut proxy_parsed,
                    peek_buf,
                )
                .await
                {
                    Ok(buf) => buf,
                    Err(()) => return,
                };

                let mut headers = [httparse::EMPTY_HEADER; 16];
                let mut req = httparse::Request::new(&mut headers);

                match req.parse(&peek_buf) {
                    Ok(_) => {
                        upgrade_mode = UpgradeModeEnum::OnlyWs;
                        continue;
                    }
                    Err(_) => {
                        upgrade_mode = UpgradeModeEnum::TcpAndTls;
                        continue;
                    }
                }
            }
        }
    }
}

/// Try to parse PROXY protocol from stream.
/// Returns Ok is successful.
async fn try_parse_proxy_protocol(
    stream: &mut TcpStream,
    timeout: Duration,
    remote_address: &mut SocketAddr,
) -> std::result::Result<(), ()> {
    match crate::runtime::timeout(timeout, parse_proxy_protocol(stream)).await {
        Ok(ProxyProtocolResult::Success(addr)) => {
            let addr = canonicalize_socket_addr(addr);
            debug!(
                "PROXY protocol parsed successfully: {} -> {}",
                remote_address, addr
            );
            *remote_address = addr;
            Ok(())
        }
        Ok(ProxyProtocolResult::NotProxyProtocol) => {
            debug!("Not a PROXY protocol connection from {}", remote_address);
            Ok(())
        }
        Ok(ProxyProtocolResult::Error(e)) => {
            log::warn!(
                "PROXY protocol parse error from trusted proxy {}: {}",
                remote_address,
                e
            );
            Err(())
        }
        Err(_) => {
            log::warn!(
                "PROXY protocol parse timeout from trusted proxy {}",
                remote_address
            );
            Err(())
        }
    }
}

/// Extract X-Forwarded-For from WebSocket HTTP upgrade request using peek
/// This function peeks the HTTP headers without consuming them, so the WebSocket
/// handshake can proceed normally afterwards.
///
/// # Security Warning
///
/// This function takes the FIRST IP from the X-Forwarded-For header chain.
/// In a multi-proxy setup (Client -> Proxy1 -> Proxy2 -> Server), a malicious
/// client could forge the first IP. For maximum security with multiple proxies,
/// you should know how many trusted proxies are in front of your server and
/// count from the right side of the chain.
///
/// Current behavior is suitable for single-proxy setups where only one trusted
/// proxy directly connects to the server.
#[cfg(feature = "ws")]
async fn extract_forwarded_for_from_ws_handshake(
    stream: &TcpStream,
    fallback_address: SocketAddr,
) -> SocketAddr {
    use std::net::IpAddr;

    // Peek enough bytes to read HTTP headers (4KB should be enough for most cases)
    let mut peek_buf = [0u8; 4096];
    let n = match stream.peek(&mut peek_buf).await {
        Ok(n) => n,
        Err(_) => return fallback_address,
    };

    // Parse HTTP request headers
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);

    if req.parse(&peek_buf[..n]).is_err() {
        return fallback_address;
    }

    // Look for X-Forwarded-For and X-Forwarded-Port headers
    let mut forwarded_ip: Option<IpAddr> = None;
    let mut forwarded_port: Option<u16> = None;

    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("x-forwarded-for") {
            if let Ok(value_str) = std::str::from_utf8(header.value) {
                // X-Forwarded-For can contain multiple IPs: "client, proxy1, proxy2"
                // We want the first one (the original client)
                if let Some(first_ip) = value_str.split(',').next() {
                    let ip_str = first_ip.trim();
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        forwarded_ip = Some(ip);
                    }
                }
            }
        } else if header.name.eq_ignore_ascii_case("x-forwarded-port") {
            if let Ok(value_str) = std::str::from_utf8(header.value) {
                // X-Forwarded-Port can also contain multiple ports, take the first one
                if let Some(first_port) = value_str.split(',').next() {
                    if let Ok(port) = first_port.trim().parse::<u16>() {
                        forwarded_port = Some(port);
                    }
                }
            }
        }
    }

    match forwarded_ip {
        Some(ip) => {
            // Use X-Forwarded-Port if available, otherwise fallback to the original port
            let ip = ip.to_canonical();
            let port = forwarded_port.unwrap_or(fallback_address.port());
            debug!("X-Forwarded-For header found: {}:{}", ip, port);
            SocketAddr::new(ip, port)
        }
        None => canonicalize_socket_addr(fallback_address),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "tls")]
    fn test_tls_acceptor() -> TlsAcceptor {
        TlsAcceptor::from(Arc::new(default_tls_server_config()))
    }

    async fn connected_tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[cfg(feature = "ws")]
    fn build_proxy_v2_ipv4_header(src_ip: [u8; 4], src_port: u16) -> Vec<u8> {
        let mut buf = Vec::with_capacity(28);
        buf.extend_from_slice(&[
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        ]);
        buf.push(0x21); // version 2, PROXY command
        buf.push(0x11); // AF_INET, STREAM
        buf.extend_from_slice(&12u16.to_be_bytes()); // addr_len = 12
        buf.extend_from_slice(&src_ip);
        buf.extend_from_slice(&[127, 0, 0, 1]);
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&8115u16.to_be_bytes());
        buf
    }

    #[test]
    fn test_is_trusted_proxy_canonicalizes_ipv4_mapped_ipv6() {
        let trusted_v4 = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        assert!(is_trusted_proxy(
            &trusted_v4,
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(is_trusted_proxy(&trusted_v4, "127.0.0.1".parse().unwrap()));
        assert!(is_trusted_proxy(&trusted_v4, "::1".parse().unwrap()));
        assert!(!is_trusted_proxy(
            &trusted_v4,
            "::ffff:10.0.0.2".parse().unwrap()
        ));

        let trusted_mapped = vec!["::ffff:10.0.0.1".parse().unwrap()];
        assert!(is_trusted_proxy(
            &trusted_mapped,
            "10.0.0.1".parse().unwrap()
        ));
        assert!(is_trusted_proxy(
            &trusted_mapped,
            "::ffff:10.0.0.1".parse().unwrap()
        ));
        assert!(!is_trusted_proxy(
            &trusted_mapped,
            "10.0.0.2".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn test_dual_stack_ipv4_mapped_proxy_tcp_parses_proxy_v1() {
        let (mut client, server) = connected_tcp_pair().await;
        let (tx, mut rx) = mpsc::channel(1);
        let trusted = Arc::new(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        let mapped_proxy_addr: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();

        let task = tokio::spawn(protocol_select(
            server,
            Duration::from_secs(5),
            UpgradeModeEnum::OnlyTcp,
            tx,
            mapped_proxy_addr,
            trusted,
            #[cfg(feature = "tls")]
            test_tls_acceptor(),
        ));

        let payload = b"0123456789abcdef";
        client
            .write_all(b"PROXY TCP4 198.51.100.7 127.0.0.1 40000 8115\r\n")
            .await
            .unwrap();
        client.write_all(payload).await.unwrap();

        let (addr, stream) = rx.next().await.expect("expected accepted TCP stream");
        assert_eq!(addr, "/ip4/198.51.100.7/tcp/40000".parse().unwrap());
        match stream {
            MultiStream::Tcp(mut tcp) => {
                let mut buf = [0u8; 16];
                tcp.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, payload);
            }
            _ => panic!("expected MultiStream::Tcp"),
        }
        task.await.unwrap();
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn test_dual_stack_ipv4_mapped_proxy_ws_extracts_xff() {
        let (mut client, server) = connected_tcp_pair().await;
        let (tx, mut rx) = mpsc::channel(1);
        let trusted = Arc::new(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        let mapped_proxy_addr: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();

        let task = tokio::spawn(protocol_select(
            server,
            Duration::from_secs(5),
            UpgradeModeEnum::TcpAndWs,
            tx,
            mapped_proxy_addr,
            trusted,
            #[cfg(feature = "tls")]
            test_tls_acceptor(),
        ));

        let ws_req = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "X-Forwarded-For: ::ffff:203.0.113.42\r\n",
            "X-Forwarded-Port: 44444\r\n",
            "\r\n"
        );
        client.write_all(ws_req.as_bytes()).await.unwrap();

        let (addr, stream) = rx.next().await.expect("expected accepted WS stream");
        assert_eq!(addr, "/ip4/203.0.113.42/tcp/44444/ws".parse().unwrap());
        assert!(matches!(stream, MultiStream::Ws(_)));
        task.await.unwrap();
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn test_tcp_and_ws_proxy_v1_and_v2_wrapped_websocket() {
        let trusted = Arc::new(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        let mapped_proxy_addr: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();
        let ws_req = concat!(
            "GET / HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "X-Forwarded-For: 1.2.3.4\r\n",
            "\r\n"
        );

        let mut cases: Vec<(UpgradeModeEnum, Vec<u8>, &str)> = vec![
            (
                UpgradeModeEnum::TcpAndWs,
                b"PROXY TCP4 203.0.113.9 127.0.0.1 41001 8115\r\n".to_vec(),
                "/ip4/203.0.113.9/tcp/41001/ws",
            ),
            (
                UpgradeModeEnum::TcpAndWs,
                build_proxy_v2_ipv4_header([203, 0, 113, 10], 41002),
                "/ip4/203.0.113.10/tcp/41002/ws",
            ),
            (
                UpgradeModeEnum::OnlyWs,
                build_proxy_v2_ipv4_header([203, 0, 113, 11], 41003),
                "/ip4/203.0.113.11/tcp/41003/ws",
            ),
        ];

        #[cfg(feature = "tls")]
        {
            cases.push((
                UpgradeModeEnum::All,
                b"PROXY TCP6 ::ffff:203.0.113.12 ::ffff:127.0.0.1 41004 8115\r\n".to_vec(),
                "/ip4/203.0.113.12/tcp/41004/ws",
            ));
            cases.push((
                UpgradeModeEnum::All,
                build_proxy_v2_ipv4_header([203, 0, 113, 13], 41005),
                "/ip4/203.0.113.13/tcp/41005/ws",
            ));
        }

        for (mode, proxy_header, expected_addr) in cases {
            let (mut client, server) = connected_tcp_pair().await;
            let (tx, mut rx) = mpsc::channel(1);
            let task = tokio::spawn(protocol_select(
                server,
                Duration::from_secs(5),
                mode,
                tx,
                mapped_proxy_addr,
                Arc::clone(&trusted),
                #[cfg(feature = "tls")]
                test_tls_acceptor(),
            ));

            client.write_all(&proxy_header).await.unwrap();
            client.write_all(ws_req.as_bytes()).await.unwrap();

            let (addr, stream) = rx.next().await.expect("expected accepted WS stream");
            assert_eq!(addr, expected_addr.parse().unwrap());
            assert!(matches!(stream, MultiStream::Ws(_)));
            task.await.unwrap();
        }
    }
}
