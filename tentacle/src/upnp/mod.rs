use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use futures::{StreamExt, channel::mpsc};
use log::debug;

use crate::{
    multiaddr::Multiaddr,
    utils::{is_reachable, multiaddr_to_socketaddr},
};

#[cfg(not(windows))]
use self::unix::get_local_net_state;
#[cfg(windows)]
use self::windows::get_local_net_state;

#[cfg(not(windows))]
mod unix;
#[cfg(windows)]
mod windows;

/// Maximum time spent on SSDP gateway discovery and fetching gateway XML descriptions.
const UPNP_SEARCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for a single SSDP UDP search response during discovery.
const UPNP_SINGLE_SEARCH_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time allowed for any single UPnP SOAP HTTP request (`get_external_ip`,
/// `add_port`, `remove_port`) or a full `clear()` sweep.
const UPNP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Lease duration requested when the gateway only supports timed port leases.
const UPNP_LEASE_DURATION_SECS: u32 = 60;
/// Renewal period for timed port leases.
const UPNP_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(40);
/// Bounded capacity for non-blocking UPnP commands sent from `Service` / `InnerService`.
const UPNP_COMMAND_CHANNEL_SIZE: usize = 64;

#[derive(Copy, Clone, Debug)]
pub struct Network {
    /// local address
    address: Ipv4Addr,
    /// subnet mask
    net_mask: Ipv4Addr,
}

#[derive(Debug)]
enum UpnpCommand {
    Register(SocketAddr),
    Remove(SocketAddr),
    Clear,
}

struct UpnpConfig {
    search_options: Option<igd::SearchOptions>,
    search_timeout: Duration,
    request_timeout: Duration,
    lease_renew_interval: Duration,
    #[cfg(test)]
    local_net_override: Option<Network>,
}

impl Default for UpnpConfig {
    fn default() -> Self {
        Self {
            search_options: Some(igd::SearchOptions {
                timeout: Some(UPNP_SEARCH_TIMEOUT),
                single_search_timeout: Some(UPNP_SINGLE_SEARCH_TIMEOUT),
                ..Default::default()
            }),
            search_timeout: UPNP_SEARCH_TIMEOUT,
            request_timeout: UPNP_REQUEST_TIMEOUT,
            lease_renew_interval: UPNP_LEASE_RENEW_INTERVAL,
            #[cfg(test)]
            local_net_override: None,
        }
    }
}

/// Non-blocking handle to an isolated background UPnP worker task.
///
/// All SSDP discovery and SOAP/HTTP requests run asynchronously inside the
/// background worker with bounded timeouts so `Service::new()`, `Service::listen()`,
/// `InnerService::run()`, shutdown, and `Drop` never block on gateway I/O.
pub struct IgdClient {
    sender: mpsc::Sender<UpnpCommand>,
    worker: Option<UpnpWorker>,
}

impl IgdClient {
    /// Create a new UPnP handle without performing any network I/O or spawning
    /// a task yet (safe to call before entering a Tokio runtime).
    pub fn new() -> Self {
        Self::with_config(UpnpConfig::default())
    }

    fn with_config(config: UpnpConfig) -> Self {
        let (sender, receiver) = mpsc::channel(UPNP_COMMAND_CHANNEL_SIZE);
        Self {
            sender,
            worker: Some(UpnpWorker::new(receiver, config)),
        }
    }

    /// Spawn the background UPnP worker task on the active async runtime.
    /// Idempotent: calling more than once is a no-op.
    pub fn spawn(&mut self) {
        if let Some(worker) = self.worker.take() {
            crate::runtime::spawn(worker.run());
        }
    }

    /// Queue a listening address for UPnP port mapping without blocking.
    pub fn register(&mut self, address: &Multiaddr) {
        if let Some(addr) = multiaddr_to_socketaddr(address) {
            if addr.ip().is_loopback() || addr.ip().is_multicast() {
                return;
            }
            if let Err(err) = self.sender.try_send(UpnpCommand::Register(addr)) {
                debug!("enqueue upnp register ({}) failed: {:?}", addr, err);
            }
        }
    }

    /// Queue removal of a previously registered UPnP port mapping without blocking.
    pub fn remove(&mut self, address: &Multiaddr) {
        if let Some(addr) = multiaddr_to_socketaddr(address) {
            if addr.ip().is_loopback() || addr.ip().is_multicast() {
                return;
            }
            if let Err(err) = self.sender.try_send(UpnpCommand::Remove(addr)) {
                debug!("enqueue upnp remove ({}) failed: {:?}", addr, err);
            }
        }
    }

    /// Queue best-effort cleanup of all registered UPnP port mappings without blocking.
    pub fn clear(&mut self) {
        if let Err(err) = self.sender.try_send(UpnpCommand::Clear) {
            debug!("enqueue upnp clear failed: {:?}", err);
        }
    }
}

struct UpnpWorker {
    receiver: mpsc::Receiver<UpnpCommand>,
    config: UpnpConfig,
    only_leases_support: bool,
    succeeded: HashSet<SocketAddr>,
    leases: HashMap<SocketAddr, Option<Instant>>,
}

impl UpnpWorker {
    fn new(receiver: mpsc::Receiver<UpnpCommand>, config: UpnpConfig) -> Self {
        Self {
            receiver,
            config,
            only_leases_support: false,
            succeeded: HashSet::default(),
            leases: HashMap::default(),
        }
    }

    async fn run(mut self) {
        let mut pending_addrs = HashSet::new();
        let Some((gateway, state)) = self.discover_while_buffering(&mut pending_addrs).await else {
            return;
        };

        for addr in pending_addrs {
            self.register_addr(&gateway, state, addr).await;
        }

        loop {
            let renew_delay = self.next_lease_renew_delay();
            let has_leases = renew_delay.is_some();
            let sleep_dur = renew_delay.unwrap_or(self.config.lease_renew_interval);

            tokio::select! {
                cmd = self.receiver.next() => {
                    match cmd {
                        Some(UpnpCommand::Register(addr)) => {
                            self.register_addr(&gateway, state, addr).await;
                        }
                        Some(UpnpCommand::Remove(addr)) => {
                            self.remove_addr(&gateway, addr).await;
                        }
                        Some(UpnpCommand::Clear) => {
                            self.clear_all(&gateway).await;
                        }
                        None => {
                            self.clear_all(&gateway).await;
                            break;
                        }
                    }
                }
                _ = crate::runtime::delay_for(sleep_dur), if has_leases => {
                    self.renew_leases(&gateway, state).await;
                }
            }
        }
    }

    /// Run bounded SSDP discovery + `get_external_ip` while concurrently
    /// collecting `Register`/`Remove` commands and honouring immediate `Clear`
    /// or shutdown (`None`).
    async fn discover_while_buffering(
        &mut self,
        pending_addrs: &mut HashSet<SocketAddr>,
    ) -> Option<(igd::aio::Gateway<igd::aio::tokio::Tokio>, Network)> {
        let search_options = self.config.search_options.take()?;
        let search_timeout = self.config.search_timeout;
        let request_timeout = self.config.request_timeout;
        #[cfg(test)]
        let local_net_override = self.config.local_net_override;

        let discover_fut = discover_gateway(
            search_options,
            search_timeout,
            request_timeout,
            #[cfg(test)]
            local_net_override,
        );
        tokio::pin!(discover_fut);

        loop {
            tokio::select! {
                result = &mut discover_fut => {
                    return result;
                }
                cmd = self.receiver.next() => {
                    match cmd {
                        Some(UpnpCommand::Register(addr)) => {
                            pending_addrs.insert(addr);
                        }
                        Some(UpnpCommand::Remove(addr)) => {
                            pending_addrs.remove(&addr);
                        }
                        Some(UpnpCommand::Clear) => {
                            pending_addrs.clear();
                        }
                        None => {
                            // Service shut down or dropped before discovery finished;
                            // dropping `discover_fut` cancels any in-flight I/O immediately.
                            return None;
                        }
                    }
                }
            }
        }
    }

    fn next_lease_renew_delay(&self) -> Option<Duration> {
        if self.leases.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut min_remaining = self.config.lease_renew_interval;
        for last in self.leases.values() {
            match last {
                None => return Some(Duration::ZERO),
                Some(ts) => {
                    let elapsed = now.saturating_duration_since(*ts);
                    let remaining = self.config.lease_renew_interval.saturating_sub(elapsed);
                    if remaining < min_remaining {
                        min_remaining = remaining;
                    }
                }
            }
        }
        Some(min_remaining)
    }

    async fn register_addr(
        &mut self,
        gateway: &igd::aio::Gateway<igd::aio::tokio::Tokio>,
        state: Network,
        addr: SocketAddr,
    ) {
        // filter duplication
        if self.succeeded.contains(&addr) || self.leases.contains_key(&addr) {
            return;
        }

        if addr.ip().is_loopback() || addr.ip().is_multicast() {
            return;
        }

        if self.only_leases_support {
            self.leases.insert(addr, None);
            self.renew_leases(gateway, state).await;
            return;
        }

        // Try to register permanently
        let local_addr: SocketAddr = SocketAddrV4::new(state.address, addr.port()).into();
        match run_with_timeout(
            self.config.request_timeout,
            gateway.add_port(
                igd::PortMappingProtocol::TCP,
                addr.port(),
                local_addr,
                0, // forever
                "p2p",
            ),
        )
        .await
        {
            Some(Ok(())) => {
                self.succeeded.insert(addr);
            }
            Some(Err(igd::AddPortError::OnlyPermanentLeasesSupported)) => {
                self.only_leases_support = true;
                self.leases.insert(addr, None);
                self.renew_leases(gateway, state).await;
            }
            Some(Err(err)) => {
                debug!("register upnp error: {:?}", err);
            }
            None => {
                debug!("register upnp timed out for {}", addr);
            }
        }
    }

    async fn remove_addr(
        &mut self,
        gateway: &igd::aio::Gateway<igd::aio::tokio::Tokio>,
        addr: SocketAddr,
    ) {
        if self.succeeded.remove(&addr) || self.leases.remove(&addr).is_some() {
            let _ignore = run_with_timeout(
                self.config.request_timeout,
                gateway.remove_port(igd::PortMappingProtocol::TCP, addr.port()),
            )
            .await;
        }
    }

    async fn renew_leases(
        &mut self,
        gateway: &igd::aio::Gateway<igd::aio::tokio::Tokio>,
        state: Network,
    ) {
        let due_addrs: Vec<SocketAddr> = self
            .leases
            .iter()
            .filter_map(|(&addr, interval)| {
                let due = interval
                    .map(|inner| {
                        Instant::now().saturating_duration_since(inner)
                            >= self.config.lease_renew_interval
                    })
                    .unwrap_or(true);
                due.then_some(addr)
            })
            .collect();

        for addr in due_addrs {
            let local_addr: SocketAddr = SocketAddrV4::new(state.address, addr.port()).into();
            if run_with_timeout(
                self.config.request_timeout,
                gateway.add_port(
                    igd::PortMappingProtocol::TCP,
                    addr.port(),
                    local_addr,
                    UPNP_LEASE_DURATION_SECS,
                    "p2p",
                ),
            )
            .await
            .is_none()
            {
                debug!("renew upnp lease timed out for {}", addr);
            }
            if let Some(slot) = self.leases.get_mut(&addr) {
                *slot = Some(Instant::now());
            }
        }
    }

    async fn clear_all(&mut self, gateway: &igd::aio::Gateway<igd::aio::tokio::Tokio>) {
        let addrs: Vec<SocketAddr> = self
            .succeeded
            .drain()
            .chain(self.leases.drain().map(|item| item.0))
            .collect();

        if addrs.is_empty() {
            return;
        }

        // Bound the entire cleanup sweep so a stalled gateway cannot keep the
        // background task alive indefinitely across many registered ports.
        let _ignore = run_with_timeout(self.config.request_timeout, async {
            for addr in addrs {
                let _ignore = gateway
                    .remove_port(igd::PortMappingProtocol::TCP, addr.port())
                    .await;
            }
        })
        .await;
    }
}

async fn discover_gateway(
    search_options: igd::SearchOptions,
    search_timeout: Duration,
    request_timeout: Duration,
    #[cfg(test)] local_net_override: Option<Network>,
) -> Option<(igd::aio::Gateway<igd::aio::tokio::Tokio>, Network)> {
    let gateway = match run_with_timeout(
        search_timeout,
        igd::aio::tokio::search_gateway(search_options),
    )
    .await
    {
        None => {
            debug!("get gateway timed out");
            return None;
        }
        Some(Err(err)) => {
            debug!("get gateway error: {:?}", err);
            return None;
        }
        Some(Ok(gateway)) => {
            // if gateway address is public, don't need upnp, disable it
            if is_reachable(gateway.addr.ip()) {
                return None;
            }

            match run_with_timeout(request_timeout, gateway.get_external_ip()).await {
                Some(Ok(ip)) => {
                    if is_reachable(ip) {
                        gateway
                    } else {
                        // if route external ip is not public,
                        // upnp cannot traverse a multi-layer NAT network,
                        // just disable it
                        return None;
                    }
                }
                Some(Err(err)) => {
                    debug!("get external ip error: {:?}", err);
                    return None;
                }
                None => {
                    debug!("get external ip timed out");
                    return None;
                }
            }
        }
    };

    #[cfg(test)]
    if let Some(state) = local_net_override {
        return Some((gateway, state));
    }

    let state = get_local_net_state().ok().and_then(|networks| {
        networks.into_iter().find(|network| {
            if let std::net::IpAddr::V4(ip) = gateway.addr.ip() {
                in_same_subnet(network.address, ip, network.net_mask)
            } else {
                false
            }
        })
    })?;

    Some((gateway, state))
}

async fn run_with_timeout<F, T>(duration: Duration, fut: F) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        biased;
        res = fut => Some(res),
        _ = crate::runtime::delay_for(duration) => None,
    }
}

/// Return `true` if two addresses are in the same subnet
fn in_same_subnet(addr1: Ipv4Addr, addr2: Ipv4Addr, subnet_mask: Ipv4Addr) -> bool {
    addr1
        .octets()
        .iter()
        .zip(subnet_mask.octets().iter())
        .map(|(o1, o2)| o1 & o2)
        .eq(addr2
            .octets()
            .iter()
            .zip(subnet_mask.octets().iter())
            .map(|(o1, o2)| o1 & o2))
}

#[cfg(test)]
mod test {
    use super::{IgdClient, Network, UpnpConfig, in_same_subnet};
    use crate::{builder::ServiceBuilder, multiaddr::Multiaddr};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        sync::Notify,
    };

    const ROOT_DESC_XML: &str = r#"<?xml version="1.0"?>
<root>
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <SCPDURL>/scpd.xml</SCPDURL>
        <controlURL>/ctl/IPConn</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;

    const SCPD_XML: &str = r#"<?xml version="1.0"?>
<scpd>
  <actionList>
    <action>
      <name>AddPortMapping</name>
      <argumentList>
        <argument><name>NewRemoteHost</name><direction>in</direction></argument>
        <argument><name>NewExternalPort</name><direction>in</direction></argument>
        <argument><name>NewProtocol</name><direction>in</direction></argument>
        <argument><name>NewInternalPort</name><direction>in</direction></argument>
        <argument><name>NewInternalClient</name><direction>in</direction></argument>
        <argument><name>NewEnabled</name><direction>in</direction></argument>
        <argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
        <argument><name>NewLeaseDuration</name><direction>in</direction></argument>
      </argumentList>
    </action>
    <action>
      <name>DeletePortMapping</name>
      <argumentList>
        <argument><name>NewRemoteHost</name><direction>in</direction></argument>
        <argument><name>NewExternalPort</name><direction>in</direction></argument>
        <argument><name>NewProtocol</name><direction>in</direction></argument>
      </argumentList>
    </action>
  </actionList>
</scpd>"#;

    const EXTERNAL_IP_XML: &str = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
      <NewExternalIPAddress>93.184.216.34</NewExternalIPAddress>
    </u:GetExternalIPAddressResponse>
  </s:Body>
</s:Envelope>"#;

    const ONLY_LEASES_FAULT_XML: &str = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <s:Fault>
      <detail>
        <UPnPError>
          <errorCode>725</errorCode>
          <errorDescription>OnlyPermanentLeasesSupported</errorDescription>
        </UPnPError>
      </detail>
    </s:Fault>
  </s:Body>
</s:Envelope>"#;

    const ADD_PORT_OK_XML: &str = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1" />
  </s:Body>
</s:Envelope>"#;

    const DELETE_PORT_OK_XML: &str = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1" />
  </s:Body>
</s:Envelope>"#;

    fn http_response(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let mut content_length = 0usize;
        let mut header_end = None;
        loop {
            let n = match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_length
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_mock_ssdp(http_addr: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ssdp_addr = udp.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((_n, peer)) = udp.recv_from(&mut buf).await {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nLOCATION: http://{http_addr}/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
                );
                let _ignore = udp.send_to(resp.as_bytes(), peer).await;
            }
        });
        (ssdp_addr, handle)
    }

    fn test_upnp_config(
        ssdp_addr: SocketAddr,
        search_timeout: Duration,
        request_timeout: Duration,
        lease_renew_interval: Duration,
    ) -> UpnpConfig {
        UpnpConfig {
            search_options: Some(igd::SearchOptions {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                broadcast_address: ssdp_addr,
                timeout: Some(search_timeout),
                single_search_timeout: Some(search_timeout),
            }),
            search_timeout,
            request_timeout,
            lease_renew_interval,
            local_net_override: Some(Network {
                address: Ipv4Addr::new(192, 168, 1, 10),
                net_mask: Ipv4Addr::new(255, 255, 255, 0),
            }),
        }
    }

    #[test]
    fn test_is_same_subnet() {
        // valid test
        vec![
            ("202.194.128.9", "202.194.128.14", "255.255.255.0"),
            ("220.230.1.1", "220.255.230.1", "255.192.0.0"),
            ("100.0.0.1", "100.0.0.100", "255.255.255.128"),
            ("100.200.2.100", "100.200.14.230", "255.255.240.0"),
            ("10.50.100.100", "10.50.200.70", "255.255.0.0"),
        ]
        .into_iter()
        .map(|(a, b, c)| (a.parse().unwrap(), b.parse().unwrap(), c.parse().unwrap()))
        .for_each(|(a, b, c)| assert!(in_same_subnet(a, b, c)));

        // invalid test
        vec![
            ("202.194.128.9", "202.193.128.14", "255.255.255.0"),
            ("220.230.1.1", "220.0.230.1", "255.192.0.0"),
            ("100.0.0.1", "100.200.0.100", "255.255.255.128"),
            ("100.200.2.100", "100.100.14.230", "255.255.240.0"),
            ("10.50.100.100", "10.0.0.70", "255.255.0.0"),
        ]
        .into_iter()
        .map(|(a, b, c)| (a.parse().unwrap(), b.parse().unwrap(), c.parse().unwrap()))
        .for_each(|(a, b, c)| assert!(!in_same_subnet(a, b, c)));
    }

    /// A malicious LAN gateway that accepts `AddPortMapping` and drips 1 byte every 50ms
    /// (Slowloris) must never block `IgdClient` callers and must be cancelled when
    /// `request_timeout` elapses, closing the TCP connection cleanly.
    #[tokio::test]
    async fn test_upnp_slowloris_soap_tarpit_times_out_and_does_not_block_caller() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let (ssdp_addr, ssdp_task) = spawn_mock_ssdp(http_addr).await;

        let tarpit_hit = Arc::new(Notify::new());
        let tarpit_closed = Arc::new(Notify::new());
        let tarpit_hit_clone = Arc::clone(&tarpit_hit);
        let tarpit_closed_clone = Arc::clone(&tarpit_closed);

        let http_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tarpit_hit = Arc::clone(&tarpit_hit_clone);
                let tarpit_closed = Arc::clone(&tarpit_closed_clone);
                tokio::spawn(async move {
                    let req = read_http_request(&mut stream).await;
                    if req.starts_with("GET /rootDesc.xml") {
                        let _ignore = stream
                            .write_all(&http_response("200 OK", ROOT_DESC_XML))
                            .await;
                    } else if req.starts_with("GET /scpd.xml") {
                        let _ignore = stream.write_all(&http_response("200 OK", SCPD_XML)).await;
                    } else if req.contains("GetExternalIPAddress") {
                        let _ignore = stream
                            .write_all(&http_response("200 OK", EXTERNAL_IP_XML))
                            .await;
                    } else if req.contains("AddPortMapping") {
                        tarpit_hit.notify_one();
                        // Drip-feed headers/body bytes forever until the client cancels & closes.
                        let _ignore = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n")
                            .await;
                        loop {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            if stream.write_all(b" ").await.is_err() {
                                tarpit_closed.notify_one();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let config = test_upnp_config(
            ssdp_addr,
            Duration::from_secs(2),
            Duration::from_millis(200),
            Duration::from_secs(40),
        );
        let t0 = Instant::now();
        let mut client = IgdClient::with_config(config);
        client.spawn();
        let listen_addr: Multiaddr = "/ip4/192.168.1.10/tcp/8115".parse().unwrap();
        client.register(&listen_addr);
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "IgdClient::new/spawn/register must not block caller"
        );

        // Wait for the Slowloris endpoint to receive AddPortMapping and then observe
        // client-side cancellation/close well within 1.5s (timeout is 200ms).
        tokio::time::timeout(Duration::from_secs(3), tarpit_hit.notified())
            .await
            .expect("mock gateway did not receive AddPortMapping");
        tokio::time::timeout(Duration::from_secs(2), tarpit_closed.notified())
            .await
            .expect("Slowloris SOAP request was not cancelled by request_timeout");

        let t_drop = Instant::now();
        client.clear();
        drop(client);
        assert!(
            t_drop.elapsed() < Duration::from_millis(50),
            "IgdClient::clear/drop must not block caller"
        );

        ssdp_task.abort();
        http_task.abort();
    }

    /// Dropping `IgdClient` while SSDP/XML discovery is stuck on a blackholed HTTP server
    /// must immediately cancel discovery and close the TCP connection instead of waiting
    /// for the full `search_timeout`.
    #[tokio::test]
    async fn test_upnp_tarpitted_ssdp_discovery_cancelled_immediately_on_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let (ssdp_addr, ssdp_task) = spawn_mock_ssdp(http_addr).await;

        let accepted = Arc::new(Notify::new());
        let closed = Arc::new(Notify::new());
        let accepted_clone = Arc::clone(&accepted);
        let closed_clone = Arc::clone(&closed);

        let http_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                accepted_clone.notify_one();
                // Read until peer closes the TCP connection without ever replying.
                let mut buf = [0u8; 512];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            closed_clone.notify_one();
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            }
        });

        let config = test_upnp_config(
            ssdp_addr,
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(40),
        );
        let mut client = IgdClient::with_config(config);
        client.spawn();

        tokio::time::timeout(Duration::from_secs(3), accepted.notified())
            .await
            .expect("mock HTTP server never received rootDesc.xml request");

        let t_drop = Instant::now();
        drop(client);
        assert!(t_drop.elapsed() < Duration::from_millis(50));

        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("in-flight discovery HTTP request was not cancelled on IgdClient drop");

        ssdp_task.abort();
        http_task.abort();
    }

    /// End-to-end verification of `OnlyPermanentLeasesSupported` fallback, autonomous
    /// background lease renewal, and `DeletePortMapping` on `clear()`.
    #[tokio::test]
    async fn test_upnp_lease_renewal_and_clear_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let (ssdp_addr, ssdp_task) = spawn_mock_ssdp(http_addr).await;

        let permanent_attempts = Arc::new(AtomicUsize::new(0));
        let lease_adds = Arc::new(AtomicUsize::new(0));
        let deletes = Arc::new(AtomicUsize::new(0));
        let lease_renewed = Arc::new(Notify::new());
        let deleted_notify = Arc::new(Notify::new());

        let perm_c = Arc::clone(&permanent_attempts);
        let lease_c = Arc::clone(&lease_adds);
        let del_c = Arc::clone(&deletes);
        let renew_n = Arc::clone(&lease_renewed);
        let del_n = Arc::clone(&deleted_notify);

        let http_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let perm_c = Arc::clone(&perm_c);
                let lease_c = Arc::clone(&lease_c);
                let del_c = Arc::clone(&del_c);
                let renew_n = Arc::clone(&renew_n);
                let del_n = Arc::clone(&del_n);
                tokio::spawn(async move {
                    let req = read_http_request(&mut stream).await;
                    if req.starts_with("GET /rootDesc.xml") {
                        let _ignore = stream
                            .write_all(&http_response("200 OK", ROOT_DESC_XML))
                            .await;
                    } else if req.starts_with("GET /scpd.xml") {
                        let _ignore = stream.write_all(&http_response("200 OK", SCPD_XML)).await;
                    } else if req.contains("GetExternalIPAddress") {
                        let _ignore = stream
                            .write_all(&http_response("200 OK", EXTERNAL_IP_XML))
                            .await;
                    } else if req.contains("AddPortMapping") {
                        if req.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                            perm_c.fetch_add(1, Ordering::SeqCst);
                            let _ignore = stream
                                .write_all(&http_response(
                                    "500 Internal Server Error",
                                    ONLY_LEASES_FAULT_XML,
                                ))
                                .await;
                        } else {
                            let count = lease_c.fetch_add(1, Ordering::SeqCst) + 1;
                            let _ignore = stream
                                .write_all(&http_response("200 OK", ADD_PORT_OK_XML))
                                .await;
                            if count >= 2 {
                                renew_n.notify_one();
                            }
                        }
                    } else if req.contains("DeletePortMapping") {
                        del_c.fetch_add(1, Ordering::SeqCst);
                        let _ignore = stream
                            .write_all(&http_response("200 OK", DELETE_PORT_OK_XML))
                            .await;
                        del_n.notify_one();
                    }
                });
            }
        });

        let config = test_upnp_config(
            ssdp_addr,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(120),
        );
        let mut client = IgdClient::with_config(config);
        client.spawn();
        let listen_addr: Multiaddr = "/ip4/192.168.1.10/tcp/8116".parse().unwrap();
        client.register(&listen_addr);

        // Worker must fall back to timed leases and autonomously renew at least once.
        tokio::time::timeout(Duration::from_secs(3), lease_renewed.notified())
            .await
            .expect("UPnP background worker did not renew timed lease");
        assert_eq!(permanent_attempts.load(Ordering::SeqCst), 1);
        assert!(lease_adds.load(Ordering::SeqCst) >= 2);

        client.clear();
        tokio::time::timeout(Duration::from_secs(3), deleted_notify.notified())
            .await
            .expect("UPnP background worker did not send DeletePortMapping on clear()");
        assert_eq!(deletes.load(Ordering::SeqCst), 1);

        drop(client);
        ssdp_task.abort();
        http_task.abort();
    }

    /// Building `Service` with `upnp(true)` outside a Tokio runtime must neither panic nor
    /// block on SSDP discovery, and `Service::run` + `shutdown` must complete promptly.
    #[test]
    fn test_service_with_upnp_builds_outside_runtime_and_shuts_down_promptly() {
        let t0 = Instant::now();
        let mut service: crate::service::Service<_, crate::secio::NoopKeyProvider> =
            ServiceBuilder::default().upnp(true).forever(true).build(());
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "Service::new with upnp(true) must not block on SSDP"
        );

        let control = service.control().clone();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let _addr = service
                .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
                .await
                .unwrap();
            let task = tokio::spawn(async move {
                service.run().await;
                ran_clone.store(true, Ordering::SeqCst);
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            let t_shutdown = Instant::now();
            control.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("Service::run with upnp(true) stalled on shutdown")
                .unwrap();
            assert!(
                t_shutdown.elapsed() < Duration::from_secs(1),
                "shutdown must not wait for UPnP SSDP timeout"
            );
        });
        assert!(ran.load(Ordering::SeqCst));
    }
}
