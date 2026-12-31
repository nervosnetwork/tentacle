mod tls_common;

use std::str::FromStr;
use std::time::Duration;

use futures::StreamExt;
use futures::channel::mpsc;
use tentacle::{
    ProtocolId, async_trait,
    builder::{MetaBuilder, ServiceBuilder},
    context::{ProtocolContext, ProtocolContextMutRef, ServiceContext},
    error::DialerErrorKind,
    multiaddr::{Multiaddr, Protocol},
    secio::SecioKeyPair,
    service::{ProtocolMeta, Service, ServiceError, ServiceEvent, TargetProtocol},
    traits::{ServiceHandle, ServiceProtocol},
    utils::multiaddr_to_socketaddr,
};

const PROTO_1: ProtocolId = ProtocolId::new(1);
const PROTO_2: ProtocolId = ProtocolId::new(2);

struct TestProto {
    tx: mpsc::UnboundedSender<ProtocolId>,
}

#[async_trait]
impl ServiceProtocol for TestProto {
    async fn init(&mut self, _context: &mut ProtocolContext) {}

    async fn connected(&mut self, context: ProtocolContextMutRef<'_>, _version: &str) {
        let _ignore = self.tx.unbounded_send(context.proto_id);
    }
}

enum Observed {
    SessionOpen(Multiaddr),
    DialerError(Multiaddr, DialerErrorKind),
}

struct TestServiceHandle {
    tx: mpsc::UnboundedSender<Observed>,
}

#[async_trait]
impl ServiceHandle for TestServiceHandle {
    async fn handle_error(&mut self, _context: &mut ServiceContext, error: ServiceError) {
        if let ServiceError::DialerError { address, error } = error {
            let _ignore = self
                .tx
                .unbounded_send(Observed::DialerError(address, error));
        }
    }

    async fn handle_event(&mut self, _context: &mut ServiceContext, event: ServiceEvent) {
        if let ServiceEvent::SessionOpen { session_context } = event {
            let _ignore = self
                .tx
                .unbounded_send(Observed::SessionOpen(session_context.address.clone()));
        }
    }
}

fn build_meta(id: ProtocolId, tx: mpsc::UnboundedSender<ProtocolId>) -> ProtocolMeta {
    MetaBuilder::new()
        .id(id)
        .service_handle(move || {
            let handle = Box::new(TestProto { tx: tx.clone() });
            tentacle::service::ProtocolHandle::Callback(handle)
        })
        .build()
}

fn build_service(
    key: SecioKeyPair,
    proto_tx: mpsc::UnboundedSender<ProtocolId>,
    event_tx: mpsc::UnboundedSender<Observed>,
) -> Service<TestServiceHandle, SecioKeyPair> {
    ServiceBuilder::default()
        .insert_protocol(build_meta(PROTO_1, proto_tx.clone()))
        .insert_protocol(build_meta(PROTO_2, proto_tx))
        .handshake_type(key.into())
        .forever(true)
        .build(TestServiceHandle { tx: event_tx })
}

fn tcp_port(addr: &Multiaddr) -> u16 {
    addr.iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("tcp port present")
}

#[tokio::test]
async fn test_dns4_tcp_dial_populates_resolved_ip_and_opens_target_protocol() {
    let server_key = SecioKeyPair::secp256k1_generated();
    let server_peer_id = server_key.peer_id();
    let (srv_proto_tx, _srv_proto_rx) = mpsc::unbounded();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded();
    let mut server = build_service(server_key, srv_proto_tx, srv_ev_tx);
    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();
    let port = tcp_port(&listen_addr);
    let server_ctrl = server.control().clone();
    let server_task = tokio::spawn(async move { server.run().await });

    let client_key = SecioKeyPair::secp256k1_generated();
    let (cli_proto_tx, mut cli_proto_rx) = mpsc::unbounded();
    let (cli_ev_tx, mut cli_ev_rx) = mpsc::unbounded();
    let mut client = build_service(client_key, cli_proto_tx, cli_ev_tx);
    let client_ctrl = client.control().clone();

    let dns_addr = Multiaddr::from_str(&format!(
        "/dns4/127.0.0.1/tcp/{}/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    client
        .dial(dns_addr, TargetProtocol::Single(PROTO_1))
        .await
        .unwrap();
    let client_task = tokio::spawn(async move { client.run().await });

    let opened_addr = match tokio::time::timeout(Duration::from_secs(5), cli_ev_rx.next())
        .await
        .expect("timed out waiting for SessionOpen")
        .expect("event channel closed")
    {
        Observed::SessionOpen(addr) => addr,
        Observed::DialerError(addr, err) => {
            panic!("unexpected dialer error for {}: {:?}", addr, err)
        }
    };

    let expected_resolved = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/{}/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    assert_eq!(opened_addr, expected_resolved);
    assert_eq!(
        multiaddr_to_socketaddr(&opened_addr),
        Some(format!("127.0.0.1:{}", port).parse().unwrap())
    );

    // Only PROTO_1 must be opened, proving dial_protocols matched the original /dns4 key.
    let opened_proto = tokio::time::timeout(Duration::from_secs(5), cli_proto_rx.next())
        .await
        .expect("timed out waiting for protocol open")
        .expect("proto channel closed");
    assert_eq!(opened_proto, PROTO_1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli_proto_rx.next())
            .await
            .is_err(),
        "unexpected second protocol opened (dial_protocols lookup missed)"
    );

    let _ignore = client_ctrl.shutdown().await;
    let _ignore = server_ctrl.shutdown().await;
    let _ignore = client_task.await;
    let _ignore = server_task.await;
}

#[tokio::test]
async fn test_dns4_control_dial_resolves_ip_and_cleans_up_on_peer_id_mismatch() {
    let server_key = SecioKeyPair::secp256k1_generated();
    let server_peer_id = server_key.peer_id();
    let wrong_peer_id = SecioKeyPair::secp256k1_generated().peer_id();
    let (srv_proto_tx, _srv_proto_rx) = mpsc::unbounded();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded();
    let mut server = build_service(server_key, srv_proto_tx, srv_ev_tx);
    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();
    let port = tcp_port(&listen_addr);
    let server_ctrl = server.control().clone();
    let server_task = tokio::spawn(async move { server.run().await });

    let client_key = SecioKeyPair::secp256k1_generated();
    let (cli_proto_tx, mut cli_proto_rx) = mpsc::unbounded();
    let (cli_ev_tx, mut cli_ev_rx) = mpsc::unbounded();
    let mut client = build_service(client_key, cli_proto_tx, cli_ev_tx);
    let client_ctrl = client.control().clone();
    let client_task = tokio::spawn(async move { client.run().await });

    // 1. Dial with mismatched peer ID via ServiceAsyncControl::dial (InnerService::dial_inner).
    let wrong_dns_addr = Multiaddr::from_str(&format!(
        "/dns4/127.0.0.1/tcp/{}/p2p/{}",
        port,
        wrong_peer_id.to_base58()
    ))
    .unwrap();
    client_ctrl
        .dial(wrong_dns_addr.clone(), TargetProtocol::Single(PROTO_2))
        .await
        .unwrap();

    match tokio::time::timeout(Duration::from_secs(5), cli_ev_rx.next())
        .await
        .expect("timed out waiting for PeerIdNotMatch")
        .expect("event channel closed")
    {
        Observed::DialerError(addr, DialerErrorKind::PeerIdNotMatch) => {
            assert_eq!(addr, wrong_dns_addr);
        }
        Observed::DialerError(addr, other) => {
            panic!("expected PeerIdNotMatch for {}, got {:?}", addr, other)
        }
        Observed::SessionOpen(addr) => {
            panic!("unexpected SessionOpen for mismatched peer: {}", addr)
        }
    }

    // 2. Dial with the correct peer ID and Single(PROTO_2) via ServiceAsyncControl::dial.
    let good_dns_addr = Multiaddr::from_str(&format!(
        "/dns4/127.0.0.1/tcp/{}/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    client_ctrl
        .dial(good_dns_addr, TargetProtocol::Single(PROTO_2))
        .await
        .unwrap();

    let opened_addr = match tokio::time::timeout(Duration::from_secs(5), cli_ev_rx.next())
        .await
        .expect("timed out waiting for SessionOpen")
        .expect("event channel closed")
    {
        Observed::SessionOpen(addr) => addr,
        Observed::DialerError(addr, err) => {
            panic!("unexpected dialer error for {}: {:?}", addr, err)
        }
    };

    let expected_resolved = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/{}/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    assert_eq!(opened_addr, expected_resolved);

    let opened_proto = tokio::time::timeout(Duration::from_secs(5), cli_proto_rx.next())
        .await
        .expect("timed out waiting for PROTO_2")
        .expect("proto channel closed");
    assert_eq!(opened_proto, PROTO_2);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli_proto_rx.next())
            .await
            .is_err(),
        "unexpected second protocol opened"
    );

    let _ignore = client_ctrl.shutdown().await;
    let _ignore = server_ctrl.shutdown().await;
    let _ignore = client_task.await;
    let _ignore = server_task.await;
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn test_dns4_ws_dial_populates_resolved_ip_with_ws_suffix() {
    let server_key = SecioKeyPair::secp256k1_generated();
    let server_peer_id = server_key.peer_id();
    let (srv_proto_tx, _srv_proto_rx) = mpsc::unbounded();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded();
    let mut server = build_service(server_key, srv_proto_tx, srv_ev_tx);
    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0/ws".parse().unwrap())
        .await
        .unwrap();
    let port = tcp_port(&listen_addr);
    let server_ctrl = server.control().clone();
    let server_task = tokio::spawn(async move { server.run().await });

    let client_key = SecioKeyPair::secp256k1_generated();
    let (cli_proto_tx, mut cli_proto_rx) = mpsc::unbounded();
    let (cli_ev_tx, mut cli_ev_rx) = mpsc::unbounded();
    let mut client = build_service(client_key, cli_proto_tx, cli_ev_tx);
    let client_ctrl = client.control().clone();

    let dns_ws_addr = Multiaddr::from_str(&format!(
        "/dns4/127.0.0.1/tcp/{}/ws/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    client
        .dial(dns_ws_addr, TargetProtocol::Single(PROTO_1))
        .await
        .unwrap();
    let client_task = tokio::spawn(async move { client.run().await });

    let opened_addr = match tokio::time::timeout(Duration::from_secs(5), cli_ev_rx.next())
        .await
        .expect("timed out waiting for WS SessionOpen")
        .expect("event channel closed")
    {
        Observed::SessionOpen(addr) => addr,
        Observed::DialerError(addr, err) => {
            panic!("unexpected WS dialer error for {}: {:?}", addr, err)
        }
    };

    let expected_resolved = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/{}/ws/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    assert_eq!(opened_addr, expected_resolved);
    assert_eq!(
        multiaddr_to_socketaddr(&opened_addr),
        Some(format!("127.0.0.1:{}", port).parse().unwrap())
    );

    let opened_proto = tokio::time::timeout(Duration::from_secs(5), cli_proto_rx.next())
        .await
        .expect("timed out waiting for PROTO_1")
        .expect("proto channel closed");
    assert_eq!(opened_proto, PROTO_1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli_proto_rx.next())
            .await
            .is_err(),
        "unexpected second protocol opened"
    );

    let _ignore = client_ctrl.shutdown().await;
    let _ignore = server_ctrl.shutdown().await;
    let _ignore = client_task.await;
    let _ignore = server_task.await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn test_dns4_tls_dial_populates_resolved_ip_with_tls_suffix() {
    use tentacle::service::TlsConfig;
    use tls_common::{NetConfig, make_client_config, make_server_config};

    let server_key = SecioKeyPair::secp256k1_generated();
    let server_peer_id = server_key.peer_id();
    let (srv_proto_tx, _srv_proto_rx) = mpsc::unbounded();
    let (srv_ev_tx, _srv_ev_rx) = mpsc::unbounded();
    let server_tls = TlsConfig::new(
        Some(make_server_config(&NetConfig::example(
            "tests/certificates/node0/".to_string(),
        ))),
        None,
    );
    let mut server = ServiceBuilder::default()
        .insert_protocol(build_meta(PROTO_1, srv_proto_tx.clone()))
        .insert_protocol(build_meta(PROTO_2, srv_proto_tx))
        .handshake_type(server_key.into())
        .tls_config(server_tls)
        .build(TestServiceHandle { tx: srv_ev_tx });

    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0/tls/node0.test".parse().unwrap())
        .await
        .unwrap();
    let port = tcp_port(&listen_addr);
    let server_ctrl = server.control().clone();
    let server_task = tokio::spawn(async move { server.run().await });

    let client_key = SecioKeyPair::secp256k1_generated();
    let (cli_proto_tx, mut cli_proto_rx) = mpsc::unbounded();
    let (cli_ev_tx, mut cli_ev_rx) = mpsc::unbounded();
    let client_tls = TlsConfig::new(
        None,
        Some(make_client_config(&NetConfig::example(
            "tests/certificates/node1/".to_string(),
        ))),
    );
    let mut client = ServiceBuilder::default()
        .insert_protocol(build_meta(PROTO_1, cli_proto_tx.clone()))
        .insert_protocol(build_meta(PROTO_2, cli_proto_tx))
        .handshake_type(client_key.into())
        .tls_config(client_tls)
        .build(TestServiceHandle { tx: cli_ev_tx });
    let client_ctrl = client.control().clone();

    let dns_tls_addr = Multiaddr::from_str(&format!(
        "/dns4/127.0.0.1/tcp/{}/tls/node0.test/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    client
        .dial(dns_tls_addr, TargetProtocol::Single(PROTO_1))
        .await
        .unwrap();
    let client_task = tokio::spawn(async move { client.run().await });

    let opened_addr = match tokio::time::timeout(Duration::from_secs(5), cli_ev_rx.next())
        .await
        .expect("timed out waiting for TLS SessionOpen")
        .expect("event channel closed")
    {
        Observed::SessionOpen(addr) => addr,
        Observed::DialerError(addr, err) => {
            panic!("unexpected TLS dialer error for {}: {:?}", addr, err)
        }
    };

    let expected_resolved = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/{}/tls/node0.test/p2p/{}",
        port,
        server_peer_id.to_base58()
    ))
    .unwrap();
    assert_eq!(opened_addr, expected_resolved);
    assert_eq!(
        multiaddr_to_socketaddr(&opened_addr),
        Some(format!("127.0.0.1:{}", port).parse().unwrap())
    );

    let opened_proto = tokio::time::timeout(Duration::from_secs(5), cli_proto_rx.next())
        .await
        .expect("timed out waiting for PROTO_1")
        .expect("proto channel closed");
    assert_eq!(opened_proto, PROTO_1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli_proto_rx.next())
            .await
            .is_err(),
        "unexpected second protocol opened"
    );

    let _ignore = client_ctrl.shutdown().await;
    let _ignore = server_ctrl.shutdown().await;
    let _ignore = client_task.await;
    let _ignore = server_task.await;
}
