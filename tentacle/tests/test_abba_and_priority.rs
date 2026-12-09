use bytes::Bytes;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tentacle::{
    ProtocolId, async_trait,
    builder::{MetaBuilder, ServiceBuilder},
    context::{ProtocolContext, ProtocolContextMutRef, ServiceContext},
    secio::SecioKeyPair,
    service::{ProtocolHandle, ProtocolMeta, ServiceControl, ServiceEvent, TargetProtocol},
    traits::{ServiceHandle, ServiceProtocol},
};
use tokio::sync::{Notify, oneshot};

const PROTO_ID: ProtocolId = ProtocolId::new(1);

struct FloodSenderProtocol {
    burst: usize,
    sent_done: Arc<Notify>,
}

#[async_trait]
impl ServiceProtocol for FloodSenderProtocol {
    async fn init(&mut self, _context: &mut ProtocolContext) {}

    async fn connected(&mut self, context: ProtocolContextMutRef<'_>, _version: &str) {
        if context.session.ty.is_outbound() {
            for i in 0..self.burst {
                let _ignore = context.send_message(Bytes::from(format!("msg-{i}"))).await;
            }
            self.sent_done.notify_one();
        }
    }
}

struct MutualPressureProtocol {
    paused_once: AtomicBool,
    in_received: Arc<Notify>,
    resume: Arc<Notify>,
    outbound_burst: usize,
    received_count: Arc<AtomicUsize>,
    notify_count: Arc<AtomicUsize>,
}

#[async_trait]
impl ServiceProtocol for MutualPressureProtocol {
    async fn init(&mut self, _context: &mut ProtocolContext) {}

    async fn received(&mut self, context: ProtocolContextMutRef<'_>, _data: Bytes) {
        self.received_count.fetch_add(1, Ordering::SeqCst);
        if !self.paused_once.swap(true, Ordering::SeqCst) {
            self.in_received.notify_one();
            self.resume.notified().await;

            // Send back into InnerService::service_task_receiver while our own
            // service_proto_handles channel is saturated with inbound messages.
            for i in 0..self.outbound_burst {
                let _ignore = context
                    .send_message(Bytes::from(format!("reply-{i}")))
                    .await;
            }
        }
    }

    async fn notify(&mut self, _context: &mut ProtocolContext, _token: u64) {
        self.notify_count.fetch_add(1, Ordering::SeqCst);
    }
}

fn make_meta(handler: impl ServiceProtocol + Unpin + 'static) -> ProtocolMeta {
    let mut slot = Some(Box::new(handler) as Box<dyn ServiceProtocol + Send + Unpin>);
    MetaBuilder::new()
        .id(PROTO_ID)
        .service_handle(move || match slot.take() {
            Some(h) => ProtocolHandle::Callback(h),
            None => ProtocolHandle::None,
        })
        .build()
}

/// Verifies that saturating `service_proto_handles[PROTO_ID]` concurrently with
/// `SetProtocolNotify`, `try_update_listens`, and outbound `ProtocolContext::send_message`
/// no longer ABBA-deadlocks `InnerService`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_inner_service_and_protocol_handle_no_abba_deadlock() {
    let in_received = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let received_count = Arc::new(AtomicUsize::new(0));
    let notify_count = Arc::new(AtomicUsize::new(0));

    let server_proto = MutualPressureProtocol {
        paused_once: AtomicBool::new(false),
        in_received: Arc::clone(&in_received),
        resume: Arc::clone(&resume),
        outbound_burst: 32,
        received_count: Arc::clone(&received_count),
        notify_count: Arc::clone(&notify_count),
    };

    let mut server = ServiceBuilder::default()
        .insert_protocol(make_meta(server_proto))
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .set_channel_size(4)
        .forever(true)
        .build(());

    let server_control = server.control().clone();
    let server_sync_control: ServiceControl = server_control.clone().into();
    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();
    let server_task = tokio::spawn(async move {
        server.run().await;
    });

    let sent_done = Arc::new(Notify::new());
    let client_proto = FloodSenderProtocol {
        burst: 48,
        sent_done: Arc::clone(&sent_done),
    };
    let mut client = ServiceBuilder::default()
        .insert_protocol(make_meta(client_proto))
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .set_channel_size(4)
        .forever(true)
        .build(());
    let client_control = client.control().clone();
    client.dial(listen_addr, TargetProtocol::All).await.unwrap();
    let client_task = tokio::spawn(async move {
        client.run().await;
    });

    // Wait for server protocol handler to pause inside `received` and for the
    // peer burst to fill server's `service_proto_handles[PROTO_ID]` channel.
    tokio::time::timeout(Duration::from_secs(5), in_received.notified())
        .await
        .expect("server protocol did not receive initial message");
    tokio::time::timeout(Duration::from_secs(5), sent_done.notified())
        .await
        .expect("client burst did not finish");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Trigger both `SetProtocolNotify` and a dynamic `Listen` (`try_update_listens`)
    // while `service_proto_handles[PROTO_ID]` is completely full.
    server_control
        .set_service_notify(PROTO_ID, Duration::from_millis(20), 42)
        .await
        .unwrap();
    server_control
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();

    // InnerService must remain responsive even while the protocol handler is
    // still paused with a full channel: a FutureTask probe must execute immediately.
    let (probe_tx, probe_rx) = oneshot::channel::<()>();
    server_control
        .future_task(async move {
            let _ignore = probe_tx.send(());
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), probe_rx)
        .await
        .expect("InnerService stalled while service_proto_handles was saturated")
        .unwrap();

    // Also verify high-priority control stays unblocked under normal backlog.
    let _ignore = server_sync_control.filter_broadcast(
        tentacle::service::TargetSession::All,
        PROTO_ID,
        Bytes::from_static(b"normal"),
    );

    // Release the protocol handler so it blasts outbound messages back into
    // `service_task_receiver` and drains its buffered SetNotify/Update events.
    resume.notify_one();

    // Wait until the buffered `SetNotify` fires at least once.
    tokio::time::timeout(Duration::from_secs(5), async {
        while notify_count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("buffered SetNotify was never delivered after unpausing");

    assert!(received_count.load(Ordering::SeqCst) >= 48);

    // Both services must shut down cleanly without hanging.
    let _ignore = client_control.shutdown().await;
    let _ignore = server_control.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), client_task)
        .await
        .expect("client shutdown timed out")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server shutdown timed out")
        .unwrap();
}

struct SessionOpenBlockingHandle {
    session_open_done: Arc<AtomicBool>,
}

#[async_trait]
impl ServiceHandle for SessionOpenBlockingHandle {
    async fn handle_event(&mut self, control: &mut ServiceContext, event: ServiceEvent) {
        if let ServiceEvent::SessionOpen { session_context } = event {
            // Saturate `service_task_receiver` right inside `handle_event(SessionOpen)`.
            // Previously `InnerService` blocked on `rx.await` in `session_open_common`,
            // causing an immediate ABBA deadlock even with an empty `handle_sender`.
            for i in 0..16 {
                let _ignore = control
                    .send_message_to(
                        session_context.id,
                        PROTO_ID,
                        Bytes::from(format!("open-msg-{i}")),
                    )
                    .await;
            }
            self.session_open_done.store(true, Ordering::SeqCst);
        }
    }
}

struct OrderCheckProtocol {
    session_open_done: Arc<AtomicBool>,
    connected_saw_session_open: Arc<AtomicBool>,
    connected_notify: Arc<Notify>,
}

#[async_trait]
impl ServiceProtocol for OrderCheckProtocol {
    async fn init(&mut self, _context: &mut ProtocolContext) {}

    async fn connected(&mut self, _context: ProtocolContextMutRef<'_>, _version: &str) {
        if self.session_open_done.load(Ordering::SeqCst) {
            self.connected_saw_session_open
                .store(true, Ordering::SeqCst);
        }
        self.connected_notify.notify_one();
    }
}

/// Verifies that `ServiceHandle::handle_event(SessionOpen)` can await
/// `ServiceAsyncControl` beyond `channel_size` without deadlocking `InnerService`,
/// while still running strictly before `ServiceProtocol::connected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_session_open_handle_event_no_abba_deadlock_preserves_order() {
    let session_open_done = Arc::new(AtomicBool::new(false));
    let connected_saw_session_open = Arc::new(AtomicBool::new(false));
    let connected_notify = Arc::new(Notify::new());

    let shandle = SessionOpenBlockingHandle {
        session_open_done: Arc::clone(&session_open_done),
    };
    let phandle = OrderCheckProtocol {
        session_open_done: Arc::clone(&session_open_done),
        connected_saw_session_open: Arc::clone(&connected_saw_session_open),
        connected_notify: Arc::clone(&connected_notify),
    };

    let mut server = ServiceBuilder::default()
        .insert_protocol(make_meta(phandle))
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .set_channel_size(2)
        .forever(true)
        .build(shandle);
    let server_control = server.control().clone();
    let listen_addr = server
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();
    let server_task = tokio::spawn(async move {
        server.run().await;
    });

    let noop_proto = FloodSenderProtocol {
        burst: 0,
        sent_done: Arc::new(Notify::new()),
    };
    let mut client = ServiceBuilder::default()
        .insert_protocol(make_meta(noop_proto))
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .set_channel_size(2)
        .forever(true)
        .build(());
    let client_control = client.control().clone();
    client.dial(listen_addr, TargetProtocol::All).await.unwrap();
    let client_task = tokio::spawn(async move {
        client.run().await;
    });

    tokio::time::timeout(Duration::from_secs(5), connected_notify.notified())
        .await
        .expect("deadlock or timeout waiting for protocol connected after SessionOpen");

    assert!(
        connected_saw_session_open.load(Ordering::SeqCst),
        "ServiceHandle::handle_event(SessionOpen) must complete before ServiceProtocol::connected"
    );

    let _ignore = client_control.shutdown().await;
    let _ignore = server_control.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), client_task)
        .await
        .expect("client shutdown timed out")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server shutdown timed out")
        .unwrap();
}
