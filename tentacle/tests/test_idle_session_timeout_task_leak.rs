//! Regression test for timeout-task accumulation when a session repeatedly
//! transitions between one active protocol and no active protocols.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tentacle::{
    ProtocolId, async_trait,
    builder::{MetaBuilder, ServiceBuilder},
    context::ProtocolContextMutRef,
    secio::SecioKeyPair,
    service::{ProtocolHandle, ProtocolMeta, TargetProtocol},
    traits::SessionProtocol,
};
use tokio::sync::oneshot;

const PROTOCOL: ProtocolId = ProtocolId::new(1);
const CHURN_CYCLES: usize = 100;
const SESSION_TIMEOUT: Duration = Duration::from_secs(60);

struct ChurnClient {
    cycles: Arc<AtomicUsize>,
    done: Arc<Mutex<Option<oneshot::Sender<usize>>>>,
}

#[async_trait]
impl SessionProtocol for ChurnClient {
    async fn connected(&mut self, context: ProtocolContextMutRef<'_>, _version: &str) {
        context
            .close_protocol(context.session.id, context.proto_id)
            .await
            .unwrap();
    }

    async fn disconnected(&mut self, context: ProtocolContextMutRef<'_>) {
        let completed = self.cycles.fetch_add(1, Ordering::SeqCst) + 1;
        if completed < CHURN_CYCLES {
            // Give the remote session time to process its close before opening
            // the same protocol again.
            tokio::time::sleep(Duration::from_millis(2)).await;
            context
                .open_protocol(context.session.id, context.proto_id)
                .await
                .unwrap();
        } else if let Some(done) = self.done.lock().unwrap().take() {
            let _ignore = done.send(completed);
        }
    }
}

fn protocol_meta(
    client: bool,
    cycles: Arc<AtomicUsize>,
    done: Arc<Mutex<Option<oneshot::Sender<usize>>>>,
) -> ProtocolMeta {
    let builder = MetaBuilder::new().id(PROTOCOL);
    if client {
        builder
            .session_handle(move || {
                ProtocolHandle::Callback(Box::new(ChurnClient {
                    cycles: cycles.clone(),
                    done: done.clone(),
                }))
            })
            .build()
    } else {
        builder.build()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_protocol_churn_keeps_timeout_task_count_bounded() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let cycles = Arc::new(AtomicUsize::new(0));
    let (done_tx, done_rx) = oneshot::channel();
    let done = Arc::new(Mutex::new(Some(done_tx)));

    let mut server = ServiceBuilder::<SecioKeyPair>::default()
        .insert_protocol(protocol_meta(false, cycles.clone(), done.clone()))
        .forever(true)
        .timeout(SESSION_TIMEOUT)
        .build(());
    let address = server
        .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .unwrap();
    let server_control = server.control().clone();
    let server_task = tokio::spawn(async move { server.run().await });

    tokio::task::yield_now().await;
    let baseline_tasks = metrics.num_alive_tasks();

    let mut client = ServiceBuilder::<SecioKeyPair>::default()
        .insert_protocol(protocol_meta(true, cycles.clone(), done))
        .forever(true)
        .timeout(SESSION_TIMEOUT)
        .build(());
    let client_control = client.control().clone();
    client.dial(address, TargetProtocol::All).await.unwrap();
    let client_task = tokio::spawn(async move { client.run().await });

    let completed = tokio::time::timeout(Duration::from_secs(30), done_rx)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "protocol churn timed out after {} cycles",
                cycles.load(Ordering::SeqCst)
            )
        })
        .expect("protocol churn sender dropped");
    assert_eq!(completed, CHURN_CYCLES);

    // Let transient substream tasks finish before counting the still-pending
    // timeout tasks.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tasks_after_churn = metrics.num_alive_tasks();

    client_control.shutdown().await.unwrap();
    server_control.shutdown().await.unwrap();
    client_task.abort();
    server_task.abort();

    const NORMAL_TASK_ALLOWANCE: usize = 32;
    assert!(
        tasks_after_churn <= baseline_tasks + NORMAL_TASK_ALLOWANCE,
        "timeout tasks accumulated across protocol churn: baseline={baseline_tasks}, \
         after={tasks_after_churn}, cycles={completed}"
    );
}
