use std::time::Duration;

use futures::channel::oneshot;
use tentacle::{
    async_trait,
    builder::ServiceBuilder,
    context::ServiceContext,
    secio::NoopKeyProvider,
    service::{RawSessionInfo, Service, ServiceEvent},
    traits::ServiceHandle,
};

struct SessionOpenObserver(Option<oneshot::Sender<()>>);

#[async_trait]
impl ServiceHandle for SessionOpenObserver {
    async fn handle_event(&mut self, _context: &mut ServiceContext, event: ServiceEvent) {
        if matches!(event, ServiceEvent::SessionOpen { .. }) {
            if let Some(sender) = self.0.take() {
                let _ignore = sender.send(());
            }
        }
    }
}

#[tokio::test]
async fn queued_raw_inbound_session_is_processed_before_idle_shutdown() {
    let (opened_tx, opened_rx) = oneshot::channel();
    let mut service: Service<_, NoopKeyProvider> =
        ServiceBuilder::default().build(SessionOpenObserver(Some(opened_tx)));
    let control = service.control().clone();
    let (raw_session, _peer) = tokio::io::duplex(64);

    control
        .raw_session(
            raw_session,
            "/memory/1".parse().unwrap(),
            RawSessionInfo::inbound("/memory/2".parse().unwrap()),
        )
        .await
        .unwrap();

    let run_task = tokio::spawn(async move { service.run().await });

    tokio::time::timeout(Duration::from_secs(1), opened_rx)
        .await
        .expect("queued raw session did not open before the timeout")
        .expect("service exited before processing the queued raw session");

    run_task.abort();
}
