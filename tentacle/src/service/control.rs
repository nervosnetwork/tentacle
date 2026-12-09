use futures::{prelude::*, task::AtomicWaker};
use nohash_hasher::IntMap;

use std::collections::VecDeque;
use std::fmt::Debug;
use std::pin::Pin;
use std::sync::{Arc, atomic::Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::{
    ProtocolId, SessionId,
    channel::mpsc,
    context::{PendingDataGuard, PendingDataReservation, SessionContext},
    error::SendErrorKind,
    lock::{Mutex, RwLock},
    multiaddr::Multiaddr,
    service::{
        TargetProtocol, TargetSession,
        event::{RawSessionInfo, ServiceTask},
    },
};
use bytes::Bytes;
use std::sync::atomic::AtomicBool;

type Result = std::result::Result<(), SendErrorKind>;
type SessionRegistry = Arc<RwLock<IntMap<SessionId, Arc<SessionContext>>>>;

struct BlockedSessionsInner {
    queue: Mutex<VecDeque<SessionContext>>,
    waker: AtomicWaker,
}

impl Default for BlockedSessionsInner {
    fn default() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            waker: AtomicWaker::new(),
        }
    }
}

/// Queue-independent notification channel for sessions that breached their
/// send-buffer budget.
///
/// Each session can transition into `LimitReached` at most once (guarded by
/// `SessionContext::closed.swap(true)`), so storing notifications here is
/// bounded by the number of active sessions and ensures a full `service_task`
/// queue or a cancelled send future can never drop a close notification.
#[derive(Clone, Default)]
pub(crate) struct BlockedSessions {
    inner: Arc<BlockedSessionsInner>,
}

impl BlockedSessions {
    pub(crate) fn push(&self, context: SessionContext) {
        self.inner.queue.lock().push_back(context);
        self.inner.waker.wake();
    }

    pub(crate) fn try_pop(&self) -> Option<SessionContext> {
        self.inner.queue.lock().pop_front()
    }

    pub(crate) fn next(&self) -> NextBlockedSession<'_> {
        NextBlockedSession { blocked: self }
    }
}

pub(crate) struct NextBlockedSession<'a> {
    blocked: &'a BlockedSessions,
}

impl Future for NextBlockedSession<'_> {
    type Output = SessionContext;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(context) = self.blocked.try_pop() {
            return Poll::Ready(context);
        }
        self.blocked.inner.waker.register(cx.waker());
        // Re-check after registering the waker to prevent missed wakeups.
        match self.blocked.try_pop() {
            Some(context) => Poll::Ready(context),
            None => Poll::Pending,
        }
    }
}

fn resolve_target_sessions(
    sessions: &SessionRegistry,
    target: TargetSession,
) -> Vec<Arc<SessionContext>> {
    match target {
        TargetSession::Single(id) => sessions.read().get(&id).cloned().into_iter().collect(),
        TargetSession::Multi(ids) => {
            let ids: Vec<_> = ids.collect();
            let sessions = sessions.read();
            ids.into_iter()
                .filter_map(|id| sessions.get(&id).cloned())
                .collect()
        }
        TargetSession::Filter(mut filter) => {
            let snapshot: Vec<_> = sessions.read().values().cloned().collect();
            snapshot
                .into_iter()
                .filter(|context| filter(&context.id))
                .collect()
        }
        TargetSession::All => sessions.read().values().cloned().collect(),
    }
}

fn protocol_message_task(
    sessions: &SessionRegistry,
    blocked_sessions: &BlockedSessions,
    target: TargetSession,
    proto_id: ProtocolId,
    data: Bytes,
) -> Option<ServiceTask> {
    let mut reservations = Vec::new();
    for context in resolve_target_sessions(sessions, target) {
        match context.reserve_pending_data(data.len()) {
            PendingDataReservation::Reserved => {
                reservations.push(PendingDataGuard::new(context.as_ref().clone(), data.len()));
            }
            PendingDataReservation::LimitReached => {
                // Record and wake the service immediately, independent of the
                // bounded data task queue, so `WouldBlock` or cancellation
                // cannot lose the close notification.
                blocked_sessions.push(context.as_ref().clone());
            }
            PendingDataReservation::Closed => {}
        }
    }
    if reservations.is_empty() {
        return None;
    }

    Some(ServiceTask::ProtocolMessage {
        proto_id,
        data,
        reservations,
    })
}

/// Service control, used to send commands externally at runtime
#[derive(Clone)]
pub struct ServiceControl {
    pub(crate) task_sender: mpsc::Sender<ServiceTask>,
    closed: Arc<AtomicBool>,
    sessions: SessionRegistry,
    blocked_sessions: BlockedSessions,
}

impl ServiceControl {
    /// New
    pub(crate) fn new(task_sender: mpsc::Sender<ServiceTask>, closed: Arc<AtomicBool>) -> Self {
        ServiceControl {
            task_sender,
            closed,
            sessions: Arc::new(RwLock::new(IntMap::default())),
            blocked_sessions: BlockedSessions::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn blocked_sessions(&self) -> BlockedSessions {
        self.blocked_sessions.clone()
    }

    /// Send raw event
    pub(crate) fn send(&self, event: ServiceTask) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        self.task_sender.try_send(event).map_err(|err| {
            if err.is_full() {
                SendErrorKind::WouldBlock
            } else {
                SendErrorKind::BrokenPipe
            }
        })
    }

    /// Send raw event on quick channel
    #[inline]
    fn quick_send(&self, event: ServiceTask) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        self.task_sender.try_quick_send(event).map_err(|err| {
            if err.is_full() {
                SendErrorKind::WouldBlock
            } else {
                SendErrorKind::BrokenPipe
            }
        })
    }

    /// Create a new listener
    #[inline]
    pub fn listen(&self, address: Multiaddr) -> Result {
        self.quick_send(ServiceTask::Listen { address })
    }

    /// Initiate a connection request to address
    #[inline]
    pub fn dial(&self, address: Multiaddr, target: TargetProtocol) -> Result {
        self.quick_send(ServiceTask::Dial { address, target })
    }

    /// Receive an established connection session
    /// and build the tentacle protocol on top of it.
    #[inline]
    pub fn raw_session<T>(
        &self,
        raw_session: T,
        remote_address: Multiaddr,
        info: RawSessionInfo,
    ) -> Result
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        self.quick_send(ServiceTask::RawSession {
            raw_session: Box::new(raw_session),
            remote_address,
            session_info: info,
        })
    }

    /// Disconnect a connection
    #[inline]
    pub fn disconnect(&self, session_id: SessionId) -> Result {
        self.quick_send(ServiceTask::Disconnect { session_id })
    }

    /// Send message
    #[inline]
    pub fn send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.filter_broadcast(TargetSession::Single(session_id), proto_id, data)
    }

    /// Send message on quick channel
    #[inline]
    pub fn quick_send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.quick_filter_broadcast(TargetSession::Single(session_id), proto_id, data)
    }

    /// Send data to the specified protocol for the specified sessions.
    #[inline]
    pub fn filter_broadcast(
        &self,
        target: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        match protocol_message_task(
            &self.sessions,
            &self.blocked_sessions,
            target,
            proto_id,
            data,
        ) {
            Some(task) => self.send(task),
            None => Ok(()),
        }
    }

    /// Send data to the specified protocol for the specified sessions on quick channel.
    #[inline]
    pub fn quick_filter_broadcast(
        &self,
        target: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        match protocol_message_task(
            &self.sessions,
            &self.blocked_sessions,
            target,
            proto_id,
            data,
        ) {
            Some(task) => self.quick_send(task),
            None => Ok(()),
        }
    }

    /// Send a future task
    #[inline]
    pub fn future_task<T>(&self, task: T) -> Result
    where
        T: Future<Output = ()> + 'static + Send,
    {
        self.send(ServiceTask::FutureTask {
            task: Box::pin(task),
        })
    }

    /// Try open a protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub fn open_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.quick_send(ServiceTask::ProtocolOpen {
            session_id,
            target: proto_id.into(),
        })
    }

    /// Try open protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub fn open_protocols(&self, session_id: SessionId, target: TargetProtocol) -> Result {
        self.quick_send(ServiceTask::ProtocolOpen { session_id, target })
    }

    /// Try close a protocol
    ///
    /// If the protocol has been closed, do nothing
    #[inline]
    pub fn close_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.quick_send(ServiceTask::ProtocolClose {
            session_id,
            proto_id,
        })
    }

    /// Set a service notify token
    pub fn set_service_notify(
        &self,
        proto_id: ProtocolId,
        interval: Duration,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::SetProtocolNotify {
            proto_id,
            interval,
            token,
        })
    }

    /// remove a service notify token
    pub fn remove_service_notify(&self, proto_id: ProtocolId, token: u64) -> Result {
        self.send(ServiceTask::RemoveProtocolNotify { proto_id, token })
    }

    /// Set a session notify token
    pub fn set_session_notify(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        interval: Duration,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::SetProtocolSessionNotify {
            session_id,
            proto_id,
            interval,
            token,
        })
    }

    /// Remove a session notify token
    pub fn remove_session_notify(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::RemoveProtocolSessionNotify {
            session_id,
            proto_id,
            token,
        })
    }

    /// Close service
    ///
    /// Order:
    /// 1. close all listens
    /// 2. try close all session's protocol stream
    /// 3. try close all session
    /// 4. close service
    pub fn close(&self) -> Result {
        self.quick_send(ServiceTask::Shutdown(false))
    }

    /// Shutdown service, don't care anything, may cause partial message loss
    pub fn shutdown(&self) -> Result {
        self.quick_send(ServiceTask::Shutdown(true))
    }
}

impl From<ServiceControl> for ServiceAsyncControl {
    fn from(control: ServiceControl) -> Self {
        ServiceAsyncControl {
            task_sender: control.task_sender,
            closed: control.closed,
            sessions: control.sessions,
            blocked_sessions: control.blocked_sessions,
        }
    }
}

impl From<ServiceAsyncControl> for ServiceControl {
    fn from(control: ServiceAsyncControl) -> Self {
        ServiceControl {
            task_sender: control.task_sender,
            closed: control.closed,
            sessions: control.sessions,
            blocked_sessions: control.blocked_sessions,
        }
    }
}

impl Debug for ServiceControl {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "ServiceControl")
    }
}

impl Debug for ServiceAsyncControl {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "ServiceAsyncControl")
    }
}

/// Service control, used to send commands externally at runtime, All interfaces are async methods
#[derive(Clone)]
pub struct ServiceAsyncControl {
    task_sender: mpsc::Sender<ServiceTask>,
    closed: Arc<AtomicBool>,
    sessions: SessionRegistry,
    blocked_sessions: BlockedSessions,
}

impl ServiceAsyncControl {
    /// Send raw event
    async fn send(&self, event: ServiceTask) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        self.task_sender.async_send(event).await.map_err(|_err| {
            // await only return err when channel close
            SendErrorKind::BrokenPipe
        })
    }

    /// Send raw event on quick channel
    #[inline]
    async fn quick_send(&self, event: ServiceTask) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        self.task_sender
            .async_quick_send(event)
            .await
            .map_err(|_err| {
                // await only return err when channel close
                SendErrorKind::BrokenPipe
            })
    }

    /// Create a new listener
    #[inline]
    pub async fn listen(&self, address: Multiaddr) -> Result {
        self.quick_send(ServiceTask::Listen { address }).await
    }

    /// Initiate a connection request to address
    #[inline]
    pub async fn dial(&self, address: Multiaddr, target: TargetProtocol) -> Result {
        self.quick_send(ServiceTask::Dial { address, target }).await
    }

    /// Receive an established connection session
    /// and build the tentacle protocol on top of it.
    #[inline]
    pub async fn raw_session<T>(
        &self,
        raw_session: T,
        remote_address: Multiaddr,
        info: RawSessionInfo,
    ) -> Result
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        self.quick_send(ServiceTask::RawSession {
            raw_session: Box::new(raw_session),
            remote_address,
            session_info: info,
        })
        .await
    }

    /// Disconnect a connection
    #[inline]
    pub async fn disconnect(&self, session_id: SessionId) -> Result {
        self.quick_send(ServiceTask::Disconnect { session_id })
            .await
    }

    /// Send message
    #[inline]
    pub async fn send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.filter_broadcast(TargetSession::Single(session_id), proto_id, data)
            .await
    }

    /// Send message on quick channel
    #[inline]
    pub async fn quick_send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.quick_filter_broadcast(TargetSession::Single(session_id), proto_id, data)
            .await
    }

    /// Send data to the specified protocol for the specified sessions.
    #[inline]
    pub async fn filter_broadcast(
        &self,
        target: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        match protocol_message_task(
            &self.sessions,
            &self.blocked_sessions,
            target,
            proto_id,
            data,
        ) {
            Some(task) => self.send(task).await,
            None => Ok(()),
        }
    }

    /// Send data to the specified protocol for the specified sessions on quick channel.
    #[inline]
    pub async fn quick_filter_broadcast(
        &self,
        target: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        match protocol_message_task(
            &self.sessions,
            &self.blocked_sessions,
            target,
            proto_id,
            data,
        ) {
            Some(task) => self.quick_send(task).await,
            None => Ok(()),
        }
    }

    pub(crate) async fn send_reserved_message_to(
        &self,
        guard: PendingDataGuard,
        proto_id: ProtocolId,
        data: Bytes,
        quick: bool,
    ) -> Result {
        let task = ServiceTask::ProtocolMessage {
            proto_id,
            data,
            reservations: vec![guard],
        };
        if quick {
            self.quick_send(task).await
        } else {
            self.send(task).await
        }
    }

    pub(crate) fn report_session_blocked(
        &self,
        session_context: crate::context::SessionContext,
    ) -> Result {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SendErrorKind::BrokenPipe);
        }
        self.blocked_sessions.push(session_context);
        Ok(())
    }

    pub(crate) fn blocked_sessions(&self) -> BlockedSessions {
        self.blocked_sessions.clone()
    }

    pub(crate) fn register_session(&self, context: Arc<SessionContext>) {
        self.sessions.write().insert(context.id, context);
    }

    pub(crate) fn unregister_session(&self, session_id: SessionId) {
        self.sessions.write().remove(&session_id);
    }

    /// Send a future task
    #[inline]
    pub async fn future_task<T>(&self, task: T) -> Result
    where
        T: Future<Output = ()> + 'static + Send,
    {
        self.send(ServiceTask::FutureTask {
            task: Box::pin(task),
        })
        .await
    }

    /// Try open a protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub async fn open_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.quick_send(ServiceTask::ProtocolOpen {
            session_id,
            target: proto_id.into(),
        })
        .await
    }

    /// Try open protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub async fn open_protocols(&self, session_id: SessionId, target: TargetProtocol) -> Result {
        self.quick_send(ServiceTask::ProtocolOpen { session_id, target })
            .await
    }

    /// Try close a protocol
    ///
    /// If the protocol has been closed, do nothing
    #[inline]
    pub async fn close_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.quick_send(ServiceTask::ProtocolClose {
            session_id,
            proto_id,
        })
        .await
    }

    /// Set a service notify token
    pub async fn set_service_notify(
        &self,
        proto_id: ProtocolId,
        interval: Duration,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::SetProtocolNotify {
            proto_id,
            interval,
            token,
        })
        .await
    }

    /// remove a service notify token
    pub async fn remove_service_notify(&self, proto_id: ProtocolId, token: u64) -> Result {
        self.send(ServiceTask::RemoveProtocolNotify { proto_id, token })
            .await
    }

    /// Set a session notify token
    pub async fn set_session_notify(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        interval: Duration,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::SetProtocolSessionNotify {
            session_id,
            proto_id,
            interval,
            token,
        })
        .await
    }

    /// Remove a session notify token
    pub async fn remove_session_notify(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        token: u64,
    ) -> Result {
        self.send(ServiceTask::RemoveProtocolSessionNotify {
            session_id,
            proto_id,
            token,
        })
        .await
    }

    /// Close service
    ///
    /// Order:
    /// 1. close all listens
    /// 2. try close all session's protocol stream
    /// 3. try close all session
    /// 4. close service
    pub async fn close(&self) -> Result {
        self.quick_send(ServiceTask::Shutdown(false)).await
    }

    /// Shutdown service, don't care anything, may cause partial message loss
    pub async fn shutdown(&self) -> Result {
        self.quick_send(ServiceTask::Shutdown(true)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::SessionType;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    fn session(id: usize, send_buffer_size: usize) -> Arc<SessionContext> {
        Arc::new(SessionContext::new(
            SessionId::new(id),
            format!("/ip4/127.0.0.1/tcp/{}", id + 1).parse().unwrap(),
            SessionType::Inbound,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            send_buffer_size,
        ))
    }

    #[tokio::test]
    async fn public_broadcast_reserves_each_target_before_queueing() {
        let (task_sender, mut task_receiver) = mpsc::channel(4);
        let control = ServiceControl::new(task_sender, Arc::new(AtomicBool::new(false)));
        let async_control: ServiceAsyncControl = control.clone().into();
        let first = session(1, 4);
        let second = session(2, 4);
        async_control.register_session(first.clone());
        async_control.register_session(second.clone());

        control
            .filter_broadcast(
                TargetSession::All,
                ProtocolId::new(1),
                Bytes::from_static(b"data"),
            )
            .unwrap();

        assert_eq!(first.pending_data_size(), 4);
        assert_eq!(second.pending_data_size(), 4);
        let (_, task) = task_receiver.next().await.unwrap();
        assert!(matches!(
            &task,
            ServiceTask::ProtocolMessage { reservations, .. } if reservations.len() == 2
        ));

        drop(task);
        assert_eq!(first.pending_data_size(), 0);
        assert_eq!(second.pending_data_size(), 0);
    }

    #[tokio::test]
    async fn limit_breach_does_not_queue_an_unreserved_payload() {
        let (task_sender, mut task_receiver) = mpsc::channel(4);
        let control = ServiceControl::new(task_sender, Arc::new(AtomicBool::new(false)));
        let blocked = control.blocked_sessions();
        let async_control: ServiceAsyncControl = control.clone().into();
        let session = session(1, 4);
        async_control.register_session(session.clone());

        control
            .send_message_to(session.id, ProtocolId::new(1), Bytes::from_static(b"data"))
            .unwrap();
        control
            .send_message_to(
                session.id,
                ProtocolId::new(1),
                Bytes::from_static(b"unreserved"),
            )
            .unwrap();

        assert!(session.closed());
        assert_eq!(session.pending_data_size(), 4);
        let (_, reserved_task) = task_receiver.next().await.unwrap();
        assert!(
            task_receiver.try_next().is_err(),
            "limit-breach only send must not queue an unreserved payload on the data queue"
        );
        assert_eq!(blocked.try_pop().map(|ctx| ctx.id), Some(session.id));

        drop(reserved_task);
        assert_eq!(session.pending_data_size(), 0);
    }

    /// Regression for full service queue during a pre-queue budget breach:
    /// even when `send(task)` fails with `WouldBlock` and drops the task (and
    /// a subsequent retry sees `PendingDataReservation::Closed`), the close
    /// notification is preserved in `BlockedSessions` and wakes the service
    /// independently of the data queue.
    #[tokio::test]
    async fn full_queue_limit_breach_still_notifies_and_wakes_service_on_retry() {
        use std::sync::atomic::AtomicBool;

        struct FlagWaker(AtomicBool);
        impl futures::task::ArcWake for FlagWaker {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.0.store(true, Ordering::SeqCst);
            }
        }

        let (task_sender, mut task_receiver) = mpsc::channel(0);
        let control = ServiceControl::new(task_sender, Arc::new(AtomicBool::new(false)));
        let blocked = control.blocked_sessions();
        let async_control: ServiceAsyncControl = control.clone().into();
        let over_budget = session(1, 4);
        let healthy = session(2, 16);
        async_control.register_session(over_budget.clone());
        async_control.register_session(healthy.clone());

        // Park a service-side waiter on `blocked.next()` before the breach.
        let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = futures::task::waker_ref(&woken);
        let mut cx = Context::from_waker(&waker);
        let mut blocked_next = Box::pin(blocked.next());
        assert!(blocked_next.as_mut().poll(&mut cx).is_pending());

        // Fill the zero-capacity task queue with 4 bytes for session 1 (saturates both
        // the task queue and session 1's 4-byte budget).
        control
            .send_message_to(
                over_budget.id,
                ProtocolId::new(1),
                Bytes::from_static(b"1234"),
            )
            .unwrap();
        assert_eq!(over_budget.pending_data_size(), 4);

        // Broadcast 5 bytes to All: session 1 breaches its budget (LimitReached),
        // session 2 reserves 5 bytes, and `send(task)` returns WouldBlock because
        // the task queue is full, dropping the task.
        let err = control
            .filter_broadcast(
                TargetSession::All,
                ProtocolId::new(1),
                Bytes::from_static(b"12345"),
            )
            .unwrap_err();
        assert!(matches!(err, SendErrorKind::WouldBlock));
        assert!(over_budget.closed());
        // Session 2's dropped reservation must be released exactly back to 0.
        assert_eq!(healthy.pending_data_size(), 0);
        assert_eq!(over_budget.pending_data_size(), 4);

        // Drain the full task queue and retry sending to session 1 (which now
        // hits PendingDataReservation::Closed).
        let (_, queued) = task_receiver.next().await.unwrap();
        control
            .send_message_to(
                over_budget.id,
                ProtocolId::new(1),
                Bytes::from_static(b"retry"),
            )
            .unwrap();

        // The service waiter must have been woken independently of the data queue
        // and must still receive session 1's close notification.
        assert!(
            woken.0.load(Ordering::SeqCst),
            "budget breach must wake service blocked-session waiter even when data queue is full"
        );
        let notified = match blocked_next.as_mut().poll(&mut cx) {
            Poll::Ready(ctx) => ctx,
            Poll::Pending => panic!("blocked session notification was lost"),
        };
        assert_eq!(notified.id, over_budget.id);

        // Dropping the originally queued task returns session 1's counter to exact 0.
        drop(queued);
        assert_eq!(over_budget.pending_data_size(), 0);
        assert_eq!(healthy.pending_data_size(), 0);
    }

    #[tokio::test]
    async fn cancelled_public_send_releases_pre_queue_reservations() {
        let (task_sender, mut task_receiver) = mpsc::channel(0);
        let control: ServiceAsyncControl =
            ServiceControl::new(task_sender, Arc::new(AtomicBool::new(false))).into();
        let session = session(1, 4);
        control.register_session(session.clone());

        control
            .send_message_to(session.id, ProtocolId::new(1), Bytes::from_static(b"12"))
            .await
            .unwrap();
        assert_eq!(session.pending_data_size(), 2);

        let mut pending_send = Box::pin(control.send_message_to(
            session.id,
            ProtocolId::new(1),
            Bytes::from_static(b"34"),
        ));
        assert!(pending_send.as_mut().now_or_never().is_none());
        assert_eq!(session.pending_data_size(), 4);

        drop(pending_send);
        assert_eq!(session.pending_data_size(), 2);

        let (_, task) = task_receiver.next().await.unwrap();
        drop(task);
        assert_eq!(session.pending_data_size(), 0);
    }
}
