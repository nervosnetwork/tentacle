use bytes::Bytes;
use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::Context,
    time::Duration,
};

use crate::{
    ProtocolId, SessionId,
    buffer::{BoundedSendResult, PriorityBuffer, SendResult},
    channel::{mpsc, mpsc::Priority},
    error::SendErrorKind,
    multiaddr::Multiaddr,
    secio::PublicKey,
    service::{
        ServiceAsyncControl, ServiceControl, SessionType, TargetProtocol, TargetSession,
        event::ServiceTask,
    },
    session::SessionEvent,
};

pub(crate) enum MessageSendResult {
    Ok,
    Pending,
    Full,
    Disconnect,
}

pub(crate) struct SessionController {
    pub(crate) sender: PriorityBuffer<SessionEvent>,
    pub(crate) inner: Arc<SessionContext>,
    max_buffer_len: usize,
    send_buffer_size: usize,
    closing: bool,
}

impl SessionController {
    pub(crate) fn new(
        event_sender: mpsc::Sender<SessionEvent>,
        inner: Arc<SessionContext>,
        max_buffer_len: usize,
        send_buffer_size: usize,
    ) -> Self {
        Self {
            sender: PriorityBuffer::new(event_sender),
            inner,
            max_buffer_len,
            send_buffer_size,
            closing: false,
        }
    }

    fn rollback_event(inner: &SessionContext, event: SessionEvent) {
        if let SessionEvent::ProtocolMessage { data, .. } = event {
            inner.decr_pending_data_size(data.len());
        }
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing
    }

    pub(crate) fn send_protocol_message(
        &mut self,
        priority: Priority,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> MessageSendResult {
        if self.closing || self.inner.closed() {
            return MessageSendResult::Disconnect;
        }

        let data_len = data.len();
        if self
            .inner
            .pending_data_size()
            .checked_add(data_len)
            .is_none_or(|total| total > self.send_buffer_size)
        {
            return MessageSendResult::Full;
        }

        // Increment before the message can become visible to the Session task
        // so Substream::decr_pending_data_size can never race ahead of it;
        // roll back immediately if the bounded push refuses or disconnects.
        self.inner.incr_pending_data_size(data_len);
        let inner = &self.inner;
        let event = SessionEvent::ProtocolMessage { proto_id, data };
        let res = if priority.is_high() {
            self.sender
                .push_high_and_try_send_bounded(event, self.max_buffer_len, |ev| {
                    Self::rollback_event(inner, ev);
                })
        } else {
            self.sender
                .push_normal_and_try_send_bounded(event, self.max_buffer_len, |ev| {
                    Self::rollback_event(inner, ev);
                })
        };

        match res {
            BoundedSendResult::Ok => MessageSendResult::Ok,
            BoundedSendResult::Pending => MessageSendResult::Pending,
            BoundedSendResult::Full(rejected) => {
                Self::rollback_event(inner, rejected);
                MessageSendResult::Full
            }
            BoundedSendResult::Disconnect(rejected) => {
                Self::rollback_event(inner, rejected);
                MessageSendResult::Disconnect
            }
        }
    }

    pub(crate) fn send_control(&mut self, event: SessionEvent) -> SendResult {
        let inner = &self.inner;
        self.sender.push_high_and_try_send_with_drop(event, |ev| {
            Self::rollback_event(inner, ev);
        })
    }

    pub(crate) fn send_close(&mut self, id: SessionId) -> SendResult {
        self.closing = true;
        let inner = &self.inner;
        // Drop buffered ProtocolMessages (and release their pending bytes) so
        // SessionClose is never stuck behind stale data frames in the buffer.
        self.sender.retain_with(
            |ev| !matches!(ev, SessionEvent::ProtocolMessage { .. }),
            |ev| Self::rollback_event(inner, ev),
        );
        self.sender.push_high_front_and_try_send_with_drop(
            SessionEvent::SessionClose { id },
            |ev| {
                Self::rollback_event(inner, ev);
            },
        )
    }

    pub(crate) fn clear_buffered_messages(&mut self) {
        let inner = &self.inner;
        self.sender.clear_with(|ev| Self::rollback_event(inner, ev));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sender.is_empty()
    }

    pub(crate) fn try_send(&mut self, cx: &mut Context<'_>) -> SendResult {
        let inner = &self.inner;
        self.sender
            .try_send_with_drop(cx, |ev| Self::rollback_event(inner, ev))
    }
}

/// Session context, contains basic information about the current connection
#[derive(Clone, Debug)]
pub struct SessionContext {
    /// Session's ID
    pub id: SessionId,
    /// Remote socket address
    pub address: Multiaddr,
    /// Session type (server or client)
    pub ty: SessionType,
    // TODO: use reference?
    /// Remote public key
    pub remote_pubkey: Option<PublicKey>,
    pub(crate) closed: Arc<AtomicBool>,
    pending_data_size: Arc<AtomicUsize>,
}

impl SessionContext {
    pub(crate) fn new(
        id: SessionId,
        address: Multiaddr,
        ty: SessionType,
        remote_pubkey: Option<PublicKey>,
        closed: Arc<AtomicBool>,
        pending_data_size: Arc<AtomicUsize>,
    ) -> SessionContext {
        SessionContext {
            id,
            address,
            ty,
            remote_pubkey,
            closed,
            pending_data_size,
        }
    }

    // Increase when data pushed to Service's write buffer
    pub(crate) fn incr_pending_data_size(&self, data_size: usize) {
        self.pending_data_size
            .fetch_add(data_size, Ordering::AcqRel);
    }

    // Decrease when data is sent to the underlying stream or dropped from service buffers
    pub(crate) fn decr_pending_data_size(&self, data_size: usize) {
        let _ignore =
            self.pending_data_size
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    Some(current.saturating_sub(data_size))
                });
    }

    /// Session is closed
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    /// Session pending data size
    pub fn pending_data_size(&self) -> usize {
        self.pending_data_size.load(Ordering::Acquire)
    }
}

type Result = std::result::Result<(), SendErrorKind>;

/// The Service runtime can send some instructions to the inside of the handle.
/// This is the sending channel.
// TODO: Need to maintain the network topology map here?
pub struct ServiceContext {
    listens: Vec<Multiaddr>,
    inner: ServiceAsyncControl,
}

impl ServiceContext {
    /// New
    pub(crate) fn new(task_sender: mpsc::Sender<ServiceTask>, closed: Arc<AtomicBool>) -> Self {
        ServiceContext {
            inner: ServiceControl::new(task_sender, closed).into(),
            listens: Vec::new(),
        }
    }

    /// Create a new listener
    #[inline]
    pub async fn listen(&self, address: Multiaddr) -> Result {
        self.inner.listen(address).await
    }

    /// Initiate a connection request to address
    #[inline]
    pub async fn dial(&self, address: Multiaddr, target: TargetProtocol) -> Result {
        self.inner.dial(address, target).await
    }

    /// Disconnect a connection
    #[inline]
    pub async fn disconnect(&self, session_id: SessionId) -> Result {
        self.inner.disconnect(session_id).await
    }

    /// Send message
    #[inline]
    pub async fn send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.inner.send_message_to(session_id, proto_id, data).await
    }

    /// Send message on quick channel
    #[inline]
    pub async fn quick_send_message_to(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.inner
            .quick_send_message_to(session_id, proto_id, data)
            .await
    }

    /// Send data to the specified protocol for the specified sessions.
    #[inline]
    pub async fn filter_broadcast(
        &self,
        session_ids: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.inner
            .filter_broadcast(session_ids, proto_id, data)
            .await
    }

    /// Send data to the specified protocol for the specified sessions on quick channel.
    #[inline]
    pub async fn quick_filter_broadcast(
        &self,
        session_ids: TargetSession,
        proto_id: ProtocolId,
        data: Bytes,
    ) -> Result {
        self.inner
            .quick_filter_broadcast(session_ids, proto_id, data)
            .await
    }

    /// Send a future task
    #[inline]
    pub async fn future_task<T>(&self, task: T) -> Result
    where
        T: Future<Output = ()> + 'static + Send,
    {
        self.inner.future_task(task).await
    }

    /// Try open a protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub async fn open_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.inner.open_protocol(session_id, proto_id).await
    }

    /// Try open protocol
    ///
    /// If the protocol has been open, do nothing
    #[inline]
    pub async fn open_protocols(&self, session_id: SessionId, target: TargetProtocol) -> Result {
        self.inner.open_protocols(session_id, target).await
    }

    /// Try close a protocol
    ///
    /// If the protocol has been closed, do nothing
    #[inline]
    pub async fn close_protocol(&self, session_id: SessionId, proto_id: ProtocolId) -> Result {
        self.inner.close_protocol(session_id, proto_id).await
    }

    /// Get the internal channel sender side handle
    #[inline]
    pub fn control(&self) -> &ServiceAsyncControl {
        &self.inner
    }

    /// Get service listen address list
    #[inline]
    pub fn listens(&self) -> &[Multiaddr] {
        self.listens.as_ref()
    }

    /// Update listen list
    #[inline]
    pub(crate) fn update_listens(&mut self, address_list: Vec<Multiaddr>) {
        self.listens = address_list;
    }

    /// Set a service notify token
    pub async fn set_service_notify(
        &self,
        proto_id: ProtocolId,
        interval: Duration,
        token: u64,
    ) -> Result {
        self.inner
            .set_service_notify(proto_id, interval, token)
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
        self.inner
            .set_session_notify(session_id, proto_id, interval, token)
            .await
    }

    /// Remove a service timer by a token
    pub async fn remove_service_notify(&self, proto_id: ProtocolId, token: u64) -> Result {
        self.inner.remove_service_notify(proto_id, token).await
    }

    /// Remove a session timer by a token
    pub async fn remove_session_notify(
        &self,
        session_id: SessionId,
        proto_id: ProtocolId,
        token: u64,
    ) -> Result {
        self.inner
            .remove_session_notify(session_id, proto_id, token)
            .await
    }

    /// Close service.
    ///
    /// Order:
    /// 1. close all listens
    /// 2. try close all session's protocol stream
    /// 3. try close all session
    /// 4. close service
    pub async fn close(&self) -> Result {
        self.inner.close().await
    }

    /// Shutdown service, don't care anything, may cause partial message loss
    pub async fn shutdown(&self) -> Result {
        self.inner.shutdown().await
    }

    pub(crate) fn clone_self(&self) -> Self {
        ServiceContext {
            inner: self.inner.clone(),
            listens: self.listens.clone(),
        }
    }
}

/// Protocol handle context
pub struct ProtocolContext {
    inner: ServiceContext,
    /// Protocol id
    pub proto_id: ProtocolId,
}

impl ProtocolContext {
    pub(crate) fn new(service_context: ServiceContext, proto_id: ProtocolId) -> Self {
        ProtocolContext {
            inner: service_context,
            proto_id,
        }
    }

    #[inline]
    pub(crate) fn as_mut<'a, 'b: 'a>(
        &'b mut self,
        session: &'a SessionContext,
    ) -> ProtocolContextMutRef<'a> {
        ProtocolContextMutRef {
            inner: self,
            session,
        }
    }
}

/// Protocol handle context with session context
///
/// Use in the callback method with a clear source of the event
/// means tentacle know the event product from which session
pub struct ProtocolContextMutRef<'a> {
    inner: &'a mut ProtocolContext,
    /// Session context
    pub session: &'a SessionContext,
}

impl ProtocolContextMutRef<'_> {
    /// Send message to current protocol current session
    #[inline]
    pub async fn send_message(&self, data: Bytes) -> Result {
        let proto_id = self.proto_id();
        self.inner
            .send_message_to(self.session.id, proto_id, data)
            .await
    }

    /// Send message to current protocol current session on quick channel
    #[inline]
    pub async fn quick_send_message(&self, data: Bytes) -> Result {
        let proto_id = self.proto_id();
        self.inner
            .quick_send_message_to(self.session.id, proto_id, data)
            .await
    }

    /// Protocol id
    #[inline]
    pub fn proto_id(&self) -> ProtocolId {
        self.inner.proto_id
    }
}

impl Deref for ProtocolContext {
    type Target = ServiceContext;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for ProtocolContext {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl Deref for ProtocolContextMutRef<'_> {
    type Target = ProtocolContext;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.inner
    }
}

impl DerefMut for ProtocolContextMutRef<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::SendResult;
    use futures::{StreamExt, executor::block_on};

    fn make_session_controller(
        id: usize,
        channel_size: usize,
        send_buffer_size: usize,
    ) -> (SessionController, mpsc::Receiver<SessionEvent>) {
        let (tx, rx) = mpsc::channel(channel_size);
        let ctx = Arc::new(SessionContext::new(
            SessionId::new(id),
            "/ip4/127.0.0.1/tcp/1234".parse().unwrap(),
            SessionType::Inbound,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        ));
        (
            SessionController::new(tx, ctx, channel_size, send_buffer_size),
            rx,
        )
    }

    #[test]
    fn test_session_controller_enforces_item_cap_and_reserves_disconnect() {
        let channel_size = 3;
        let send_buffer_size = 10_000;
        let (mut ctrl, mut rx) = make_session_controller(1, channel_size, send_buffer_size);

        // Consumer is paused. Bounded channel accepts `channel_size + 1` items
        // (1 sender), then service-side normal_buffer accepts up to `channel_size`.
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for _ in 0..32 {
            match ctrl.send_protocol_message(
                Priority::Normal,
                ProtocolId::new(1),
                Bytes::from_static(b"1234"),
            ) {
                MessageSendResult::Ok | MessageSendResult::Pending => accepted += 1,
                MessageSendResult::Full => rejected += 1,
                MessageSendResult::Disconnect => panic!("unexpected disconnect"),
            }
        }

        // Exact cap: (channel_size + 1) in channel + channel_size in normal_buffer.
        assert_eq!(ctrl.sender.normal_len(), channel_size);
        assert_eq!(accepted, (channel_size + 1) + channel_size);
        assert!(rejected > 0);
        // Refused items must not inflate pending_data_size.
        assert_eq!(ctrl.inner.pending_data_size(), accepted * 4);

        // High-priority SessionClose must still succeed immediately via the
        // independent high lane and roll back buffered normal messages.
        let close_res = ctrl.send_close(SessionId::new(1));
        assert!(matches!(close_res, SendResult::Ok));
        assert_eq!(ctrl.sender.normal_len(), 0);
        // Only the items already inside the mpsc channel remain accounted for.
        assert_eq!(ctrl.inner.pending_data_size(), (channel_size + 1) * 4);

        // When consumer resumes, SessionClose is delivered first ahead of normal data.
        let (prio, first_event) = block_on(rx.next()).unwrap();
        assert!(prio.is_high());
        assert!(matches!(
            first_event,
            SessionEvent::SessionClose { id } if id == SessionId::new(1)
        ));
    }

    #[test]
    fn test_session_controller_enforces_byte_cap_before_queueing() {
        let (mut ctrl, _rx) = make_session_controller(2, 16, 100);

        assert!(matches!(
            ctrl.send_protocol_message(
                Priority::Normal,
                ProtocolId::new(1),
                Bytes::from(vec![0u8; 40])
            ),
            MessageSendResult::Ok
        ));
        assert!(matches!(
            ctrl.send_protocol_message(
                Priority::Normal,
                ProtocolId::new(1),
                Bytes::from(vec![0u8; 40])
            ),
            MessageSendResult::Ok
        ));
        assert_eq!(ctrl.inner.pending_data_size(), 80);

        // Third 40-byte frame would push pending_data_size to 120 > 100: refused
        // before queueing and adds zero pending bytes.
        assert!(matches!(
            ctrl.send_protocol_message(
                Priority::Normal,
                ProtocolId::new(1),
                Bytes::from(vec![0u8; 40])
            ),
            MessageSendResult::Full
        ));
        assert_eq!(ctrl.inner.pending_data_size(), 80);
        assert_eq!(ctrl.sender.len(), 0);

        // A 20-byte frame fits exactly at 100 bytes.
        assert!(matches!(
            ctrl.send_protocol_message(
                Priority::Normal,
                ProtocolId::new(1),
                Bytes::from(vec![0u8; 20])
            ),
            MessageSendResult::Ok
        ));
        assert_eq!(ctrl.inner.pending_data_size(), 100);
    }

    #[test]
    fn test_session_controller_enforces_high_priority_message_cap_and_close_priority() {
        let channel_size = 2;
        let (mut ctrl, mut rx) = make_session_controller(3, channel_size, 10_000);

        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for _ in 0..16 {
            match ctrl.send_protocol_message(
                Priority::High,
                ProtocolId::new(1),
                Bytes::from_static(b"hi"),
            ) {
                MessageSendResult::Ok | MessageSendResult::Pending => accepted += 1,
                MessageSendResult::Full => rejected += 1,
                MessageSendResult::Disconnect => panic!("unexpected disconnect"),
            }
        }

        assert_eq!(ctrl.sender.high_len(), channel_size);
        assert_eq!(accepted, (channel_size + 1) + channel_size);
        assert!(rejected > 0);
        assert_eq!(ctrl.inner.pending_data_size(), accepted * 2);

        // send_close clears buffered high-priority ProtocolMessages and puts
        // SessionClose at the head of high_buffer without rejecting it.
        let close_res = ctrl.send_close(SessionId::new(3));
        assert!(matches!(close_res, SendResult::Pending));
        assert_eq!(ctrl.sender.high_len(), 1);
        assert_eq!(ctrl.inner.pending_data_size(), (channel_size + 1) * 2);

        // Drain the channel's existing items and flush high_buffer -> SessionClose arrives.
        let mut saw_close = false;
        block_on(async {
            for _ in 0..(channel_size + 1) {
                let _ignore = rx.next().await;
                futures::future::poll_fn(|cx| {
                    let _ignore = ctrl.try_send(cx);
                    std::task::Poll::Ready(())
                })
                .await;
            }
            while let Some((prio, ev)) = rx.next().await {
                if matches!(ev, SessionEvent::SessionClose { .. }) {
                    assert!(prio.is_high());
                    saw_close = true;
                    break;
                }
            }
        });
        assert!(saw_close);
    }
}
