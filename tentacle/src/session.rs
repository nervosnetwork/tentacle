use futures::{SinkExt, channel::mpsc, prelude::*, stream::iter};
use log::{debug, error, log_enabled, trace, warn};
use nohash_hasher::IntMap;
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, FramedParts, LengthDelimitedCodec};
use yamux::{Control, Session as YamuxSession, StreamHandle};

use crate::{
    ProtocolId, SessionId, StreamId, SubstreamReadPart,
    buffer::{Buffer, PriorityBuffer, SendResult},
    channel::{
        QuickSinkExt,
        mpsc::{self as priority_mpsc, Priority},
    },
    context::SessionContext,
    error::{HandshakeErrorKind, ProtocolHandleErrorKind, TransportErrorKind},
    multiaddr::Multiaddr,
    protocol_handle_stream::{ServiceProtocolEvent, SessionProtocolEvent},
    protocol_select::{ProtocolInfo, client_select, server_select},
    secio::PublicKey,
    service::{
        ServiceAsyncControl, SessionType,
        config::{Meta, SessionConfig},
        future_task::BoxedFutureTask,
    },
    substream::{
        EncodeTagCodec, ProtocolEvent, SubstreamBuilder, SubstreamInner, SubstreamWritePartBuilder,
    },
    transports::MultiIncoming,
};

pub trait AsyncRw: AsyncWrite + AsyncRead {}

impl<T: AsyncRead + AsyncWrite> AsyncRw for T {}

pub(crate) fn split_spawn_framed<T, U>(
    part: FramedParts<T, U>,
) -> (
    futures::stream::SplitSink<Framed<T, U>, bytes::Bytes>,
    futures::stream::SplitStream<Framed<T, U>>,
)
where
    T: AsyncRead + AsyncWrite,
    U: crate::traits::Codec,
{
    Framed::from_parts(part).split()
}

/// Event generated/received by the Session
pub(crate) enum SessionEvent {
    /// Session close event
    SessionClose {
        /// Session id
        id: SessionId,
    },
    ListenStart {
        listen_address: Multiaddr,
        incoming: MultiIncoming,
    },
    HandshakeSuccess {
        /// In order to be compatible with multiple underlying connection abstractions,
        /// the dyn trait needs to be used here
        handle: Box<dyn AsyncRw + Send + Unpin + 'static>,
        /// Remote Public key
        public_key: Option<PublicKey>,
        /// Remote address
        address: Multiaddr,
        /// Session type
        ty: SessionType,
        /// listen addr
        listen_address: Option<Multiaddr>,
    },
    /// QUIC handshake completed (TLS + tentacle identity verified) for either
    /// a dial or accept. Bypasses the secio handshake path; the recipient
    /// dispatches into `quic_session_open`.
    #[cfg(feature = "quic")]
    QuicListenAccepted(QuicListenAccepted),
    HandshakeError {
        /// remote address
        address: Multiaddr,
        /// Session type
        ty: SessionType,
        /// error
        error: HandshakeErrorKind,
    },
    DialError {
        /// remote address
        address: Multiaddr,
        /// error
        error: TransportErrorKind,
    },
    ListenError {
        /// listen address
        address: Multiaddr,
        /// error
        error: TransportErrorKind,
    },
    /// Protocol data
    ProtocolMessage {
        /// Protocol id
        proto_id: ProtocolId,
        /// Data
        data: bytes::Bytes,
    },
    /// Protocol open event
    ProtocolOpen {
        /// Protocol id
        proto_id: ProtocolId,
    },
    /// Protocol close event
    ProtocolClose {
        /// Protocol id
        proto_id: ProtocolId,
    },
    StreamStart {
        stream: StreamHandle,
    },
    ChangeState {
        id: SessionId,
        state: SessionState,
        error: Option<io::Error>,
    },
    ProtocolSelectError {
        /// Session id
        id: SessionId,
        /// proto_name
        proto_name: Option<String>,
    },
    SessionTimeout {
        /// Session id
        id: SessionId,
    },
    /// Codec error
    ProtocolError {
        /// Session id
        id: SessionId,
        /// Protocol id
        proto_id: ProtocolId,
        /// Codec error
        error: std::io::Error,
    },
    MuxerError {
        id: SessionId,
        error: std::io::Error,
    },
    /// Protocol handle error, will cause memory leaks/abnormal CPU usage
    ProtocolHandleError {
        /// Error message
        error: ProtocolHandleErrorKind,
        /// Protocol id
        proto_id: ProtocolId,
    },
}

/// Minimum cap on concurrent inbound protocol-selection tasks per session.
pub(crate) const MIN_IN_FLIGHT_INBOUND_SELECTS: usize = 16;

/// Compute the maximum number of concurrent inbound protocol-selection tasks
/// allowed for a single session.
#[inline]
pub(crate) fn max_in_flight_inbound_selects(protocol_count: usize) -> usize {
    protocol_count
        .saturating_mul(2)
        .max(MIN_IN_FLIGHT_INBOUND_SELECTS)
}

/// RAII guard that releases an in-flight inbound protocol-selection slot on drop.
pub(crate) struct InFlightSelectGuard {
    counter: Arc<AtomicUsize>,
}

impl InFlightSelectGuard {
    pub(crate) fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for InFlightSelectGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wrapper for real data streams, such as TCP stream
pub(crate) struct Session {
    control: Control,

    protocol_configs_by_name: HashMap<String, Arc<Meta>>,
    protocol_configs_by_id: IntMap<ProtocolId, Arc<Meta>>,

    config: SessionConfig,

    timeout: Duration,

    keep_buffer: bool,

    state: SessionState,

    context: Arc<SessionContext>,
    service_control: ServiceAsyncControl,

    next_stream: StreamId,

    /// Sub streams maps a stream id to a sender of sub stream
    substreams: IntMap<StreamId, PriorityBuffer<ProtocolEvent>>,
    proto_streams: IntMap<ProtocolId, StreamId>,

    /// Clone to new sub stream
    proto_event_sender: mpsc::Sender<ProtocolEvent>,
    /// Receive events from sub streams
    proto_event_receiver: mpsc::Receiver<ProtocolEvent>,

    /// Send events to service
    service_sender: Buffer<SessionEvent>,
    /// Receive event from service
    service_receiver: priority_mpsc::Receiver<SessionEvent>,

    service_proto_senders: IntMap<ProtocolId, Buffer<ServiceProtocolEvent>>,
    session_proto_senders: IntMap<ProtocolId, Buffer<SessionProtocolEvent>>,

    future_task_sender: mpsc::Sender<BoxedFutureTask>,
    in_flight_inbound_selects: Arc<AtomicUsize>,
    wait_handle: Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )>,
}

impl Session {
    /// New a session
    pub fn new<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        socket: T,
        service_sender: mpsc::Sender<SessionEvent>,
        service_receiver: priority_mpsc::Receiver<SessionEvent>,
        meta: SessionMeta,
        future_task_sender: mpsc::Sender<BoxedFutureTask>,
    ) -> Self {
        let socket = YamuxSession::new(socket, meta.config.yamux_config, meta.context.ty.into());
        let control = socket.control();
        let (proto_event_sender, proto_event_receiver) = mpsc::channel(meta.config.channel_size);
        let mut interval = proto_event_sender.clone();

        // NOTE: A Interval/Delay will block tokio runtime from gracefully shutdown.
        //       So we spawn it in FutureTaskManager
        let mut future_task_sender_ = future_task_sender.clone();
        let timeout = meta.timeout;
        crate::runtime::spawn(async move {
            crate::runtime::delay_for(timeout).await;
            let task = Box::pin(async move {
                if interval.send(ProtocolEvent::TimeoutCheck).await.is_err() {
                    trace!("timeout check send err")
                }
            });
            if future_task_sender_.send(task).await.is_err() {
                trace!("timeout check task send err")
            }
        });
        // background inner socket
        let sid = meta.context.id;
        crate::runtime::spawn(
            InnerSocket::new(socket, meta.event_sender, sid).for_each(|_| future::ready(())),
        );

        Session {
            control,
            protocol_configs_by_name: meta.protocol_configs_by_name,
            protocol_configs_by_id: meta.protocol_configs_by_id,
            config: meta.config,
            timeout: meta.timeout,
            context: meta.context,
            service_control: meta.service_control,
            keep_buffer: meta.keep_buffer,
            next_stream: 0,
            substreams: IntMap::default(),
            proto_streams: IntMap::default(),
            proto_event_sender,
            proto_event_receiver,
            service_sender: Buffer::new(service_sender),
            service_receiver,
            service_proto_senders: meta.service_proto_senders,
            session_proto_senders: meta.session_proto_senders,
            state: SessionState::Normal,
            future_task_sender,
            in_flight_inbound_selects: Arc::new(AtomicUsize::new(0)),
            wait_handle: meta.session_proto_handles,
        }
    }

    /// select procedure
    #[inline(always)]
    fn select_procedure(
        &mut self,
        procedure: impl Future<
            Output = Result<
                (
                    Framed<SubstreamInner, LengthDelimitedCodec>,
                    String,
                    Option<String>,
                ),
                io::Error,
            >,
        > + Send
        + 'static,
        in_flight_guard: Option<InFlightSelectGuard>,
    ) {
        let mut event_sender = self.proto_event_sender.clone();
        let timeout = self.timeout;

        // NOTE: A Interval/Delay will block tokio runtime from gracefully shutdown.
        //       So we spawn it in FutureTaskManager
        let task = Box::pin(async move {
            let _in_flight_guard = in_flight_guard;
            let event = match crate::runtime::timeout(timeout, procedure).await {
                Ok(res) => match res {
                    Ok((handle, name, version)) => match version {
                        Some(version) => ProtocolEvent::Open {
                            substream: Box::new(handle),
                            proto_name: name,
                            version,
                        },
                        None => {
                            debug!("Negotiation to open the protocol {} failed", name);
                            ProtocolEvent::SelectError {
                                proto_name: Some(name),
                            }
                        }
                    },
                    Err(err) => {
                        debug!("stream protocol select err: {:?}", err);
                        ProtocolEvent::SelectError { proto_name: None }
                    }
                },
                Err(err) => {
                    debug!("stream protocol select err: {:?}", err);
                    ProtocolEvent::SelectError { proto_name: None }
                }
            };
            if let Err(err) = event_sender.send(event).await {
                debug!("select result send back error: {:?}", err);
            }
        }) as BoxedFutureTask;

        let mut future_task_sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            if future_task_sender.send(task).await.is_err() {
                trace!("select procedure send err")
            }
        });
    }

    /// After the session is established, the client is requested to open some custom protocol sub stream.
    pub fn open_proto_stream(&mut self, proto_name: &str) {
        debug!("try open proto, {}", proto_name);
        let versions = self.protocol_configs_by_name[proto_name]
            .support_versions
            .clone();
        let proto_info = ProtocolInfo::new(proto_name, versions);
        let mut control = self.control.clone();
        let id = self.context.id;

        let task = async move {
            let handle = match control.open_stream().await {
                Ok(handle) => SubstreamInner::Yamux(handle),
                Err(e) => {
                    debug!("session {} open stream error: {}", id, e);
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            };
            client_select(handle, proto_info).await
        };
        self.select_procedure(task, None);
    }

    /// Push the generated event to the Service
    #[inline]
    fn event_output(&mut self, cx: &mut Context, event: SessionEvent) {
        self.service_sender.push(event);
        self.output(cx);
    }

    #[inline]
    fn output(&mut self, cx: &mut Context) {
        if let SendResult::Disconnect = self.service_sender.try_send(cx) {
            error!("session send to service error: Disconnect");
            self.service_sender.clear();
            self.state = SessionState::Abnormal;
        }
    }

    #[inline]
    fn distribute_to_substream(&mut self, cx: &mut Context) {
        for buffer in self
            .substreams
            .values_mut()
            .filter(|buffer| !buffer.is_empty())
        {
            if let SendResult::Pending = buffer.try_send(cx) {
                if self.context.pending_data_size() > self.config.send_buffer_size {
                    self.state = SessionState::Abnormal;
                    warn!(
                        "session {:?} unable to send message, \
                         user allow buffer size: {}, \
                         current buffer size: {}, so kill it",
                        self.context,
                        self.config.send_buffer_size,
                        self.context.pending_data_size()
                    );
                    buffer.clear();
                    self.event_output(
                        cx,
                        SessionEvent::ChangeState {
                            id: self.context.id,
                            state: SessionState::Abnormal,
                            error: None,
                        },
                    );
                }
                break;
            }
        }
    }

    /// Handling client-initiated open protocol sub stream requests
    fn handle_substream(&mut self, substream: StreamHandle) {
        let max_in_flight = max_in_flight_inbound_selects(self.protocol_configs_by_name.len());
        let Some(guard) =
            InFlightSelectGuard::try_acquire(&self.in_flight_inbound_selects, max_in_flight)
        else {
            debug!(
                "session [{}] dropping inbound substream: in-flight protocol selects reached limit {}",
                self.context.id, max_in_flight
            );
            drop(substream);
            return;
        };

        let proto_metas = self
            .protocol_configs_by_name
            .values()
            .map(|proto_meta| {
                let name = (proto_meta.name)(proto_meta.id);
                let proto_info = ProtocolInfo::new(&name, proto_meta.support_versions.clone());
                let select_fn = (proto_meta.select_version)();
                (name, (proto_info, select_fn))
            })
            .collect();

        let task = server_select(SubstreamInner::Yamux(substream), proto_metas);
        self.select_procedure(task, Some(guard));
    }

    fn open_protocol(
        &mut self,
        cx: &mut Context,
        name: String,
        version: String,
        substream: Box<Framed<SubstreamInner, LengthDelimitedCodec>>,
    ) {
        let proto = match self.protocol_configs_by_name.get(&name) {
            Some(proto) => proto,
            None => {
                // if the server intentionally returns malicious protocol data with arbitrary
                // protocol names, close the connection and feedback error
                self.state = SessionState::Abnormal;
                self.event_output(
                    cx,
                    SessionEvent::ProtocolSelectError {
                        id: self.context.id,
                        proto_name: None,
                    },
                );
                return;
            }
        };

        let proto_id = proto.id;
        // open twice at the same protocol, ignore it
        if self.proto_streams.contains_key(&proto_id) {
            return;
        }

        let before_receive_fn = (proto.before_receive)();
        let (session_to_proto_sender, session_to_proto_receiver) =
            priority_mpsc::channel(self.config.channel_size);

        self.substreams.insert(
            self.next_stream,
            PriorityBuffer::new(session_to_proto_sender.clone()),
        );
        self.proto_streams.insert(proto_id, self.next_stream);
        let raw_part = substream.into_parts();

        match proto.spawn {
            Some(ref spawn) => {
                let codec: Box<dyn crate::traits::Codec + Send + 'static> =
                    Box::new(EncodeTagCodec((proto.codec)()));
                let mut part = FramedParts::new(raw_part.io, codec);
                part.read_buf = raw_part.read_buf;
                part.write_buf = raw_part.write_buf;
                let (write, read) = split_spawn_framed(part);
                let read_part = {
                    SubstreamReadPart {
                        substream: read,
                        before_receive: before_receive_fn,
                        proto_id,
                        stream_id: self.next_stream,
                        version,
                        close_sender: session_to_proto_sender,
                    }
                };

                let write_part = SubstreamWritePartBuilder::new(
                    self.proto_event_sender.clone(),
                    session_to_proto_receiver,
                    self.context.clone(),
                )
                .proto_id(proto_id)
                .stream_id(self.next_stream)
                .config(self.config)
                .build(write);

                crate::runtime::spawn(write_part.for_each(|_| future::ready(())));
                spawn.spawn(self.context.clone(), &self.service_control, read_part);
            }
            None => {
                let mut part = FramedParts::new(raw_part.io, (proto.codec)());
                // Replace buffered data
                part.read_buf = raw_part.read_buf;
                part.write_buf = raw_part.write_buf;
                let frame = Framed::from_parts(part);

                let mut proto_stream = SubstreamBuilder::new(
                    self.proto_event_sender.clone(),
                    session_to_proto_receiver,
                    self.context.clone(),
                )
                .proto_id(proto_id)
                .stream_id(self.next_stream)
                .config(self.config)
                .service_proto_sender(self.service_proto_senders.get(&proto_id).cloned())
                .session_proto_sender(self.session_proto_senders.get(&proto_id).cloned())
                .keep_buffer(self.keep_buffer)
                .before_receive(before_receive_fn)
                .build(frame);

                proto_stream.proto_open(version);
                crate::runtime::spawn(proto_stream.for_each(|_| future::ready(())));
            }
        }

        self.next_stream += 1;

        debug!("session [{}] proto [{}] open", self.context.id, proto_id);
    }

    /// Handling events uploaded by the protocol stream
    fn handle_stream_event(&mut self, cx: &mut Context, event: ProtocolEvent) {
        match event {
            ProtocolEvent::Open {
                proto_name,
                substream,
                version,
            } => {
                self.open_protocol(cx, proto_name, version, substream);
            }
            ProtocolEvent::Close { id, proto_id } => {
                debug!("session [{}] proto [{}] closed", self.context.id, proto_id);
                if self.substreams.remove(&id).is_some() {
                    self.proto_streams.remove(&proto_id);
                }
            }
            ProtocolEvent::Message { .. } => unreachable!(),
            ProtocolEvent::SelectError { proto_name } => self.event_output(
                cx,
                SessionEvent::ProtocolSelectError {
                    id: self.context.id,
                    proto_name,
                },
            ),
            ProtocolEvent::Error {
                proto_id, error, ..
            } => {
                debug!("Codec error: {:?}", error);
                self.event_output(
                    cx,
                    SessionEvent::ProtocolError {
                        id: self.context.id,
                        proto_id,
                        error,
                    },
                )
            }
            ProtocolEvent::TimeoutCheck => {
                if self.substreams.is_empty() {
                    self.event_output(
                        cx,
                        SessionEvent::SessionTimeout {
                            id: self.context.id,
                        },
                    );
                    self.state = SessionState::LocalClose;
                }
            }
        }
    }

    /// Handling events send by the service
    fn handle_session_event(&mut self, cx: &mut Context, event: SessionEvent, priority: Priority) {
        match event {
            SessionEvent::ProtocolMessage { proto_id, data, .. } => {
                if let Some(stream_id) = self.proto_streams.get(&proto_id) {
                    if let Some(buffer) = self.substreams.get_mut(stream_id) {
                        let event = ProtocolEvent::Message { data };
                        if priority.is_high() {
                            buffer.push_high(event)
                        } else {
                            buffer.push_normal(event)
                        }
                        buffer.try_send(cx);
                    }
                } else {
                    trace!("protocol {} not ready", proto_id);
                }
            }
            SessionEvent::SessionClose { .. } => {
                if self.substreams.is_empty() {
                    // if no proto open, just close session
                    self.close_session();
                } else {
                    self.state = SessionState::LocalClose;
                    self.close_all_proto(cx);
                }
            }
            SessionEvent::ProtocolOpen { proto_id, .. } => {
                if self.proto_streams.contains_key(&proto_id) {
                    debug!("proto [{}] has been open", proto_id);
                } else if let Some(name) = self
                    .protocol_configs_by_id
                    .get(&proto_id)
                    .map(|meta| (meta.name)(meta.id))
                {
                    self.open_proto_stream(&name)
                } else {
                    debug!("This protocol [{}] is not supported", proto_id)
                }
            }
            SessionEvent::ProtocolClose { proto_id, .. } => {
                if let Some(stream_id) = self.proto_streams.get(&proto_id) {
                    if let Some(buffer) = self.substreams.get_mut(stream_id) {
                        buffer.push_high(ProtocolEvent::Close {
                            id: *stream_id,
                            proto_id,
                        });
                        buffer.try_send(cx);
                    }
                } else {
                    debug!("proto [{}] has been closed", proto_id);
                }
            }
            SessionEvent::StreamStart { stream } => self.handle_substream(stream),
            SessionEvent::ChangeState { state, error, id } => {
                if self.state == SessionState::Normal {
                    self.state = state;
                    if let Some(err) = error {
                        if !self.keep_buffer {
                            self.service_sender.clear()
                        }
                        self.event_output(cx, SessionEvent::MuxerError { id, error: err })
                    }
                }
            }
            _ => (),
        }
    }

    fn recv_substreams(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        match Pin::new(&mut self.proto_event_receiver)
            .as_mut()
            .poll_next(cx)
        {
            Poll::Ready(Some(event)) => {
                // Local close means user doesn't want any message from this session
                // But when remote close, we should try my best to accept all data as much as possible
                if !self.state.is_local_close() {
                    self.handle_stream_event(cx, event);
                    Poll::Ready(Some(()))
                } else {
                    Poll::Ready(None)
                }
            }
            Poll::Ready(None) => {
                // Drop by self
                self.state = SessionState::LocalClose;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn recv_service(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        match Pin::new(&mut self.service_receiver).as_mut().poll_next(cx) {
            Poll::Ready(Some((priority, event))) => {
                if !self.state.is_normal() {
                    Poll::Ready(None)
                } else {
                    self.handle_session_event(cx, event, priority);
                    Poll::Ready(Some(()))
                }
            }
            Poll::Ready(None) => {
                // Must drop by service
                self.state = SessionState::LocalClose;
                self.clean();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Try close all protocol
    #[inline]
    fn close_all_proto(&mut self, cx: &mut Context) {
        if self.context.closed.load(Ordering::SeqCst) {
            self.close_session()
        } else {
            for (pid, buffer) in self.substreams.iter_mut() {
                buffer.push_high(ProtocolEvent::Close {
                    id: *pid,
                    proto_id: 0.into(),
                });
                buffer.try_send(cx);
            }
            self.context.closed.store(true, Ordering::SeqCst);
        }
    }

    /// Close session
    fn close_session(&mut self) {
        self.context.closed.store(true, Ordering::SeqCst);

        let (mut sender, mut events) = self.service_sender.take();
        events.push_back(SessionEvent::SessionClose {
            id: self.context.id,
        });

        crate::runtime::spawn(async move {
            let mut iter = iter(events).map(Ok);
            if let Err(e) = sender.send_all(&mut iter).await {
                debug!("session close event send to service error: {:?}", e)
            }
        });
        self.clean();
    }

    #[cold]
    fn wait_handle_poll(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        for (sender, mut handle) in self.wait_handle.split_off(0) {
            if let Some(sender) = sender {
                // don't care about it
                let _ignore = sender.send(());
            }
            match handle.poll_unpin(cx) {
                Poll::Pending => {
                    self.wait_handle.push((None, handle));
                }
                Poll::Ready(_) => (),
            }
        }
        if self.wait_handle.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }

    /// Clean env
    fn clean(&mut self) {
        self.substreams.clear();
        self.service_receiver.close();
        self.proto_event_receiver.close();

        let mut control = self.control.clone();
        crate::runtime::spawn(async move {
            control.close().await;
        });
    }

    #[inline]
    fn flush(&mut self, cx: &mut Context) {
        self.distribute_to_substream(cx);
        if !self.service_sender.is_empty() {
            self.output(cx);
        }
    }
}

impl Stream for Session {
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        if log_enabled!(target: "tentacle", log::Level::Debug) {
            debug!(
                "session [{}], [{:?}], proto count [{}], state: {:?} ,\
             read buf: {}, write buf: {}",
                self.context.id,
                self.context.ty,
                self.substreams.len(),
                self.state,
                self.service_sender.len(),
                self.substreams
                    .values()
                    .map(PriorityBuffer::len)
                    .sum::<usize>(),
            );
        }

        // double check here
        if self.state.is_local_close() {
            debug!(
                "Session({:?}) finished, self.state.is_local_close()",
                self.context.id
            );
            return Poll::Ready(None);
        }

        self.flush(cx);

        futures::ready!(crate::runtime::poll_proceed(cx));

        let mut is_pending = self.recv_substreams(cx).is_pending();

        is_pending &= self.recv_service(cx).is_pending();

        match self.state {
            SessionState::LocalClose | SessionState::Abnormal => {
                debug!(
                    "Session({:?}) finished, LocalClose||Abnormal",
                    self.context.id
                );
                ::std::mem::take(&mut self.proto_streams);
                self.close_session();
                return self.wait_handle_poll(cx);
            }
            SessionState::RemoteClose => {
                // try close all protocol stream, and then close session
                if self.proto_streams.is_empty() {
                    debug!("Session({:?}) finished, RemoteClose", self.context.id);
                    self.close_session();
                    return self.wait_handle_poll(cx);
                } else {
                    self.close_all_proto(cx);
                }
            }
            SessionState::Normal => (),
        }

        if is_pending {
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::{
        InFlightSelectGuard, InnerSocket, MIN_IN_FLIGHT_INBOUND_SELECTS, Session, SessionEvent,
        SessionMeta, max_in_flight_inbound_selects, split_spawn_framed,
    };
    use crate::{
        ProtocolId, SessionId,
        builder::MetaBuilder,
        channel::mpsc as priority_mpsc,
        context::SessionContext,
        multiaddr::Multiaddr,
        protocol_select::{ProtocolInfo, client_select},
        service::{
            ServiceAsyncControl, ServiceControl, SessionType, config::SessionConfig,
            future_task::FutureTaskManager,
        },
    };
    use bytes::{Bytes, BytesMut};
    use futures::{StreamExt, channel::mpsc as fmpsc};
    use std::{
        collections::HashMap,
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_util::codec::{Encoder, FramedParts, LengthDelimitedCodec};
    use yamux::{Config as YamuxConfig, Session as YamuxSession};

    #[tokio::test]
    async fn split_spawn_framed_reads_buffered_first_frame() {
        let (io, _peer) = duplex(64);
        let mut codec = LengthDelimitedCodec::new();
        let mut read_buf = BytesMut::new();
        codec
            .encode(Bytes::from_static(b"init"), &mut read_buf)
            .expect("encode buffered first frame");

        let mut parts = FramedParts::new::<Bytes>(io, codec);
        parts.read_buf = read_buf;

        let (_write, mut read) = split_spawn_framed(parts);
        let first = read
            .next()
            .await
            .expect("buffered frame should be available")
            .expect("buffered frame should decode");

        assert_eq!(first.freeze(), Bytes::from_static(b"init"));
    }

    #[test]
    fn in_flight_select_guard_enforces_limit_and_releases_on_drop() {
        assert_eq!(
            max_in_flight_inbound_selects(0),
            MIN_IN_FLIGHT_INBOUND_SELECTS
        );
        assert_eq!(
            max_in_flight_inbound_selects(3),
            MIN_IN_FLIGHT_INBOUND_SELECTS
        );
        assert_eq!(max_in_flight_inbound_selects(12), 24);

        let counter = Arc::new(AtomicUsize::new(0));
        let g1 = InFlightSelectGuard::try_acquire(&counter, 2).expect("slot 1");
        let g2 = InFlightSelectGuard::try_acquire(&counter, 2).expect("slot 2");
        assert!(InFlightSelectGuard::try_acquire(&counter, 2).is_none());
        assert_eq!(counter.load(Ordering::Acquire), 2);

        drop(g1);
        assert_eq!(counter.load(Ordering::Acquire), 1);
        let g3 = InFlightSelectGuard::try_acquire(&counter, 2).expect("re-acquired slot");
        assert!(InFlightSelectGuard::try_acquire(&counter, 2).is_none());

        drop(g2);
        drop(g3);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn inner_socket_applies_backpressure_when_channel_full() {
        let (server_io, client_io) = duplex(64 * 1024);
        let yamux_cfg = YamuxConfig {
            enable_keepalive: false,
            ..Default::default()
        };
        let server_yamux = YamuxSession::new_server(server_io, yamux_cfg);
        let client_yamux = YamuxSession::new_client(client_io, yamux_cfg);
        let mut client_ctrl = client_yamux.control();
        let client_driver = tokio::spawn(client_yamux.for_each(|_| futures::future::ready(())));

        // Channel buffer of 1; InnerSocket owns the single sender (capacity 1 + 1 guaranteed slot).
        let (sender, mut receiver) = priority_mpsc::channel(1);
        let mut inner = InnerSocket::new(server_yamux, sender, SessionId::new(1));

        // Open 5 streams from the client and send SYN frames by writing 0 bytes / flushing.
        let mut client_streams = Vec::new();
        for _ in 0..5 {
            let mut s = client_ctrl.open_stream().await.expect("open client stream");
            s.flush().await.expect("flush syn");
            client_streams.push(s);
        }

        // Poll InnerSocket until it fills the channel and parks on a pending_stream.
        let mut delivered_before_park = 0usize;
        while tokio::time::timeout(Duration::from_millis(50), inner.next())
            .await
            .is_ok()
        {
            delivered_before_park += 1;
            assert!(
                delivered_before_park <= 4,
                "InnerSocket must park under channel backpressure instead of draining all streams"
            );
        }
        assert!(
            inner.pending_stream.is_some(),
            "InnerSocket should hold one pending stream when channel is full"
        );

        // Drive InnerSocket in the background while draining the receiver; all 5 streams must arrive.
        let inner_driver = tokio::spawn(inner.for_each(|_| futures::future::ready(())));
        let mut received = 0usize;
        while received < 5 {
            let (_prio, ev) = tokio::time::timeout(Duration::from_secs(2), receiver.next())
                .await
                .expect("timed out waiting for StreamStart")
                .expect("receiver closed unexpectedly");
            assert!(matches!(ev, SessionEvent::StreamStart { .. }));
            received += 1;
        }
        assert_eq!(received, 5);

        drop(client_streams);
        client_ctrl.close().await;
        drop(receiver);
        let _ignore = inner_driver.await;
        let _ignore = client_driver.await;
    }

    #[tokio::test]
    async fn session_caps_concurrent_inbound_server_selects_and_recovers() {
        let (server_io, client_io) = duplex(128 * 1024);
        let yamux_cfg = YamuxConfig {
            enable_keepalive: false,
            max_stream_count: 64,
            ..Default::default()
        };

        let proto_id = ProtocolId::new(1);
        let proto_meta = MetaBuilder::new()
            .id(proto_id)
            .name(|_| "/test/proto".to_owned())
            .support_versions(vec!["1.0.0".to_owned()])
            .build();
        let mut protocol_configs_by_name = HashMap::new();
        let mut protocol_configs_by_id = nohash_hasher::IntMap::default();
        protocol_configs_by_name.insert("/test/proto".to_owned(), Arc::clone(&proto_meta.inner));
        protocol_configs_by_id.insert(proto_id, Arc::clone(&proto_meta.inner));

        let max_in_flight = max_in_flight_inbound_selects(protocol_configs_by_name.len());
        assert_eq!(max_in_flight, MIN_IN_FLIGHT_INBOUND_SELECTS);

        let context = Arc::new(SessionContext::new(
            SessionId::new(1),
            Multiaddr::from_str("/ip4/127.0.0.1/tcp/1234").unwrap(),
            SessionType::Inbound,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        ));
        let (service_sender, _service_receiver) = fmpsc::channel(128);
        let (to_session_sender, to_session_receiver) = priority_mpsc::channel(128);
        let (ctrl_sender, _ctrl_receiver) = priority_mpsc::channel(8);
        let service_control: ServiceAsyncControl =
            ServiceControl::new(ctrl_sender, Arc::new(AtomicBool::new(false))).into();
        let (future_task_sender, future_task_receiver) = fmpsc::channel(128);
        let shutdown = Arc::new(AtomicBool::new(false));
        let task_manager = FutureTaskManager::new(future_task_receiver, Arc::clone(&shutdown));
        let task_manager_handle =
            tokio::spawn(task_manager.for_each(|_| futures::future::ready(())));

        let session_config = SessionConfig {
            yamux_config: yamux_cfg,
            ..Default::default()
        };
        let meta = SessionMeta::new(
            Duration::from_secs(5),
            context,
            to_session_sender,
            service_control,
        )
        .config(session_config)
        .protocol_by_name(protocol_configs_by_name)
        .protocol_by_id(protocol_configs_by_id);

        let session = Session::new(
            server_io,
            service_sender,
            to_session_receiver,
            meta,
            future_task_sender,
        );
        let in_flight_counter = Arc::clone(&session.in_flight_inbound_selects);
        let session_handle = tokio::spawn(session.for_each(|_| futures::future::ready(())));

        let client_yamux = YamuxSession::new_client(client_io, yamux_cfg);
        let mut client_ctrl = client_yamux.control();
        let client_driver = tokio::spawn(client_yamux.for_each(|_| futures::future::ready(())));

        // Open `max_in_flight` stalled streams (SYN sent, no protocol-select payload).
        let mut stalled_streams = Vec::with_capacity(max_in_flight);
        for _ in 0..max_in_flight {
            let mut s = client_ctrl
                .open_stream()
                .await
                .expect("open stalled stream");
            s.flush().await.expect("flush syn");
            stalled_streams.push(s);
        }

        // Wait until all `max_in_flight` server_select slots are occupied.
        tokio::time::timeout(Duration::from_secs(2), async {
            while in_flight_counter.load(Ordering::Acquire) < max_in_flight {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("all in-flight select slots should be occupied");
        assert_eq!(in_flight_counter.load(Ordering::Acquire), max_in_flight);

        // Open 6 additional streams beyond the cap; they must be immediately reset
        // and must never push `in_flight_inbound_selects` above `max_in_flight`.
        for _ in 0..6 {
            let mut extra = client_ctrl.open_stream().await.expect("open extra stream");
            extra.flush().await.expect("flush extra syn");
            let mut buf = [0u8; 8];
            let read_res = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buf))
                .await
                .expect("excess stream should be rejected promptly");
            assert!(
                matches!(read_res, Ok(0) | Err(_)),
                "excess stream must be reset/closed, got {:?}",
                read_res
            );
            assert!(
                in_flight_counter.load(Ordering::Acquire) <= max_in_flight,
                "in-flight count must stay bounded by max_in_flight"
            );
        }

        // Drop stalled client streams so their server_select tasks exit and release slots.
        drop(stalled_streams);
        tokio::time::timeout(Duration::from_secs(2), async {
            while in_flight_counter.load(Ordering::Acquire) > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("in-flight select slots must return to 0 after stalled streams close");

        // Verify normal protocol negotiation works cleanly once slots are freed.
        let valid_stream = client_ctrl.open_stream().await.expect("open valid stream");
        let (_, selected_name, selected_ver) = tokio::time::timeout(
            Duration::from_secs(2),
            client_select(
                valid_stream,
                ProtocolInfo::new("/test/proto", vec!["1.0.0".to_owned()]),
            ),
        )
        .await
        .expect("valid protocol select timed out")
        .expect("valid protocol select failed");
        assert_eq!(selected_name, "/test/proto");
        assert_eq!(selected_ver.as_deref(), Some("1.0.0"));

        client_ctrl.close().await;
        shutdown.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), session_handle)
            .await
            .expect("session should exit cleanly")
            .expect("session join");
        let _ignore = tokio::time::timeout(Duration::from_secs(2), client_driver).await;
        task_manager_handle.abort();
    }
}

/// Carrier for a successfully-handshaken QUIC session that needs to be
/// registered with `InnerService`. Used by the listen task and by
/// `dial_inner` to hand a [`crate::quic::session::QuicHandshake`] back to
/// `InnerService` without coupling the `SessionEvent` enum to quinn types.
#[cfg(feature = "quic")]
pub(crate) struct QuicListenAccepted {
    pub(crate) session: crate::quic::session::QuicHandshake,
    pub(crate) public_key: PublicKey,
    pub(crate) address: Multiaddr,
    pub(crate) listen_address: Option<Multiaddr>,
    pub(crate) ty: SessionType,
}

pub(crate) struct SessionMeta {
    pub(crate) config: SessionConfig,
    pub(crate) protocol_configs_by_name: HashMap<String, Arc<Meta>>,
    pub(crate) protocol_configs_by_id: IntMap<ProtocolId, Arc<Meta>>,
    pub(crate) context: Arc<SessionContext>,
    pub(crate) timeout: Duration,
    pub(crate) keep_buffer: bool,
    pub(crate) service_proto_senders: IntMap<ProtocolId, Buffer<ServiceProtocolEvent>>,
    pub(crate) session_proto_senders: IntMap<ProtocolId, Buffer<SessionProtocolEvent>>,
    pub(crate) event_sender: priority_mpsc::Sender<SessionEvent>,
    pub(crate) service_control: ServiceAsyncControl,
    pub(crate) session_proto_handles: Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )>,
}

impl SessionMeta {
    pub fn new(
        timeout: Duration,
        context: Arc<SessionContext>,
        event_sender: priority_mpsc::Sender<SessionEvent>,
        control: ServiceAsyncControl,
    ) -> Self {
        SessionMeta {
            config: SessionConfig::default(),
            protocol_configs_by_name: HashMap::new(),
            protocol_configs_by_id: HashMap::default(),
            context,
            timeout,
            keep_buffer: false,
            service_proto_senders: HashMap::default(),
            session_proto_senders: HashMap::default(),
            session_proto_handles: Vec::new(),
            service_control: control,
            event_sender,
        }
    }

    pub fn protocol_by_name(mut self, config: HashMap<String, Arc<Meta>>) -> Self {
        self.protocol_configs_by_name = config;
        self
    }

    pub fn protocol_by_id(mut self, config: IntMap<ProtocolId, Arc<Meta>>) -> Self {
        self.protocol_configs_by_id = config;
        self
    }

    pub fn config(mut self, config: SessionConfig) -> Self {
        self.config = config;
        self
    }

    pub fn keep_buffer(mut self, keep: bool) -> Self {
        self.keep_buffer = keep;
        self
    }

    pub fn service_proto_senders(
        mut self,
        senders: IntMap<ProtocolId, Buffer<ServiceProtocolEvent>>,
    ) -> Self {
        self.service_proto_senders = senders;
        self
    }

    pub fn session_senders(
        mut self,
        senders: IntMap<ProtocolId, Buffer<SessionProtocolEvent>>,
    ) -> Self {
        self.session_proto_senders = senders;
        self
    }

    pub fn session_proto_handles(
        mut self,
        handles: Vec<(
            Option<futures::channel::oneshot::Sender<()>>,
            crate::runtime::JoinHandle<()>,
        )>,
    ) -> Self {
        self.session_proto_handles = handles;
        self
    }
}

/// Session state
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum SessionState {
    /// Close by remote, accept all data as much as possible
    RemoteClose,
    /// Close by self, don't receive any more
    LocalClose,
    /// Normal communication
    Normal,
    /// Abnormal state
    Abnormal,
}

impl SessionState {
    #[inline]
    pub(crate) fn is_local_close(self) -> bool {
        matches!(self, SessionState::LocalClose)
    }

    #[inline]
    pub(crate) fn is_normal(self) -> bool {
        matches!(self, SessionState::Normal)
    }
}

struct InnerSocket<T> {
    socket: YamuxSession<T>,
    sender: priority_mpsc::Sender<SessionEvent>,
    pending_stream: Option<StreamHandle>,
    id: SessionId,
}

impl<T> InnerSocket<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn new(
        socket: YamuxSession<T>,
        sender: priority_mpsc::Sender<SessionEvent>,
        id: SessionId,
    ) -> Self {
        InnerSocket {
            socket,
            sender,
            pending_stream: None,
            id,
        }
    }

    fn flush_pending_stream(&mut self, cx: &mut Context) -> Poll<Result<(), ()>> {
        if self.pending_stream.is_some() {
            match self.sender.poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Some(stream) = self.pending_stream.take()
                        && self
                            .sender
                            .start_quick_send(SessionEvent::StreamStart { stream })
                            .is_err()
                    {
                        return Poll::Ready(Err(()));
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => {
                    self.pending_stream = None;
                    Poll::Ready(Err(()))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl<T> Stream for InnerSocket<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        futures::ready!(crate::runtime::poll_proceed(cx));

        if self.pending_stream.is_some() {
            return match self.flush_pending_stream(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Some(())),
                Poll::Ready(Err(())) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            };
        }

        match Pin::new(&mut self.socket).as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(stream))) => {
                self.pending_stream = Some(stream);
                match self.flush_pending_stream(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Some(())),
                    Poll::Ready(Err(())) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Ready(None) => {
                let mut sender = self.sender.clone();
                let id = self.id;

                crate::runtime::spawn(async move {
                    let _ignore = sender
                        .quick_send(SessionEvent::ChangeState {
                            state: SessionState::RemoteClose,
                            error: None,
                            id,
                        })
                        .await;
                });
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(err))) => {
                debug!("session poll error: {:?}", err);

                let event = match err.kind() {
                    ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::NotConnected
                    | ErrorKind::UnexpectedEof => SessionEvent::ChangeState {
                        state: SessionState::RemoteClose,
                        error: None,
                        id: self.id,
                    },
                    _ => {
                        debug!("MuxerError: {:?}", err);

                        SessionEvent::ChangeState {
                            state: SessionState::Abnormal,
                            error: Some(err),
                            id: self.id,
                        }
                    }
                };
                let mut sender = self.sender.clone();

                crate::runtime::spawn(async move {
                    let _ignore = sender.quick_send(event).await;
                });

                Poll::Ready(None)
            }
        }
    }
}
