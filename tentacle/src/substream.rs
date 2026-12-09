use futures::{
    SinkExt, StreamExt, channel::mpsc, prelude::*, stream::SplitSink, stream::SplitStream,
    stream::iter,
};
use log::debug;
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::codec::{Framed, length_delimited::LengthDelimitedCodec};

use crate::{
    ProtocolId, StreamId,
    buffer::{Buffer, SendResult},
    builder::BeforeReceive,
    channel::{QuickSinkExt, mpsc as priority_mpsc, mpsc::Priority},
    context::SessionContext,
    protocol_handle_stream::{ServiceProtocolEvent, SessionProtocolEvent},
    service::config::SessionConfig,
    traits::Codec,
};

#[derive(Debug)]
pub(crate) enum SubstreamInner {
    Yamux(yamux::StreamHandle),
    #[cfg(feature = "quic")]
    Quic(crate::quic::stream::QuicBiStream),
}

impl AsyncRead for SubstreamInner {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SubstreamInner {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Event generated/received by the protocol stream
#[derive(Debug)]
pub(crate) enum ProtocolEvent {
    /// The protocol is normally open
    Open {
        /// Protocol name
        proto_name: String,
        /// Framed substream handle for the negotiated protocol
        substream: Box<Framed<SubstreamInner, LengthDelimitedCodec>>,
        /// Protocol version
        version: String,
    },
    /// The protocol close
    Close {
        /// Stream id
        id: StreamId,
        /// Protocol id
        proto_id: ProtocolId,
    },
    /// Protocol data outbound and inbound
    Message {
        /// Data
        data: bytes::Bytes,
    },
    SelectError {
        proto_name: Option<String>,
    },
    /// Codec error
    Error {
        /// Protocol id
        proto_id: ProtocolId,
        /// Codec error
        error: std::io::Error,
    },
    TimeoutCheck,
}

fn poll_next_protocol_event(
    receiver: &mut priority_mpsc::Receiver<ProtocolEvent>,
    pending_events: &mut VecDeque<(Priority, ProtocolEvent)>,
    allow_data: bool,
    cx: &mut Context,
) -> Poll<Option<(Priority, ProtocolEvent)>> {
    if allow_data {
        if let Some(event) = pending_events.pop_front() {
            return Poll::Ready(Some(event));
        }
        return Pin::new(receiver).as_mut().poll_next(cx);
    }

    loop {
        match receiver.poll_next_high(cx) {
            Poll::Ready(Some(event)) => {
                if matches!(event, ProtocolEvent::Message { .. }) {
                    // Defer quick data while keeping control events (such as
                    // ProtocolEvent::Close) moving ahead of it.
                    pending_events.push_back((Priority::High, event));
                } else {
                    return Poll::Ready(Some((Priority::High, event)));
                }
            }
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => return Poll::Pending,
        }
    }
}

fn clear_write_buffers_and_release_pending(
    context: &SessionContext,
    high_write_buf: &mut VecDeque<bytes::Bytes>,
    write_buf: &mut VecDeque<bytes::Bytes>,
    pending_events: &mut VecDeque<(Priority, ProtocolEvent)>,
) {
    let mut discarded = 0usize;
    for frame in high_write_buf.drain(..) {
        discarded = discarded.saturating_add(frame.len());
    }
    for frame in write_buf.drain(..) {
        discarded = discarded.saturating_add(frame.len());
    }
    for (_, event) in pending_events.drain(..) {
        if let ProtocolEvent::Message { data } = event {
            discarded = discarded.saturating_add(data.len());
        }
    }
    if discarded > 0 {
        context.decr_pending_data_size(discarded);
    }
}

/// Each custom protocol in a session corresponds to a sub stream
/// Can be seen as the route of each protocol
pub(crate) struct Substream<U> {
    substream: Framed<SubstreamInner, U>,
    id: StreamId,
    proto_id: ProtocolId,

    context: Arc<SessionContext>,

    config: SessionConfig,
    /// The buffer will be prioritized for send to underlying network
    high_write_buf: VecDeque<bytes::Bytes>,
    // The buffer which will send to underlying network
    write_buf: VecDeque<bytes::Bytes>,
    dead: bool,
    keep_buffer: bool,

    /// Send event to session
    event_sender: Buffer<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
    pending_events: VecDeque<(Priority, ProtocolEvent)>,

    service_proto_sender: Option<Buffer<ServiceProtocolEvent>>,
    session_proto_sender: Option<Buffer<SessionProtocolEvent>>,
    before_receive: Option<BeforeReceive>,
}

impl<U> Substream<U>
where
    U: Codec + Unpin,
{
    pub fn proto_open(&mut self, version: String) {
        if let Some(ref mut buffer) = self.service_proto_sender {
            buffer.push(ServiceProtocolEvent::Connected {
                session: self.context.clone(),
                version: version.clone(),
            })
        }

        if let Some(ref mut buffer) = self.session_proto_sender {
            buffer.push(SessionProtocolEvent::Opened { version })
        }
    }

    fn push_front(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_front(frame);
        } else {
            self.write_buf.push_front(frame);
        }
    }

    fn push_back(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_back(frame);
        } else {
            self.write_buf.push_back(frame);
        }
    }

    /// Sink `start_send` Ready -> data send to buffer
    /// Sink `start_send` NotReady -> buffer full need poll complete
    #[inline]
    fn send_inner(
        &mut self,
        cx: &mut Context,
        frame: bytes::Bytes,
        priority: Priority,
    ) -> Result<bool, io::Error> {
        let data_size = frame.len();
        let mut sink = Pin::new(&mut self.substream);

        match sink.as_mut().poll_ready(cx)? {
            Poll::Ready(()) => {
                sink.as_mut().start_send(frame)?;
                self.context.decr_pending_data_size(data_size);
                Ok(false)
            }
            Poll::Pending => {
                self.push_front(priority, frame);
                self.poll_complete(cx)?;
                Ok(true)
            }
        }
    }

    /// Send data to the lower `yamux` sub stream
    fn send_data(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        while let Some(frame) = self.high_write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::High)? {
                return Ok(true);
            }
        }

        while let Some(frame) = self.write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::Normal)? {
                return Ok(true);
            }
        }

        self.poll_complete(cx)
    }

    fn has_write_backpressure(&self) -> bool {
        self.high_write_buf.len() + self.write_buf.len() > self.config.send_event_size()
    }

    /// https://docs.rs/tokio/0.1.19/tokio/prelude/trait.Sink.html
    /// Must use poll complete to ensure data send to lower-level
    ///
    /// Sink `poll_complete` Ready -> no buffer remain, flush all
    /// Sink `poll_complete` NotReady -> there is more work left to do, may wake up next poll
    fn poll_complete(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        match Pin::new(&mut self.substream).poll_flush(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(res) => res.map(|_| false),
        }
    }

    /// Close protocol sub stream
    fn close_proto_stream(&mut self, cx: &mut Context) {
        self.event_receiver.close();
        if let Poll::Ready(Err(e)) = Pin::new(self.substream.get_mut()).poll_shutdown(cx) {
            log::trace!("sub stream poll shutdown err {}", e)
        }

        if !self.keep_buffer {
            self.event_sender.clear()
        }

        if let Some(ref mut service_proto_sender) = self.service_proto_sender {
            let (mut sender, mut events) = service_proto_sender.take();
            events.push_back(ServiceProtocolEvent::Disconnected {
                id: self.context.id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to proto handle error: {:?}", e)
                }
            });
        }

        if let Some(ref mut session_proto_sender) = self.session_proto_sender {
            let (mut sender, mut events) = session_proto_sender.take();
            events.push_back(SessionProtocolEvent::Closed);
            if self.context.closed.load(Ordering::SeqCst) {
                events.push_back(SessionProtocolEvent::Disconnected);
            }
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to proto handle error: {:?}", e)
                }
            });
        }

        if !self.context.closed.load(Ordering::SeqCst) {
            let (mut sender, mut events) = self.event_sender.take();
            events.push_back(ProtocolEvent::Close {
                id: self.id,
                proto_id: self.proto_id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to session error: {:?}", e)
                }
            });
        } else {
            self.output(cx);
        }
    }

    /// When send or receive message error, output error and close stream
    fn error_close(&mut self, cx: &mut Context, error: io::Error) {
        self.dead = true;
        match error.kind() {
            ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof => return,
            _ => (),
        }
        self.event_sender.push(ProtocolEvent::Error {
            proto_id: self.proto_id,
            error,
        });
        self.close_proto_stream(cx);
    }

    /// Handling commands send by session
    fn handle_proto_event(
        &mut self,
        cx: &mut Context,
        event: ProtocolEvent,
        priority: Priority,
    ) -> bool {
        match event {
            ProtocolEvent::Message { data } => {
                self.push_back(priority, data);

                match self.send_data(cx) {
                    Ok(is_pending) => return is_pending,
                    Err(err) => {
                        // Whether it is a read send error or a flush error,
                        // the most essential problem is that there is a problem with the external network.
                        // Close the protocol stream directly.
                        debug!(
                            "protocol [{}] close because of extern network",
                            self.proto_id
                        );
                        self.output_event(
                            cx,
                            ProtocolEvent::Error {
                                proto_id: self.proto_id,
                                error: err,
                            },
                        );
                        self.dead = true;
                    }
                }
            }
            ProtocolEvent::Close { .. } => {
                clear_write_buffers_and_release_pending(
                    &self.context,
                    &mut self.high_write_buf,
                    &mut self.write_buf,
                    &mut self.pending_events,
                );
                self.dead = true;
            }
            _ => (),
        }
        false
    }

    fn distribute_to_user_level(&mut self, cx: &mut Context) {
        if let Some(ref mut buffer) = self.service_proto_sender {
            match buffer.try_send(cx) {
                SendResult::Disconnect => self.dead = true,
                SendResult::Pending => debug!("service proto [{}] handle is full", self.proto_id),
                SendResult::Ok => (),
            }
        }

        if let Some(ref mut buffer) = self.session_proto_sender {
            match buffer.try_send(cx) {
                SendResult::Disconnect => self.dead = true,
                SendResult::Pending => debug!("session proto [{}] handle is full", self.proto_id),
                SendResult::Ok => (),
            }
        }
        if self.dead {
            self.output(cx);
        }
    }

    /// Send event to user
    #[inline]
    fn output_event(&mut self, cx: &mut Context, event: ProtocolEvent) {
        self.event_sender.push(event);
        self.output(cx);
    }

    #[inline]
    fn output(&mut self, cx: &mut Context) {
        if let SendResult::Disconnect = self.event_sender.try_send(cx) {
            debug!("proto send to session error: disconnect, may be kill by remote");
            self.dead = true;
        }
    }

    fn recv_event(&mut self, cx: &mut Context, allow_data: bool) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        let allow_data = allow_data && !self.has_write_backpressure();

        match poll_next_protocol_event(
            &mut self.event_receiver,
            &mut self.pending_events,
            allow_data,
            cx,
        ) {
            Poll::Ready(Some((priority, event))) => {
                if self.handle_proto_event(cx, event, priority) {
                    Poll::Pending
                } else {
                    Poll::Ready(Some(()))
                }
            }
            Poll::Ready(None) => {
                // Must be session close
                self.dead = true;
                if let Poll::Ready(Err(e)) = Pin::new(self.substream.get_mut()).poll_shutdown(cx) {
                    log::trace!("sub stream poll shutdown err {}", e)
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn recv_frame(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        if self
            .service_proto_sender
            .as_ref()
            .map(Buffer::len)
            .unwrap_or_default()
            > self.config.recv_event_size()
            || self
                .session_proto_sender
                .as_ref()
                .map(Buffer::len)
                .unwrap_or_default()
                > self.config.recv_event_size()
        {
            return Poll::Pending;
        }

        match Pin::new(&mut self.substream).as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let data = match self.before_receive {
                    Some(ref function) => match function(data) {
                        Ok(data) => data,
                        Err(err) => {
                            self.error_close(cx, err);
                            return Poll::Ready(None);
                        }
                    },
                    None => data.freeze(),
                };

                if let Some(ref mut buffer) = self.session_proto_sender {
                    buffer.push(SessionProtocolEvent::Received { data: data.clone() })
                }

                if let Some(ref mut buffer) = self.service_proto_sender {
                    buffer.push(ServiceProtocolEvent::Received {
                        id: self.context.id,
                        data,
                    })
                }

                self.distribute_to_user_level(cx);

                Poll::Ready(Some(()))
            }
            Poll::Ready(None) => {
                debug!("protocol [{}] close", self.proto_id);
                self.dead = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(err))) => {
                debug!("sub stream codec error: {:?}", err);
                self.error_close(cx, err);
                Poll::Ready(None)
            }
        }
    }

    #[inline]
    fn flush(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        let mut is_pending = self.poll_complete(cx)?;
        if !self
            .service_proto_sender
            .as_ref()
            .map(|buffer| buffer.is_empty())
            .unwrap_or(true)
            || !self
                .session_proto_sender
                .as_ref()
                .map(|buffer| buffer.is_empty())
                .unwrap_or(true)
        {
            self.distribute_to_user_level(cx);
        }

        if !self.event_sender.is_empty()
            || !self.write_buf.is_empty()
            || !self.high_write_buf.is_empty()
        {
            self.output(cx);

            match self.send_data(cx) {
                Ok(pending) => is_pending |= pending,
                Err(err) => return Err(err),
            }
        }
        Ok(is_pending)
    }
}

impl<U> Stream for Substream<U>
where
    U: Codec + Unpin,
{
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        // double check here
        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            debug!(
                "Substream({}) finished, self.dead || self.context.closed.load(Ordering::SeqCst), head",
                self.id
            );
            self.close_proto_stream(cx);
            return Poll::Ready(None);
        }

        let write_pending = match self.flush(cx) {
            Ok(pending) => pending,
            Err(err) => {
                debug!(
                    "Substream({}) finished with flush error: {:?}",
                    self.id, err
                );
                self.error_close(cx, err);
                return Poll::Ready(None);
            }
        };

        debug!(
            "Substream({}) write buf: {}, read buf: {}",
            self.id,
            self.write_buf.len(),
            self.event_sender.len()
        );

        futures::ready!(crate::runtime::poll_proceed(cx));

        let mut is_pending = self.recv_frame(cx).is_pending();

        is_pending &= if write_pending {
            self.recv_event(cx, false).is_pending()
        } else {
            self.recv_event(cx, true).is_pending()
        };

        if is_pending {
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

pub(crate) struct SubstreamBuilder {
    id: StreamId,
    proto_id: ProtocolId,
    keep_buffer: bool,
    config: SessionConfig,

    context: Arc<SessionContext>,

    service_proto_sender: Option<Buffer<ServiceProtocolEvent>>,
    session_proto_sender: Option<Buffer<SessionProtocolEvent>>,
    before_receive: Option<BeforeReceive>,

    /// Send event to session
    event_sender: mpsc::Sender<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
}

impl SubstreamBuilder {
    pub fn new(
        event_sender: mpsc::Sender<ProtocolEvent>,
        event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
        context: Arc<SessionContext>,
    ) -> Self {
        SubstreamBuilder {
            service_proto_sender: None,
            session_proto_sender: None,
            before_receive: None,
            event_receiver,
            event_sender,
            context,
            id: 0,
            proto_id: 0.into(),
            keep_buffer: false,
            config: SessionConfig::default(),
        }
    }

    pub fn stream_id(mut self, id: StreamId) -> Self {
        self.id = id;
        self
    }

    pub fn proto_id(mut self, id: ProtocolId) -> Self {
        self.proto_id = id;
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

    pub fn service_proto_sender(mut self, sender: Option<Buffer<ServiceProtocolEvent>>) -> Self {
        self.service_proto_sender = sender;
        self
    }

    pub fn session_proto_sender(mut self, sender: Option<Buffer<SessionProtocolEvent>>) -> Self {
        self.session_proto_sender = sender;
        self
    }

    pub fn before_receive(mut self, f: Option<BeforeReceive>) -> Self {
        self.before_receive = f;
        self
    }

    pub fn build<U>(self, substream: Framed<SubstreamInner, U>) -> Substream<U>
    where
        U: Codec,
    {
        Substream {
            substream,
            id: self.id,
            proto_id: self.proto_id,
            config: self.config,
            context: self.context,

            high_write_buf: VecDeque::new(),

            write_buf: VecDeque::new(),
            dead: false,
            keep_buffer: self.keep_buffer,

            event_sender: Buffer::new(self.event_sender),
            event_receiver: self.event_receiver,
            pending_events: VecDeque::new(),

            service_proto_sender: self.service_proto_sender,
            session_proto_sender: self.session_proto_sender,
            before_receive: self.before_receive,
        }
    }
}

/* Code organization under read-write separation */

pub(crate) struct SubstreamWritePart<U> {
    substream: SplitSink<Framed<SubstreamInner, U>, bytes::Bytes>,
    id: StreamId,
    proto_id: ProtocolId,

    dead: bool,
    config: SessionConfig,

    /// The buffer will be prioritized for send to underlying network
    high_write_buf: VecDeque<bytes::Bytes>,
    // The buffer which will send to underlying network
    write_buf: VecDeque<bytes::Bytes>,

    /// Send event to session
    event_sender: Buffer<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
    pending_events: VecDeque<(Priority, ProtocolEvent)>,

    context: Arc<SessionContext>,
}

impl<U> SubstreamWritePart<U>
where
    U: Codec + Unpin,
{
    fn push_front(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_front(frame);
        } else {
            self.write_buf.push_front(frame);
        }
    }

    fn push_back(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_back(frame);
        } else {
            self.write_buf.push_back(frame);
        }
    }

    /// Sink `start_send` Ready -> data send to buffer
    /// Sink `start_send` NotReady -> buffer full need poll complete
    #[inline]
    fn send_inner(
        &mut self,
        cx: &mut Context,
        frame: bytes::Bytes,
        priority: Priority,
    ) -> Result<bool, io::Error> {
        let data_size = frame.len();
        let mut sink = Pin::new(&mut self.substream);

        match sink.as_mut().poll_ready(cx)? {
            Poll::Ready(()) => {
                sink.as_mut().start_send(frame)?;
                self.context.decr_pending_data_size(data_size);
                Ok(false)
            }
            Poll::Pending => {
                self.push_front(priority, frame);
                self.poll_complete(cx)?;
                Ok(true)
            }
        }
    }

    fn poll_complete(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        match Pin::new(&mut self.substream).poll_flush(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(res) => res.map(|_| false),
        }
    }

    /// Send data to the lower `yamux` sub stream
    fn send_data(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        while let Some(frame) = self.high_write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::High)? {
                return Ok(true);
            }
        }

        while let Some(frame) = self.write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::Normal)? {
                return Ok(true);
            }
        }

        self.poll_complete(cx)
    }

    fn has_write_backpressure(&self) -> bool {
        self.high_write_buf.len() + self.write_buf.len() > self.config.send_event_size()
    }

    #[inline]
    fn flush(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        let mut is_pending = self.poll_complete(cx)?;
        if !self.event_sender.is_empty()
            || !self.write_buf.is_empty()
            || !self.high_write_buf.is_empty()
        {
            self.output(cx);

            match self.send_data(cx) {
                Ok(pending) => is_pending |= pending,
                Err(err) => return Err(err),
            }
        }
        Ok(is_pending)
    }

    /// Handling commands send by session
    fn handle_proto_event(
        &mut self,
        cx: &mut Context,
        event: ProtocolEvent,
        priority: Priority,
    ) -> bool {
        match event {
            ProtocolEvent::Message { data } => {
                self.push_back(priority, data);

                match self.send_data(cx) {
                    Ok(is_pending) => return is_pending,
                    Err(err) => {
                        // Whether it is a read send error or a flush error,
                        // the most essential problem is that there is a problem with the external network.
                        // Close the protocol stream directly.
                        debug!(
                            "protocol [{}] close because of extern network",
                            self.proto_id
                        );
                        self.output_event(
                            cx,
                            ProtocolEvent::Error {
                                proto_id: self.proto_id,
                                error: err,
                            },
                        );
                        self.dead = true;
                    }
                }
            }
            ProtocolEvent::Close { .. } => {
                clear_write_buffers_and_release_pending(
                    &self.context,
                    &mut self.high_write_buf,
                    &mut self.write_buf,
                    &mut self.pending_events,
                );
                self.dead = true;
            }
            _ => (),
        }
        false
    }

    fn recv_event(&mut self, cx: &mut Context, allow_data: bool) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        let allow_data = allow_data && !self.has_write_backpressure();

        match poll_next_protocol_event(
            &mut self.event_receiver,
            &mut self.pending_events,
            allow_data,
            cx,
        ) {
            Poll::Ready(Some((priority, event))) => {
                if self.handle_proto_event(cx, event, priority) {
                    Poll::Pending
                } else {
                    Poll::Ready(Some(()))
                }
            }
            Poll::Ready(None) => {
                // Must be session close
                self.dead = true;
                if let Poll::Ready(Err(e)) = Pin::new(&mut self.substream).poll_close(cx) {
                    log::trace!("sub stream poll shutdown err {}", e)
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// When send or receive message error, output error and close stream
    fn error_close(&mut self, cx: &mut Context, error: io::Error) {
        self.dead = true;
        match error.kind() {
            ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof => return,
            _ => (),
        }
        self.event_sender.push(ProtocolEvent::Error {
            proto_id: self.proto_id,
            error,
        });
        self.close_proto_stream(cx);
    }

    fn close_proto_stream(&mut self, cx: &mut Context) {
        self.event_receiver.close();
        if let Poll::Ready(Err(e)) = Pin::new(&mut self.substream).poll_close(cx) {
            log::trace!("sub stream poll shutdown err {}", e)
        }
        if !self.context.closed.load(Ordering::SeqCst) {
            let (mut sender, mut events) = self.event_sender.take();
            events.push_back(ProtocolEvent::Close {
                id: self.id,
                proto_id: self.proto_id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to session error: {:?}", e)
                }
            });
        } else {
            self.output(cx);
        }
    }

    /// Send event to user
    #[inline]
    fn output_event(&mut self, cx: &mut Context, event: ProtocolEvent) {
        self.event_sender.push(event);
        self.output(cx);
    }

    #[inline]
    fn output(&mut self, cx: &mut Context) {
        if let SendResult::Disconnect = self.event_sender.try_send(cx) {
            debug!("proto send to session error: disconnect, may be kill by remote");
            self.dead = true;
        }
    }
}

impl<U> Stream for SubstreamWritePart<U>
where
    U: Codec + Unpin,
{
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        // double check here
        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            debug!(
                "Substream({}) finished, self.dead || self.context.closed.load(Ordering::SeqCst), head",
                self.id
            );
            self.close_proto_stream(cx);
            return Poll::Ready(None);
        }

        let write_pending = match self.flush(cx) {
            Ok(pending) => pending,
            Err(err) => {
                debug!(
                    "Substream({}) finished with flush error: {:?}",
                    self.id, err
                );
                self.error_close(cx, err);
                return Poll::Ready(None);
            }
        };

        debug!(
            "Substream({}) write buf: {}, read buf: {}",
            self.id,
            self.write_buf.len(),
            self.event_sender.len()
        );

        futures::ready!(crate::runtime::poll_proceed(cx));

        let is_pending = if write_pending {
            self.recv_event(cx, false).is_pending()
        } else {
            self.recv_event(cx, true).is_pending()
        };

        if is_pending {
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

/// Protocol Stream read part
pub struct SubstreamReadPart {
    pub(crate) substream: SplitStream<Framed<SubstreamInner, Box<dyn Codec + Send + 'static>>>,
    pub(crate) before_receive: Option<BeforeReceive>,
    pub(crate) proto_id: ProtocolId,
    pub(crate) stream_id: StreamId,
    pub(crate) version: String,
    pub(crate) close_sender: priority_mpsc::Sender<ProtocolEvent>,
}

impl SubstreamReadPart {
    /// protocol id of this stream
    pub fn protocol_id(&self) -> ProtocolId {
        self.proto_id
    }
    /// protocol version
    pub fn version(&self) -> &str {
        self.version.as_str()
    }
}

impl Drop for SubstreamReadPart {
    fn drop(&mut self) {
        let mut sender = self.close_sender.clone();
        let id = self.stream_id;
        let pid = self.proto_id;
        crate::runtime::spawn(async move {
            let _ignore = sender
                .quick_send(ProtocolEvent::Close { id, proto_id: pid })
                .await;
        });
    }
}

impl Stream for SubstreamReadPart {
    type Item = Result<bytes::Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        futures::ready!(crate::runtime::poll_proceed(cx));
        match self.substream.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let data = match self.before_receive {
                    Some(ref function) => match function(data) {
                        Ok(data) => data,
                        Err(err) => {
                            return Poll::Ready(Some(Err(err)));
                        }
                    },
                    None => data.freeze(),
                };
                Poll::Ready(Some(Ok(data)))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(crate) struct SubstreamWritePartBuilder {
    id: StreamId,
    proto_id: ProtocolId,
    config: SessionConfig,

    context: Arc<SessionContext>,

    /// Send event to session
    event_sender: mpsc::Sender<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
}

impl SubstreamWritePartBuilder {
    pub fn new(
        event_sender: mpsc::Sender<ProtocolEvent>,
        event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
        context: Arc<SessionContext>,
    ) -> Self {
        SubstreamWritePartBuilder {
            event_receiver,
            event_sender,
            context,
            id: 0,
            proto_id: 0.into(),
            config: SessionConfig::default(),
        }
    }

    pub fn stream_id(mut self, id: StreamId) -> Self {
        self.id = id;
        self
    }

    pub fn proto_id(mut self, id: ProtocolId) -> Self {
        self.proto_id = id;
        self
    }

    pub fn config(mut self, config: SessionConfig) -> Self {
        self.config = config;
        self
    }

    pub fn build<U>(
        self,
        substream: SplitSink<Framed<SubstreamInner, U>, bytes::Bytes>,
    ) -> SubstreamWritePart<U>
    where
        U: Codec,
    {
        SubstreamWritePart {
            substream,
            id: self.id,
            proto_id: self.proto_id,
            config: self.config,
            context: self.context,

            high_write_buf: VecDeque::new(),

            write_buf: VecDeque::new(),
            dead: false,

            event_sender: Buffer::new(self.event_sender),
            event_receiver: self.event_receiver,
            pending_events: VecDeque::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionId;
    use crate::service::SessionType;
    use bytes::Bytes;
    use futures::task::noop_waker_ref;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize},
    };
    use yamux::{
        Config as YamuxConfig, Session as YamuxSession, session::SessionType as YamuxSessionType,
    };

    fn session_context() -> Arc<SessionContext> {
        Arc::new(SessionContext::new(
            SessionId(1),
            "/ip4/127.0.0.1/tcp/1337".parse().unwrap(),
            SessionType::Outbound,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        ))
    }

    #[test]
    fn write_pending_still_handles_high_priority_close() {
        let (raw, _peer) = tokio::io::duplex(64);
        let mut config = YamuxConfig::default();
        config.enable_keepalive = false;
        let mut yamux = YamuxSession::new(raw, config, YamuxSessionType::Client);
        let stream = yamux.open_stream().unwrap();
        let substream = Framed::new(SubstreamInner::Yamux(stream), LengthDelimitedCodec::new());
        let (sink, _read) = substream.split();

        let (session_event_tx, _session_event_rx) = mpsc::channel(16);
        let (proto_event_tx, proto_event_rx) = priority_mpsc::channel(16);
        let context = session_context();
        let mut write_part =
            SubstreamWritePartBuilder::new(session_event_tx, proto_event_rx, context.clone())
                .build(sink);

        let frame = Bytes::from(vec![
            7;
            yamux::config::INITIAL_STREAM_WINDOW as usize + 1024
        ]);
        context.incr_pending_data_size(frame.len());
        write_part.write_buf.push_back(frame);

        struct FlagWaker(AtomicBool);
        impl futures::task::ArcWake for FlagWaker {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.0.store(true, Ordering::SeqCst);
            }
        }
        let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = futures::task::waker_ref(&woken);
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut write_part).poll_next(&mut cx).is_pending());
        assert!(!woken.0.load(Ordering::SeqCst));

        proto_event_tx
            .try_quick_send(ProtocolEvent::Close {
                id: write_part.id,
                proto_id: write_part.proto_id,
            })
            .unwrap();
        assert!(
            woken.0.load(Ordering::SeqCst),
            "enqueueing Close under write_pending must wake the substream task"
        );

        assert!(Pin::new(&mut write_part).poll_next(&mut cx).is_ready());
        assert!(write_part.dead);
        assert!(write_part.high_write_buf.is_empty());
        assert!(write_part.write_buf.is_empty());
        assert_eq!(
            context.pending_data_size(),
            0,
            "Close must release pending_data_size for discarded write frames"
        );
    }

    #[test]
    fn poll_next_high_does_not_drain_normal_messages_and_handles_closed_with_buffered_normal() {
        let (tx, mut rx) = priority_mpsc::channel(16);
        tx.try_send(ProtocolEvent::Message {
            data: Bytes::from_static(b"data"),
        })
        .unwrap();
        tx.try_quick_send(ProtocolEvent::Close {
            id: 1,
            proto_id: 1.into(),
        })
        .unwrap();

        let waker = noop_waker_ref();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            rx.poll_next_high(&mut cx),
            Poll::Ready(Some(ProtocolEvent::Close { .. }))
        ));
        // Drop sender while a normal-priority message is still buffered:
        // poll_next_high must NOT treat the stream as closed/ended prematurely.
        drop(tx);
        assert!(matches!(rx.poll_next_high(&mut cx), Poll::Pending));
        assert!(matches!(
            rx.try_next().unwrap(),
            Some((Priority::Normal, ProtocolEvent::Message { .. }))
        ));
        assert!(matches!(rx.poll_next_high(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn write_pending_quick_data_does_not_hide_close_in_substream_and_write_part() {
        struct FlagWaker(AtomicBool);
        impl futures::task::ArcWake for FlagWaker {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.0.store(true, Ordering::SeqCst);
            }
        }

        // Case 1: SubstreamWritePart
        {
            let (raw, _peer) = tokio::io::duplex(64);
            let mut config = YamuxConfig::default();
            config.enable_keepalive = false;
            let mut yamux = YamuxSession::new(raw, config, YamuxSessionType::Client);
            let stream = yamux.open_stream().unwrap();
            let substream = Framed::new(SubstreamInner::Yamux(stream), LengthDelimitedCodec::new());
            let (sink, _read) = substream.split();

            let (session_event_tx, _session_event_rx) = mpsc::channel(16);
            let (proto_event_tx, proto_event_rx) = priority_mpsc::channel(16);
            let context = session_context();
            let mut write_part =
                SubstreamWritePartBuilder::new(session_event_tx, proto_event_rx, context.clone())
                    .build(sink);

            let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
            let waker = futures::task::waker_ref(&woken);
            let mut cx = Context::from_waker(&waker);

            let quick_data = Bytes::from_static(b"quick");
            context.incr_pending_data_size(quick_data.len());
            proto_event_tx
                .try_quick_send(ProtocolEvent::Message { data: quick_data })
                .unwrap();

            // Poll with allow_data = false: defers quick data and registers waker.
            assert!(write_part.recv_event(&mut cx, false).is_pending());
            assert_eq!(write_part.pending_events.len(), 1);
            woken.0.store(false, Ordering::SeqCst);

            // Enqueue Close behind deferred quick data: must wake and bypass.
            proto_event_tx
                .try_quick_send(ProtocolEvent::Close {
                    id: write_part.id,
                    proto_id: write_part.proto_id,
                })
                .unwrap();
            assert!(woken.0.load(Ordering::SeqCst));
            assert!(write_part.recv_event(&mut cx, false).is_ready());
            assert!(write_part.dead);
            assert_eq!(context.pending_data_size(), 0);
        }

        // Case 2: Ordinary Substream
        {
            let (raw, _peer) = tokio::io::duplex(64);
            let mut config = YamuxConfig::default();
            config.enable_keepalive = false;
            let mut yamux = YamuxSession::new(raw, config, YamuxSessionType::Client);
            let stream = yamux.open_stream().unwrap();
            let framed = Framed::new(SubstreamInner::Yamux(stream), LengthDelimitedCodec::new());

            let (session_event_tx, _session_event_rx) = mpsc::channel(16);
            let (proto_event_tx, proto_event_rx) = priority_mpsc::channel(16);
            let context = session_context();
            let mut sub = SubstreamBuilder::new(session_event_tx, proto_event_rx, context.clone())
                .build(framed);

            let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
            let waker = futures::task::waker_ref(&woken);
            let mut cx = Context::from_waker(&waker);

            let quick_data = Bytes::from_static(b"quick");
            context.incr_pending_data_size(quick_data.len());
            proto_event_tx
                .try_quick_send(ProtocolEvent::Message { data: quick_data })
                .unwrap();

            assert!(sub.recv_event(&mut cx, false).is_pending());
            assert_eq!(sub.pending_events.len(), 1);
            woken.0.store(false, Ordering::SeqCst);

            proto_event_tx
                .try_quick_send(ProtocolEvent::Close {
                    id: sub.id,
                    proto_id: sub.proto_id,
                })
                .unwrap();
            assert!(woken.0.load(Ordering::SeqCst));
            assert!(sub.recv_event(&mut cx, false).is_ready());
            assert!(sub.dead);
            assert_eq!(context.pending_data_size(), 0);
        }
    }
}
