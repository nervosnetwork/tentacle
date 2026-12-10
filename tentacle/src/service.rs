use futures::{SinkExt, channel::mpsc, future::poll_fn, prelude::*, stream::StreamExt};
use log::{debug, error, trace, warn};
use nohash_hasher::IntMap;
use secio::KeyProvider;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

#[cfg(not(target_family = "wasm"))]
use crate::service::helper::Listener;
use crate::{
    ProtocolId, SessionId,
    buffer::{Buffer, SendResult},
    channel::{mpsc as priority_mpsc, mpsc::Priority},
    context::{MessageSendResult, ServiceContext, SessionContext, SessionController},
    error::{DialerErrorKind, ListenErrorKind, ProtocolHandleErrorKind, TransportErrorKind},
    multiaddr::{Multiaddr, Protocol},
    protocol_handle_stream::{
        ServiceProtocolEvent, ServiceProtocolStream, SessionProtocolEvent, SessionProtocolStream,
    },
    secio::PublicKey,
    service::{
        config::{ServiceConfig, State},
        event::{ServiceEventAndError, ServiceTask},
        future_task::{BoxedFutureTask, FutureTaskManager},
        helper::{HandshakeContext, Source},
    },
    session::{Session, SessionEvent, SessionMeta},
    traits::ServiceHandle,
    transports::{MultiIncoming, MultiTransport, TransportDial, TransportListen},
    utils::extract_peer_id,
};

#[cfg(feature = "quic")]
use crate::{
    quic::{
        endpoint::{QuicEndpoint, QuicEndpointHandle},
        session::QuicSession,
    },
    session::QuicListenAccepted,
    utils::{TransportType, find_type},
};

pub(crate) mod config;
mod control;
pub(crate) mod event;
pub(crate) mod future_task;
mod helper;

pub use crate::service::{
    config::{
        HandshakeType, ProtocolHandle, ProtocolMeta, SocketState, TargetProtocol, TargetSession,
        TcpSocket, TransformerContext,
    },
    control::{ServiceAsyncControl, ServiceControl},
    event::{RawSessionInfo, ServiceError, ServiceEvent},
    helper::SessionType,
};
use bytes::Bytes;

#[cfg(feature = "tls")]
pub use crate::service::config::TlsConfig;

type Result<T> = std::result::Result<T, TransportErrorKind>;

/// Output of the transport-agnostic session-registration steps. The caller
/// uses these fields to build a per-multiplexer session loop (`Session` for
/// yamux, `QuicSession` for QUIC).
struct SessionOpenContext {
    target: TargetProtocol,
    meta: SessionMeta,
    service_event_receiver: priority_mpsc::Receiver<SessionEvent>,
    session_open_ack: futures::channel::oneshot::Receiver<()>,
}

/// Outcome of resolving `(HandshakeType, quic_config)` at service
/// construction time. Each variant is dispatched to a different user-
/// visible error by [`InnerService::resolve_quic_endpoint`], so the
/// caller can distinguish "user didn't enable QUIC" from "user enabled
/// it incorrectly" from "user enabled it correctly but build failed".
#[cfg(feature = "quic")]
enum QuicEndpointSlot {
    /// `(HandshakeType::Noop, None)` — neither secio nor QUIC was
    /// requested. Dial / listen of `/quic-v1` surfaces as
    /// [`TransportErrorKind::NotSupported`].
    NotRequested,
    /// `(HandshakeType::Secio, None)` — service has a secio identity
    /// but `ServiceBuilder::quic_config(...)` was not called. Surfaces
    /// as [`QuicErrorKind::NotConfigured`] so the user gets an
    /// actionable hint instead of the generic `NotSupported`.
    NotConfigured,
    /// `(HandshakeType::Noop, Some)` — user enabled QUIC but the
    /// service has no secio identity to bind into the TLS cert, or
    /// `QuicEndpoint::new` failed at build time. Surfaces as
    /// [`QuicErrorKind::Misconfigured`].
    Misconfigured(String),
    /// `(HandshakeType::Secio, Some)` and `QuicEndpoint::new` succeeded.
    Ready(Arc<dyn QuicEndpointHandle>),
}

struct InnerService<K> {
    protocol_configs: IntMap<ProtocolId, ProtocolMeta>,

    sessions: IntMap<SessionId, SessionController>,

    multi_transport: MultiTransport,

    /// Five-state QUIC endpoint slot capturing every distinct outcome of
    /// `(HandshakeType, quic_config)` so each can be reported with a
    /// precise error instead of collapsing into `NotSupported`.
    /// See [`QuicEndpointSlot`] for the per-state user-visible error.
    #[cfg(feature = "quic")]
    quic_endpoint: QuicEndpointSlot,

    handshake_type: HandshakeType<K>,

    listens: HashSet<Multiaddr>,

    #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
    igd_client: Option<crate::upnp::IgdClient>,

    dial_protocols: HashMap<Multiaddr, TargetProtocol>,
    config: ServiceConfig,
    /// service state
    state: State,

    next_session: SessionId,

    before_sends: IntMap<ProtocolId, Box<dyn Fn(bytes::Bytes) -> bytes::Bytes + Send + 'static>>,

    handle_sender: Buffer<ServiceEventAndError>,

    future_task_sender: mpsc::Sender<BoxedFutureTask>,

    service_proto_handles: IntMap<ProtocolId, Buffer<ServiceProtocolEvent>>,

    session_proto_handles: HashMap<(SessionId, ProtocolId), Buffer<SessionProtocolEvent>>,

    /// Send events to service, clone to session
    session_event_sender: mpsc::Sender<SessionEvent>,
    /// Receive event from service
    session_event_receiver: mpsc::Receiver<SessionEvent>,

    /// External event is passed in from this
    service_context: ServiceContext,
    /// External event receiver
    service_task_receiver: priority_mpsc::Receiver<ServiceTask>,

    shutdown: Arc<AtomicBool>,

    wait_handle: Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )>,
}

/// An abstraction of p2p service, currently only supports TCP/websocket protocol
pub struct Service<T, K> {
    /// Can be upgrade to list service level protocols
    handle: T,
    service_context: ServiceContext,
    recv: mpsc::Receiver<ServiceEventAndError>,

    // Future task manager
    future_task_manager: Option<FutureTaskManager>,

    inner_service: Option<InnerService<K>>,
}

impl<T, K> Service<T, K>
where
    T: ServiceHandle + Unpin,
    K: KeyProvider,
{
    /// New a Service
    pub(crate) fn new(
        protocol_configs: IntMap<ProtocolId, ProtocolMeta>,
        handle: T,
        handshake_type: HandshakeType<K>,
        forever: bool,
        config: ServiceConfig,
    ) -> Self {
        let (session_event_sender, session_event_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let (task_sender, task_receiver) =
            priority_mpsc::channel(config.session_config.channel_size);
        let (future_task_sender, future_task_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let (user_handle_sender, user_handle_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let shutdown = Arc::new(AtomicBool::new(false));
        #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
        let igd_client = if config.upnp {
            crate::upnp::IgdClient::new()
        } else {
            None
        };

        let service_context = ServiceContext::new(task_sender, shutdown.clone());

        // QUIC endpoint is built up-front (binding nothing) so that listen /
        // dial calls can clone it. Each `(HandshakeType, quic_config)`
        // combination is recorded as a distinct `QuicEndpointSlot` so
        // subsequent listen / dial calls can report a precise error
        // instead of collapsing into `NotSupported`.
        #[cfg(feature = "quic")]
        let quic_endpoint: QuicEndpointSlot = match (&handshake_type, config.quic_config.as_ref()) {
            (HandshakeType::Secio(key), Some(cfg)) => {
                match QuicEndpoint::new(key.clone(), cfg.clone()) {
                    Ok(ep) => QuicEndpointSlot::Ready(Arc::new(ep) as Arc<dyn QuicEndpointHandle>),
                    Err(e) => {
                        let msg = format!("failed to build quic endpoint: {:?}", e);
                        log::error!("{}", msg);
                        QuicEndpointSlot::Misconfigured(msg)
                    }
                }
            }
            (HandshakeType::Noop, Some(_)) => {
                let msg = "ServiceBuilder::quic_config(...) was set but \
                           HandshakeType::Noop has no secio identity to bind \
                           into the QUIC TLS certificate"
                    .to_string();
                log::error!("{}", msg);
                QuicEndpointSlot::Misconfigured(msg)
            }
            (HandshakeType::Secio(_), None) => QuicEndpointSlot::NotConfigured,
            (HandshakeType::Noop, None) => QuicEndpointSlot::NotRequested,
        };

        Service {
            handle,
            service_context: service_context.clone_self(),
            recv: user_handle_receiver,

            future_task_manager: Some(FutureTaskManager::new(
                future_task_receiver,
                shutdown.clone(),
            )),

            inner_service: Some(InnerService {
                protocol_configs,
                before_sends: HashMap::default(),
                handle_sender: Buffer::new(user_handle_sender),
                future_task_sender,
                handshake_type,
                #[cfg(feature = "quic")]
                quic_endpoint,
                multi_transport: {
                    #[cfg(target_family = "wasm")]
                    let transport = MultiTransport::new(config.timeout.timeout);
                    #[allow(clippy::let_and_return)]
                    #[cfg(not(target_family = "wasm"))]
                    let transport = MultiTransport::new(
                        config.timeout,
                        config.tcp_config.clone(),
                        config.trusted_proxies.clone(),
                    );
                    #[cfg(feature = "tls")]
                    let transport = transport.tls_config(config.tls_config.clone());
                    transport
                },
                sessions: HashMap::default(),
                service_proto_handles: HashMap::default(),
                session_proto_handles: HashMap::default(),
                listens: HashSet::new(),
                #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
                igd_client,
                dial_protocols: HashMap::default(),
                state: State::new(forever),
                next_session: SessionId::default(),
                session_event_sender,
                session_event_receiver,
                service_context,
                config,
                service_task_receiver: task_receiver,
                shutdown,
                wait_handle: Vec::new(),
            }),
        }
    }

    /// Listen on the given address.
    ///
    /// Return really listen multiaddr, but if use `/dns4/localhost/tcp/80`,
    /// it will return original value, and create a future task to DNS resolver later.
    pub async fn listen(&mut self, address: Multiaddr) -> Result<Multiaddr> {
        let inner = self.inner_service.as_mut().unwrap();

        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return inner.listen_quic(address).await;
        }

        let listen_future = inner.multi_transport.clone().listen(address.clone())?;

        #[cfg(target_family = "wasm")]
        unreachable!();

        #[cfg(not(target_family = "wasm"))]
        match listen_future.await {
            Ok((addr, incoming)) => {
                let listen_address = addr.clone();

                let _ignore = inner.handle_sender.push_and_try_send(
                    ServiceEvent::ListenStarted {
                        address: listen_address.clone(),
                    }
                    .into(),
                );
                #[cfg(feature = "upnp")]
                if let Some(client) = inner.igd_client.as_mut() {
                    client.register(&listen_address)
                }
                let clear_addr = listen_address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                inner.listens.insert(clear_addr);

                if !matches!(incoming, MultiIncoming::TcpUpgrade) {
                    inner.spawn_listener(incoming, listen_address);
                }

                Ok(addr)
            }
            Err(err) => Err(err),
        }
    }

    /// Dial the given address, doesn't actually make a request, just generate a future
    pub async fn dial(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<&mut Self> {
        let inner = self.inner_service.as_mut().unwrap();

        // Skip if the exact address or any other address with the same
        // /p2p/<peer_id> is already being dialed. Mirrors the check in
        // `handle_service_task`'s `ServiceTask::Dial` arm so both entry
        // points behave identically across transports.
        if inner.dial_protocols.contains_key(&address)
            || extract_peer_id(&address)
                .map(|peer_id| {
                    inner.dial_protocols.keys().any(|addr| {
                        if let Some(addr_peer_id) = extract_peer_id(addr) {
                            addr_peer_id == peer_id
                        } else {
                            false
                        }
                    })
                })
                .unwrap_or_default()
        {
            return Ok(self);
        }

        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            inner.dial_inner_quic(address, target)?;
            return Ok(self);
        }

        let dial_future = inner.multi_transport.clone().dial(address.clone())?;

        match dial_future.await {
            Ok((addr, incoming)) => {
                inner.handshake(incoming, SessionType::Outbound, addr, None);
                inner.dial_protocols.insert(address, target);
                inner.state.increase();
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// Get service control, control can send tasks externally to the runtime inside
    pub fn control(&self) -> &ServiceAsyncControl {
        self.service_context.control()
    }

    /// start service
    pub async fn run(&mut self) {
        let mut inner = self.inner_service.take().unwrap();
        if let Some(stream) = self.future_task_manager.take() {
            let (sender, receiver) = futures::channel::oneshot::channel();
            let handle = crate::runtime::spawn(async move {
                future::select(stream.for_each(|_| future::ready(())), receiver).await;
            });
            inner.wait_handle.push((Some(sender), handle));
            inner.init_proto_handles();
        }

        crate::runtime::spawn(async move { inner.run().await });

        while let Some(s) = self.recv.next().await {
            match s {
                ServiceEventAndError::Event {
                    event,
                    wait_response,
                } => {
                    self.handle
                        .handle_event(&mut self.service_context, event)
                        .await;
                    if let Some(tx) = wait_response {
                        let _ignore = tx.send(());
                    }
                }
                ServiceEventAndError::Error(e) => {
                    self.handle.handle_error(&mut self.service_context, e).await
                }
                ServiceEventAndError::Update { listen_addrs } => {
                    self.service_context.update_listens(listen_addrs)
                }
            }
        }
    }
}

impl<K> InnerService<K>
where
    K: KeyProvider,
{
    #[cfg(not(target_family = "wasm"))]
    fn spawn_listener(&mut self, incoming: MultiIncoming, listen_address: Multiaddr) {
        let listener = Listener {
            inner: incoming,
            handshake_type: self.handshake_type.clone(),
            event_sender: self.session_event_sender.clone(),
            max_frame_length: self.config.max_frame_length,
            timeout: self.config.timeout.timeout,
            listen_addr: listen_address,
            future_task_sender: self.future_task_sender.clone(),
            listens_upgrade_modes: self.multi_transport.listens_upgrade_modes.clone(),
        };
        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let res = sender
                .send(Box::pin(listener.for_each(|_| future::ready(()))))
                .await;
            if res.is_err() {
                trace!("spawn listener fail")
            }
        });
    }

    /// Use by inner
    fn listen_inner(&mut self, address: Multiaddr) -> Result<()> {
        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return self.listen_inner_quic(address);
        }

        let listen_future = self.multi_transport.clone().listen(address.clone())?;

        #[cfg(not(target_family = "wasm"))]
        {
            let mut sender = self.session_event_sender.clone();
            let task = async move {
                let result = listen_future.await;
                let event = match result {
                    Ok((addr, incoming)) => SessionEvent::ListenStart {
                        listen_address: addr,
                        incoming,
                    },
                    Err(error) => SessionEvent::ListenError { address, error },
                };
                if let Err(err) = sender.send(event).await {
                    error!("Listen address result send back error: {:?}", err);
                }
            };
            let mut sender = self.future_task_sender.clone();
            crate::runtime::spawn(async move {
                let _ignore = sender.send(Box::pin(task)).await;
            });

            self.state.increase();
        }

        Ok(())
    }

    /// Use by inner
    #[inline(always)]
    fn dial_inner(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<()> {
        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return self.dial_inner_quic(address, target);
        }

        let dial_future = self.multi_transport.clone().dial(address.clone())?;
        self.dial_protocols.insert(address.clone(), target);

        let handshake_type = self.handshake_type.clone();
        let timeout = self.config.timeout.timeout;
        let max_frame_length = self.config.max_frame_length;

        let mut sender = self.session_event_sender.clone();
        let task = async move {
            let result = dial_future.await;

            match result {
                Ok((addr, incoming)) => {
                    HandshakeContext {
                        ty: SessionType::Outbound,
                        remote_address: addr,
                        listen_address: None,
                        handshake_type,
                        event_sender: sender,
                        max_frame_length,
                        timeout,
                    }
                    .handshake(incoming)
                    .await;
                }
                Err(error) => {
                    if let Err(err) = sender
                        .send(SessionEvent::DialError { address, error })
                        .await
                    {
                        error!("dial address result send back error: {:?}", err);
                    }
                }
            };
        };

        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Resolve the QUIC endpoint slot for an operation on `address`,
    /// translating each [`QuicEndpointSlot`] state into a distinct
    /// user-visible error:
    ///
    /// | Slot                         | Surfaced error                                |
    /// |------------------------------|-----------------------------------------------|
    /// | `Ready(ep)`                  | `Ok(ep)`                                      |
    /// | `NotRequested`               | `TransportErrorKind::NotSupported(addr)`      |
    /// | `NotConfigured`              | `QuicError(QuicErrorKind::NotConfigured)`     |
    /// | `Misconfigured(msg)`         | `QuicError(QuicErrorKind::Misconfigured(_))`  |
    #[cfg(feature = "quic")]
    fn resolve_quic_endpoint(&self, address: &Multiaddr) -> Result<Arc<dyn QuicEndpointHandle>> {
        match &self.quic_endpoint {
            QuicEndpointSlot::Ready(ep) => Ok(ep.clone()),
            QuicEndpointSlot::NotRequested => {
                Err(TransportErrorKind::NotSupported(address.clone()))
            }
            QuicEndpointSlot::NotConfigured => Err(TransportErrorKind::QuicError(
                crate::quic::error::QuicErrorKind::NotConfigured,
            )),
            QuicEndpointSlot::Misconfigured(msg) => Err(TransportErrorKind::QuicError(
                crate::quic::error::QuicErrorKind::Misconfigured(msg.clone()),
            )),
        }
    }

    /// QUIC dial path: bypass `MultiTransport` (which only handles byte
    /// streams) and drive [`crate::quic::endpoint::QuicEndpoint::dial`]
    /// asynchronously, surfacing the result via
    /// [`SessionEvent::QuicListenAccepted`] for unified registration.
    #[cfg(feature = "quic")]
    fn dial_inner_quic(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<()> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        self.dial_protocols.insert(address.clone(), target);

        let mut sender = self.session_event_sender.clone();
        let task = async move {
            match endpoint.dial_dyn(address.clone()).await {
                Ok(handshake) => {
                    let public_key = handshake.remote_pubkey().clone();
                    let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                        session: handshake,
                        public_key,
                        address,
                        listen_address: None,
                        ty: SessionType::Outbound,
                    });
                    if let Err(err) = sender.send(event).await {
                        error!("quic dial result send back error: {:?}", err);
                    }
                }
                Err(error) => {
                    let event = SessionEvent::DialError {
                        address,
                        error: TransportErrorKind::QuicError(error),
                    };
                    if let Err(err) = sender.send(event).await {
                        error!("quic dial error send back error: {:?}", err);
                    }
                }
            }
        };

        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Public-API `Service::listen` counterpart for QUIC: bind synchronously
    /// (so the caller learns the bound port immediately) and then spawn the
    /// accept loop directly. Mirrors the structure of the non-QUIC branch
    /// in [`Service::listen`].
    #[cfg(feature = "quic")]
    async fn listen_quic(&mut self, address: Multiaddr) -> Result<Multiaddr> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        let listener = endpoint
            .listen_dyn(address.clone())
            .map_err(TransportErrorKind::QuicError)?;

        let listen_address = listener.listen_addr().clone();

        let _ignore = self.handle_sender.push_and_try_send(
            ServiceEvent::ListenStarted {
                address: listen_address.clone(),
            }
            .into(),
        );

        self.listens.insert(listen_address.clone());

        let mut sender = self.session_event_sender.clone();
        let listen_addr_for_loop = listen_address.clone();
        let task = async move {
            loop {
                match listener.accept().await {
                    Ok(Some((remote_addr, handshake))) => {
                        let public_key = handshake.remote_pubkey().clone();
                        let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                            session: handshake,
                            public_key,
                            address: remote_addr,
                            listen_address: Some(listen_addr_for_loop.clone()),
                            ty: SessionType::Inbound,
                        });
                        if sender.send(event).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    // Per-connection handshake failure (bad cert, peer-id
                    // mismatch, dropped client, …). The endpoint is still
                    // alive — log and keep accepting.
                    Err(error) => {
                        log::debug!(
                            "quic accept handshake failed: {:?} for address {:?}",
                            error,
                            listen_addr_for_loop
                        );
                    }
                }
            }
        };
        let mut future_sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = future_sender.send(Box::pin(task)).await;
        });

        Ok(listen_address)
    }

    /// QUIC listen path: bind a QUIC server endpoint and spawn an accept
    /// loop that emits [`SessionEvent::QuicListenAccepted`] for each
    /// successfully-handshaken inbound connection.
    #[cfg(feature = "quic")]
    fn listen_inner_quic(&mut self, address: Multiaddr) -> Result<()> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        let listener = match endpoint.listen_dyn(address.clone()) {
            Ok(l) => l,
            Err(error) => {
                let mut sender = self.session_event_sender.clone();
                let event = SessionEvent::ListenError {
                    address,
                    error: TransportErrorKind::QuicError(error),
                };
                let mut future_sender = self.future_task_sender.clone();
                crate::runtime::spawn(async move {
                    let _ignore = future_sender
                        .send(Box::pin(async move {
                            let _ignore = sender.send(event).await;
                        }))
                        .await;
                });
                self.state.increase();
                return Ok(());
            }
        };

        let listen_address = listener.listen_addr().clone();
        let mut sender = self.session_event_sender.clone();

        let listen_address_for_start = listen_address.clone();
        let task = async move {
            // Tell the service main loop the listen completed.
            if let Err(err) = sender
                .send(SessionEvent::ListenStart {
                    listen_address: listen_address_for_start.clone(),
                    incoming: MultiIncoming::TcpUpgrade,
                })
                .await
            {
                error!("quic listen start send back error: {:?}", err);
                return;
            }

            // Drive the accept loop until the endpoint is closed.
            loop {
                match listener.accept().await {
                    Ok(Some((remote_addr, handshake))) => {
                        let public_key = handshake.remote_pubkey().clone();
                        let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                            session: handshake,
                            public_key,
                            address: remote_addr,
                            listen_address: Some(listen_address.clone()),
                            ty: SessionType::Inbound,
                        });
                        if sender.send(event).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    // Per-connection handshake failure; endpoint is still
                    // alive — log and keep accepting.
                    Err(error) => {
                        log::debug!(
                            "quic accept handshake failed: {:?} for address {:?}",
                            error,
                            listen_address_for_start
                        );
                    }
                }
            }
        };

        let mut future_sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = future_sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Spawn protocol handle
    #[inline]
    fn session_handles_open(
        &mut self,
        id: SessionId,
    ) -> Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )> {
        let mut handles = Vec::new();
        for (proto_id, meta) in self.protocol_configs.iter_mut() {
            if let ProtocolHandle::Callback(handle) = meta.session_handle() {
                if let Some(session_control) = self.sessions.get(&id) {
                    debug!("init session [{}] level proto [{}] handle", id, proto_id);
                    let (sender, receiver) = mpsc::channel(self.config.session_config.channel_size);
                    self.session_proto_handles
                        .insert((id, *proto_id), Buffer::new(sender));

                    let mut stream = SessionProtocolStream::new(
                        handle,
                        self.service_context.clone_self(),
                        Arc::clone(&session_control.inner),
                        receiver,
                        *proto_id,
                        self.session_event_sender.clone(),
                        (self.shutdown.clone(), self.future_task_sender.clone()),
                    );
                    let (sender, receiver) = futures::channel::oneshot::channel();
                    let handle = crate::runtime::spawn(async move {
                        stream.run(receiver).await;
                    });
                    handles.push((Some(sender), handle));
                }
            } else {
                debug!("can't find proto [{}] session handle", proto_id);
            }
        }
        handles
    }

    fn send_message_to_session(
        handle_sender: &mut Buffer<ServiceEventAndError>,
        control: &mut SessionController,
        proto_id: ProtocolId,
        priority: Priority,
        data: Bytes,
        send_buffer_size: usize,
    ) {
        if matches!(
            control.send_protocol_message(priority, proto_id, data),
            MessageSendResult::Full
        ) && !control.is_closing()
        {
            warn!(
                "session {:?} unable to send message, \
                 user allow buffer size: {}, \
                 current buffer size: {}, queued events: {}, so kill it",
                control.inner,
                send_buffer_size,
                control.inner.pending_data_size(),
                control.sender.len()
            );
            let id = control.inner.id;
            let _ignore = control.send_close(id);
            let _ignore = handle_sender.push_and_try_send(
                ServiceError::SessionBlocked {
                    session_context: control.inner.clone(),
                }
                .into(),
            );
        }
    }

    fn handle_message(
        &mut self,
        target: TargetSession,
        proto_id: ProtocolId,
        priority: Priority,
        data: Bytes,
    ) {
        let data = match self.before_sends.get(&proto_id) {
            Some(function) => function(data),
            None => data,
        };
        let send_buffer_size = self.config.session_config.send_buffer_size;

        match target {
            // Send data to the specified protocol for the specified session.
            TargetSession::Single(id) => {
                if let Some(control) = self.sessions.get_mut(&id) {
                    Self::send_message_to_session(
                        &mut self.handle_sender,
                        control,
                        proto_id,
                        priority,
                        data,
                        send_buffer_size,
                    );
                }
            }
            TargetSession::Multi(iter) => {
                for id in iter {
                    if let Some(control) = self.sessions.get_mut(&id) {
                        Self::send_message_to_session(
                            &mut self.handle_sender,
                            control,
                            proto_id,
                            priority,
                            data.clone(),
                            send_buffer_size,
                        );
                    }
                }
            }
            // Send data to the specified protocol for the specified sessions.
            TargetSession::Filter(mut filter) => {
                for (id, control) in self.sessions.iter_mut().filter(|(id, _)| filter(id)) {
                    debug!(
                        "send message to session [{}], proto [{}], data len: {}",
                        id,
                        proto_id,
                        data.len()
                    );
                    Self::send_message_to_session(
                        &mut self.handle_sender,
                        control,
                        proto_id,
                        priority,
                        data.clone(),
                        send_buffer_size,
                    );
                }
            }
            // Broadcast data for a specified protocol.
            TargetSession::All => {
                debug!(
                    "broadcast message, peer count: {}, proto_id: {}, data len: {}",
                    self.sessions.len(),
                    proto_id,
                    data.len()
                );
                for control in self.sessions.values_mut() {
                    Self::send_message_to_session(
                        &mut self.handle_sender,
                        control,
                        proto_id,
                        priority,
                        data.clone(),
                        send_buffer_size,
                    );
                }
            }
        }
    }

    /// Handshake
    #[inline]
    fn handshake<H>(
        &mut self,
        socket: H,
        ty: SessionType,
        remote_address: Multiaddr,
        listen_address: Option<Multiaddr>,
    ) where
        H: AsyncRead + AsyncWrite + Send + 'static + Unpin,
    {
        let handshake_task = HandshakeContext {
            ty,
            remote_address,
            listen_address,
            handshake_type: self.handshake_type.clone(),
            event_sender: self.session_event_sender.clone(),
            max_frame_length: self.config.max_frame_length,
            timeout: self.config.timeout.timeout,
        }
        .handshake(socket);

        let mut future_task_sender = self.future_task_sender.clone();

        crate::runtime::spawn(async move {
            if future_task_sender
                .send(Box::pin(handshake_task))
                .await
                .is_err()
            {
                trace!("handshake send err")
            }
        });
    }

    fn generate_next_session(&mut self) {
        loop {
            self.next_session = self.next_session.wrapping_add(1);
            if !self.sessions.contains_key(&self.next_session) {
                break;
            }
        }
    }

    fn reached_max_connection_limit(&self) -> bool {
        self.sessions
            .len()
            .checked_add(self.state.into_inner().unwrap_or_default())
            .map(|count| self.config.max_connection_number <= count)
            .unwrap_or(true)
    }

    /// Common session-registration steps shared by yamux and QUIC paths
    /// (steps 1–5 of `session_open`):
    /// 1. duplicate-connection check (by remote public key)
    /// 2. /p2p/<peer_id> validation
    /// 3. SessionId assignment
    /// 4. SessionContext + SessionController construction
    /// 5. session-protocol handle init + SessionMeta build + emit `SessionOpen`
    ///
    /// Returns `None` if the session was rejected (duplicate / peer-id
    /// mismatch); otherwise returns a [`SessionOpenContext`] that the caller
    /// uses to perform step 6 (constructing the per-multiplexer session loop).
    fn session_open_common(
        &mut self,
        remote_pubkey: Option<PublicKey>,
        mut address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) -> Option<SessionOpenContext> {
        let target = self
            .dial_protocols
            .remove(&address)
            .unwrap_or(TargetProtocol::All);
        if let Some(ref key) = remote_pubkey {
            // If the public key exists, the connection has been established
            // and then the useless connection needs to be closed.
            match self
                .sessions
                .values()
                .find(|&context| context.inner.remote_pubkey.as_ref() == Some(key))
            {
                Some(context) => {
                    trace!("Connected to the connected node");
                    if ty.is_outbound() {
                        let _ignore =
                            self.handle_sender
                                .push_and_try_send(ServiceEventAndError::Error(
                                    ServiceError::DialerError {
                                        error: DialerErrorKind::RepeatedConnection(
                                            context.inner.id,
                                        ),
                                        address,
                                    },
                                ));
                    } else {
                        let _ignore =
                            self.handle_sender
                                .push_and_try_send(ServiceEventAndError::Error(
                                    ServiceError::ListenError {
                                        error: ListenErrorKind::RepeatedConnection(
                                            context.inner.id,
                                        ),
                                        address: listen_addr.expect("listen address must exist"),
                                    },
                                ));
                    }
                    return None;
                }
                None => {
                    // if peer id doesn't match return an error
                    if let Some(peer_id) = extract_peer_id(&address) {
                        if key.peer_id() != peer_id {
                            trace!("Peer id not match");
                            let _ignore =
                                self.handle_sender
                                    .push_and_try_send(ServiceEventAndError::Error(
                                        ServiceError::DialerError {
                                            error: DialerErrorKind::PeerIdNotMatch,
                                            address,
                                        },
                                    ));
                            return None;
                        }
                    } else {
                        address.push(Protocol::P2P(Cow::Owned(key.peer_id().into_bytes())))
                    }
                }
            }
        }

        self.generate_next_session();

        let session_closed = Arc::new(AtomicBool::new(false));
        let pending_data_size = Arc::new(AtomicUsize::new(0));
        let (service_event_sender, service_event_receiver) =
            priority_mpsc::channel(self.config.session_config.channel_size);
        // Allow up to `channel_size * 8` buffered items per session on the
        // service side while strictly enforcing `send_buffer_size` bytes:
        // keeps 0-byte floods tightly bounded in memory without falsely
        // killing healthy peers during short bursts (e.g. 1024 tiny frames)
        // when `Session` is briefly preempted on low-core runtimes.
        let max_service_buffer_len = self.config.session_config.channel_size.saturating_mul(8);
        let session_control = SessionController::new(
            service_event_sender.clone(),
            Arc::new(SessionContext::new(
                self.next_session,
                address,
                ty,
                remote_pubkey,
                session_closed,
                pending_data_size,
            )),
            max_service_buffer_len,
            self.config.session_config.send_buffer_size,
        );

        let session_context = session_control.inner.clone();

        // must insert here, otherwise, the session protocol handle cannot be opened
        self.sessions
            .insert(session_control.inner.id, session_control);

        // Open all session protocol handles
        let handles = self.session_handles_open(self.next_session);

        let mut by_name = HashMap::with_capacity(self.protocol_configs.len());
        let mut by_id =
            HashMap::with_capacity_and_hasher(self.protocol_configs.len(), Default::default());
        self.protocol_configs.iter().for_each(|(key, value)| {
            by_name.insert(value.name(), value.inner.clone());
            by_id.insert(*key, value.inner.clone());
        });

        let meta = SessionMeta::new(
            self.config.timeout.timeout,
            session_context.clone(),
            service_event_sender,
            self.service_context.control().clone(),
        )
        .protocol_by_name(by_name)
        .protocol_by_id(by_id)
        .config(self.config.session_config)
        .keep_buffer(self.config.keep_buffer)
        .service_proto_senders(
            self.service_proto_handles
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
        )
        .session_senders(
            self.session_proto_handles
                .iter()
                .filter_map(|((session_id, key), value)| {
                    if *session_id == self.next_session {
                        Some((*key, value.clone()))
                    } else {
                        None
                    }
                })
                .collect(),
        )
        .session_proto_handles(handles);

        // SessionOpen must be delivered before any protocol is enabled on this
        // session. Enqueue it non-blockingly and pass the acknowledgement
        // receiver to the spawned session task so InnerService never stalls on
        // ServiceHandle::handle_event.
        let (tx, rx) = futures::channel::oneshot::channel();
        let _ignore = self.handle_sender.push_and_try_send(
            Into::<ServiceEventAndError>::into(ServiceEvent::SessionOpen {
                session_context: session_context.clone(),
            })
            .wait_response(tx),
        );

        Some(SessionOpenContext {
            target,
            meta,
            service_event_receiver,
            session_open_ack: rx,
        })
    }

    /// Session open (classic / yamux path)
    #[inline]
    fn session_open<H>(
        &mut self,
        mut handle: H,
        remote_pubkey: Option<PublicKey>,
        address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) where
        H: AsyncRead + AsyncWrite + Send + 'static + Unpin,
    {
        let ctx = match self.session_open_common(remote_pubkey, address, ty, listen_addr) {
            Some(c) => c,
            None => {
                // Rejected (duplicate / peer-id mismatch); ensure the byte
                // stream is closed.
                crate::runtime::spawn(async move {
                    let _ignore = handle.shutdown().await;
                });
                return;
            }
        };

        let mut session = Session::new(
            handle,
            self.session_event_sender.clone(),
            ctx.service_event_receiver,
            ctx.meta,
            self.future_task_sender.clone(),
        );

        let target_proto_names = if ty.is_outbound() {
            self.collect_target_protocol_names(ctx.target)
        } else {
            Vec::new()
        };

        let session_open_ack = ctx.session_open_ack;
        crate::runtime::spawn(async move {
            // Don't care about its drop or response, only that SessionOpen
            // completes before protocol streams are opened or polled.
            let _ignore = session_open_ack.await;
            for name in target_proto_names {
                session.open_proto_stream(&name);
            }
            session.for_each(|_| future::ready(())).await;
        });
    }

    /// Session open (QUIC path).
    ///
    /// Mirrors [`Self::session_open`] but consumes a [`crate::quic::session::QuicHandshake`]
    /// (TLS + tentacle identity already validated) instead of a raw byte stream,
    /// and starts a [`crate::quic::session::QuicSession`] loop instead of the
    /// yamux-backed [`Session`].
    #[cfg(feature = "quic")]
    fn quic_session_open(
        &mut self,
        quic_handshake: crate::quic::session::QuicHandshake,
        remote_pubkey: PublicKey,
        address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) {
        let ctx =
            match self.session_open_common(Some(remote_pubkey.clone()), address, ty, listen_addr) {
                Some(c) => c,
                None => {
                    quic_handshake.connection().close(0u32.into(), b"rejected");
                    return;
                }
            };

        let (conn, _pubkey) = quic_handshake.into_inner();
        let mut session = QuicSession::new(
            conn,
            remote_pubkey,
            self.session_event_sender.clone(),
            ctx.service_event_receiver,
            ctx.meta,
            self.future_task_sender.clone(),
        );

        let target_proto_names = if ty.is_outbound() {
            self.collect_target_protocol_names(ctx.target)
        } else {
            Vec::new()
        };

        let session_open_ack = ctx.session_open_ack;
        crate::runtime::spawn(async move {
            let _ignore = session_open_ack.await;
            for name in target_proto_names {
                session.open_proto_stream(&name);
            }
            session.for_each(|_| future::ready(())).await;
        });
    }

    #[inline]
    fn collect_target_protocol_names(&self, target: TargetProtocol) -> Vec<String> {
        match target {
            TargetProtocol::All => self
                .protocol_configs
                .values()
                .map(|meta| meta.name())
                .collect(),
            TargetProtocol::Single(proto_id) => self
                .protocol_configs
                .get(&proto_id)
                .map(|meta| vec![meta.name()])
                .unwrap_or_default(),
            TargetProtocol::Filter(filter) => self
                .protocol_configs
                .iter()
                .filter(|(id, _)| filter(id))
                .map(|(_, meta)| meta.name())
                .collect(),
        }
    }

    /// Close the specified session, clean up the handle
    #[inline]
    fn session_close(&mut self, id: SessionId, source: Source) {
        if source == Source::External {
            if let Some(control) = self.sessions.get_mut(&id) {
                debug!("try close service session [{}] ", id);
                let _ignore = control.send_close(id);
            }
            return;
        }

        debug!("close service session [{}]", id);

        // clean session proto handles sender
        self.session_proto_handles.retain(|key, _| id != key.0);

        if let Some(mut session_control) = self.sessions.remove(&id) {
            session_control.clear_buffered_messages();
            // Service handle processing flow
            let _ignore = self.handle_sender.push_and_try_send(
                ServiceEvent::SessionClose {
                    session_context: session_control.inner,
                }
                .into(),
            );
        }
    }

    /// Open the handle corresponding to the protocol
    #[inline]
    fn protocol_open(&mut self, id: SessionId, proto_id: ProtocolId) {
        if let Some(control) = self.sessions.get_mut(&id) {
            debug!("try open session [{}] proto [{}]", id, proto_id);
            let _ignore = control.send_control(SessionEvent::ProtocolOpen { proto_id });
        }
    }

    /// Protocol stream is closed, clean up data
    #[inline]
    fn protocol_close(&mut self, session_id: SessionId, proto_id: ProtocolId) {
        if let Some(control) = self.sessions.get_mut(&session_id) {
            debug!("try close session [{}] proto [{}]", session_id, proto_id);
            let _ignore = control.send_control(SessionEvent::ProtocolClose { proto_id });
        }
    }

    #[inline]
    fn send_future_task(&mut self, task: BoxedFutureTask) {
        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(task).await;
        });
    }

    fn init_proto_handles(&mut self) {
        for (proto_id, meta) in self.protocol_configs.iter_mut() {
            if let ProtocolHandle::Callback(handle) = meta.service_handle() {
                debug!("init service level [{}] proto handle", proto_id);
                let (sender, receiver) = mpsc::channel(self.config.session_config.channel_size);
                self.service_proto_handles
                    .insert(*proto_id, Buffer::new(sender));

                let mut stream = ServiceProtocolStream::new(
                    handle,
                    self.service_context.clone_self(),
                    receiver,
                    *proto_id,
                    self.session_event_sender.clone(),
                    (self.shutdown.clone(), self.future_task_sender.clone()),
                );
                let (sender, receiver) = futures::channel::oneshot::channel();
                let handle = crate::runtime::spawn(async move {
                    stream.handle_event(ServiceProtocolEvent::Init).await;
                    stream.run(receiver).await;
                });
                self.wait_handle.push((Some(sender), handle));
            } else {
                debug!("can't find proto [{}] service handle", proto_id);
            }
            if let Some(function) = meta.before_send.take() {
                self.before_sends.insert(*proto_id, function);
            }
        }
    }

    /// When listen update, call here
    #[cfg(not(target_family = "wasm"))]
    #[inline]
    fn try_update_listens(&mut self) {
        #[cfg(feature = "upnp")]
        if let Some(client) = self.igd_client.as_mut() {
            client.process_only_leases_support()
        }
        if self.listens.len() == self.service_context.listens().len() {
            return;
        }
        let new_listens = self.listens.iter().cloned().collect::<Vec<Multiaddr>>();
        self.service_context.update_listens(new_listens.clone());

        let mut error = false;

        let _ignore = self
            .handle_sender
            .push_and_try_send(ServiceEventAndError::Update {
                listen_addrs: new_listens.clone(),
            });

        for (proto_id, sender) in self.service_proto_handles.iter_mut() {
            if matches!(
                sender.push_and_try_send(ServiceProtocolEvent::Update {
                    listen_addrs: new_listens.clone(),
                }),
                SendResult::Disconnect
            ) {
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::ProtocolHandleError {
                        proto_id: *proto_id,
                        error: ProtocolHandleErrorKind::AbnormallyClosed(None),
                    }
                    .into(),
                );
                error = true;
            }
        }

        for ((session_id, proto_id), sender) in self.session_proto_handles.iter_mut() {
            if matches!(
                sender.push_and_try_send(SessionProtocolEvent::Update {
                    listen_addrs: new_listens.clone(),
                }),
                SendResult::Disconnect
            ) {
                error = true;
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::ProtocolHandleError {
                        proto_id: *proto_id,
                        error: ProtocolHandleErrorKind::AbnormallyClosed(Some(*session_id)),
                    }
                    .into(),
                );
            }
        }

        if error {
            // if handle panic, close service
            self.handle_service_task(ServiceTask::Shutdown(false), Priority::High);
        }
    }

    /// Handling various events uploaded by the session
    fn handle_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::SessionClose { id } => self.session_close(id, Source::Internal),
            SessionEvent::HandshakeSuccess {
                handle,
                public_key,
                address,
                ty,
                listen_address,
            } => {
                if ty.is_outbound() {
                    self.state.decrease();
                }
                if !self.reached_max_connection_limit() {
                    self.session_open(handle, public_key, address, ty, listen_address);
                }
            }
            #[cfg(feature = "quic")]
            SessionEvent::QuicListenAccepted(accepted) => {
                if accepted.ty.is_outbound() {
                    self.state.decrease();
                }
                if !self.reached_max_connection_limit() {
                    self.quic_session_open(
                        accepted.session,
                        accepted.public_key,
                        accepted.address,
                        accepted.ty,
                        accepted.listen_address,
                    );
                } else {
                    accepted
                        .session
                        .connection()
                        .close(0u32.into(), b"capacity");
                }
            }
            SessionEvent::HandshakeError { ty, error, address } => {
                if ty.is_outbound() {
                    self.state.decrease();
                    self.dial_protocols.remove(&address);
                    let _ignore = self.handle_sender.push_and_try_send(
                        ServiceError::DialerError {
                            address,
                            error: DialerErrorKind::HandshakeError(error),
                        }
                        .into(),
                    );
                }
            }
            SessionEvent::ProtocolMessage { .. }
            | SessionEvent::ProtocolOpen { .. }
            | SessionEvent::ProtocolClose { .. } => unreachable!(),
            SessionEvent::ProtocolSelectError { id, proto_name } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self.handle_sender.push_and_try_send(
                        ServiceError::ProtocolSelectError {
                            proto_name,
                            session_context: Arc::clone(&session_control.inner),
                        }
                        .into(),
                    );
                }
            }
            SessionEvent::ProtocolError {
                id,
                proto_id,
                error,
            } => {
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::ProtocolError {
                        id,
                        proto_id,
                        error,
                    }
                    .into(),
                );
            }
            SessionEvent::DialError { address, error } => {
                self.state.decrease();
                self.dial_protocols.remove(&address);
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::DialerError {
                        address,
                        error: DialerErrorKind::TransportError(error),
                    }
                    .into(),
                );
            }
            #[cfg(not(target_family = "wasm"))]
            SessionEvent::ListenError { address, error } => {
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::ListenError {
                        address: address.clone(),
                        error: ListenErrorKind::TransportError(error),
                    }
                    .into(),
                );
                if self.listens.remove(&address) {
                    #[cfg(feature = "upnp")]
                    if let Some(ref mut client) = self.igd_client {
                        client.remove(&address);
                    }
                    self.try_update_listens();
                    let _ignore = self
                        .handle_sender
                        .push_and_try_send(ServiceEvent::ListenClose { address }.into());
                } else {
                    // try start listen error
                    self.state.decrease();
                }
            }
            SessionEvent::SessionTimeout { id } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self.handle_sender.push_and_try_send(
                        ServiceError::SessionTimeout {
                            session_context: Arc::clone(&session_control.inner),
                        }
                        .into(),
                    );
                }
            }
            SessionEvent::MuxerError { id, error } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self.handle_sender.push_and_try_send(
                        ServiceError::MuxerError {
                            session_context: Arc::clone(&session_control.inner),
                            error,
                        }
                        .into(),
                    );
                }
            }
            #[cfg(not(target_family = "wasm"))]
            SessionEvent::ListenStart {
                listen_address,
                incoming,
            } => {
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceEvent::ListenStarted {
                        address: listen_address.clone(),
                    }
                    .into(),
                );
                let clear_addr = listen_address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                self.listens.insert(clear_addr);
                self.state.decrease();
                self.try_update_listens();
                #[cfg(feature = "upnp")]
                if let Some(client) = self.igd_client.as_mut() {
                    client.register(&listen_address)
                }
                if !matches!(incoming, MultiIncoming::TcpUpgrade) {
                    self.spawn_listener(incoming, listen_address);
                }
            }
            SessionEvent::ProtocolHandleError { error, proto_id } => {
                let _ignore = self.handle_sender.push_and_try_send(
                    ServiceError::ProtocolHandleError { error, proto_id }.into(),
                );
                // if handle panic, close service
                self.handle_service_task(ServiceTask::Shutdown(false), Priority::High);
            }
            SessionEvent::ChangeState { id, .. } => {
                if let Some(session) = self.sessions.get(&id)
                    && !session.is_closing()
                {
                    let _ignore = self.handle_sender.push_and_try_send(
                        ServiceError::SessionBlocked {
                            session_context: session.inner.clone(),
                        }
                        .into(),
                    );
                }
            }
            _ => (),
        }
    }

    /// Handling various tasks sent externally
    #[allow(clippy::needless_collect)]
    fn handle_service_task(&mut self, event: ServiceTask, priority: Priority) {
        match event {
            ServiceTask::ProtocolMessage {
                target,
                proto_id,
                data,
            } => {
                self.handle_message(target, proto_id, priority, data);
            }
            ServiceTask::Dial { address, target } => {
                if !(self.dial_protocols.contains_key(&address)
                    || extract_peer_id(&address)
                        .map(|peer_id| {
                            self.dial_protocols.keys().any(|addr| {
                                if let Some(addr_peer_id) = extract_peer_id(addr) {
                                    addr_peer_id == peer_id
                                } else {
                                    false
                                }
                            })
                        })
                        .unwrap_or_default())
                {
                    if let Err(e) = self.dial_inner(address.clone(), target) {
                        let _ignore = self.handle_sender.push_and_try_send(
                            ServiceError::DialerError {
                                address,
                                error: DialerErrorKind::TransportError(e),
                            }
                            .into(),
                        );
                    }
                }
            }
            ServiceTask::Listen { address } => {
                let clear_addr = address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                if !self.listens.contains(&clear_addr) {
                    if let Err(e) = self.listen_inner(address.clone()) {
                        let _ignore = self.handle_sender.push_and_try_send(
                            ServiceError::ListenError {
                                address,
                                error: ListenErrorKind::TransportError(e),
                            }
                            .into(),
                        );
                    }
                }
            }
            ServiceTask::RawSession {
                remote_address,
                raw_session,
                session_info,
            } => {
                let (ty, listen_addr) = match session_info {
                    RawSessionInfo::Inbound { listen_addr } => {
                        (SessionType::Inbound, Some(listen_addr))
                    }
                    RawSessionInfo::Outbound { target } => {
                        self.dial_protocols.insert(remote_address.clone(), target);
                        self.state.increase();
                        (SessionType::Outbound, None)
                    }
                };
                self.handshake(raw_session, ty, remote_address, listen_addr);
            }
            ServiceTask::Disconnect { session_id } => {
                self.session_close(session_id, Source::External)
            }
            ServiceTask::FutureTask { task } => {
                self.send_future_task(task);
            }
            ServiceTask::SetProtocolNotify {
                proto_id,
                interval,
                token,
            } => {
                // TODO: if not contains should call handle_error let user know
                if let Some(sender) = self.service_proto_handles.get_mut(&proto_id) {
                    let _ignore = sender
                        .push_and_try_send(ServiceProtocolEvent::SetNotify { interval, token });
                }
            }
            ServiceTask::RemoveProtocolNotify { proto_id, token } => {
                if let Some(sender) = self.service_proto_handles.get_mut(&proto_id) {
                    let _ignore =
                        sender.push_and_try_send(ServiceProtocolEvent::RemoveNotify { token });
                }
            }
            ServiceTask::SetProtocolSessionNotify {
                session_id,
                proto_id,
                interval,
                token,
            } => {
                // TODO: if not contains should call handle_error let user know
                if let Some(sender) = self.session_proto_handles.get_mut(&(session_id, proto_id)) {
                    let _ignore = sender
                        .push_and_try_send(SessionProtocolEvent::SetNotify { interval, token });
                }
            }
            ServiceTask::RemoveProtocolSessionNotify {
                session_id,
                proto_id,
                token,
            } => {
                if let Some(sender) = self.session_proto_handles.get_mut(&(session_id, proto_id)) {
                    let _ignore =
                        sender.push_and_try_send(SessionProtocolEvent::RemoveNotify { token });
                }
            }
            ServiceTask::ProtocolOpen { session_id, target } => match target {
                TargetProtocol::All => {
                    // Borrowed check attack
                    #[allow(clippy::needless_collect)]
                    {
                        let ids = self.protocol_configs.keys().copied().collect::<Vec<_>>();
                        for id in ids {
                            self.protocol_open(session_id, id)
                        }
                    }
                }
                TargetProtocol::Single(id) => self.protocol_open(session_id, id),
                TargetProtocol::Filter(filter) => {
                    let ids = self.protocol_configs.keys().copied().collect::<Vec<_>>();
                    for id in ids.into_iter().filter(filter) {
                        self.protocol_open(session_id, id)
                    }
                }
            },
            ServiceTask::ProtocolClose {
                session_id,
                proto_id,
            } => self.protocol_close(session_id, proto_id),
            ServiceTask::Shutdown(quick) => {
                self.state.pre_shutdown();

                for address in self.listens.drain() {
                    let _ignore = self
                        .handle_sender
                        .push_and_try_send(ServiceEvent::ListenClose { address }.into());
                }

                // clear upnp register
                #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
                if let Some(client) = self.igd_client.as_mut() {
                    client.clear()
                };

                let sessions = self.sessions.keys().cloned().collect::<Vec<SessionId>>();

                if quick {
                    self.service_task_receiver.close();
                    self.session_event_receiver.close();
                    // clean buffer
                    self.service_proto_handles.clear();
                    self.session_proto_handles.clear();

                    // don't care about any session action
                    for i in sessions {
                        self.session_close(i, Source::Internal)
                    }
                } else {
                    for i in sessions {
                        self.session_close(i, Source::External)
                    }
                }
            }
        }
    }

    #[inline]
    fn has_pending_outbound(&self) -> bool {
        !self.handle_sender.is_empty()
            || self.service_proto_handles.values().any(|b| !b.is_empty())
            || self.session_proto_handles.values().any(|b| !b.is_empty())
            || self.sessions.values().any(|s| !s.is_empty())
    }

    fn poll_flush_outbound(
        handle_sender: &mut Buffer<ServiceEventAndError>,
        service_proto_handles: &mut IntMap<ProtocolId, Buffer<ServiceProtocolEvent>>,
        session_proto_handles: &mut HashMap<(SessionId, ProtocolId), Buffer<SessionProtocolEvent>>,
        sessions: &mut IntMap<SessionId, SessionController>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if !handle_sender.is_empty() {
            let _ignore = handle_sender.try_send(cx);
        }
        for sender in service_proto_handles.values_mut() {
            if !sender.is_empty() {
                let _ignore = sender.try_send(cx);
            }
        }
        for sender in session_proto_handles.values_mut() {
            if !sender.is_empty() {
                let _ignore = sender.try_send(cx);
            }
        }
        for control in sessions.values_mut() {
            if !control.is_empty() {
                let _ignore = control.try_send(cx);
            }
        }
        if !handle_sender.is_empty()
            || service_proto_handles.values().any(|b| !b.is_empty())
            || session_proto_handles.values().any(|b| !b.is_empty())
            || sessions.values().any(|s| !s.is_empty())
        {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    }

    #[cold]
    async fn wait_handle_poll(&mut self) {
        // Wake any ServiceHandle callback blocked on service_task_receiver so it
        // can finish and drain any buffered ServiceEvent/ServiceError items
        // (e.g. ListenClose / SessionClose) before handle_sender is closed.
        self.service_task_receiver.close();
        self.session_event_receiver.close();
        if !self.handle_sender.is_empty() {
            poll_fn(|cx| match self.handle_sender.try_send(cx) {
                SendResult::Pending => std::task::Poll::Pending,
                SendResult::Ok | SendResult::Disconnect => std::task::Poll::Ready(()),
            })
            .await;
        }
        self.shutdown.store(true, Ordering::SeqCst);
        // close user handle first
        self.handle_sender.close_channel();
        for (sender, handle) in self.wait_handle.split_off(0) {
            if let Some(sender) = sender {
                // don't care about it
                let _ignore = sender.send(());
            }
            let _ignore = handle.await;
        }
    }

    /// start service
    pub async fn run(&mut self) {
        enum RunAction {
            Flushed,
            SessionEvent(SessionEvent),
            ServiceTask(Priority, ServiceTask),
            Closed,
        }

        loop {
            if self.listens.is_empty() && self.state.is_shutdown() && self.sessions.is_empty() {
                debug!("shutdown because all state is empty head");
                self.wait_handle_poll().await;
                break;
            }

            poll_fn(crate::runtime::poll_proceed).await;
            #[cfg(feature = "tokio-runtime")]
            if self.sessions.values().any(|s| !s.is_empty()) {
                // Give Session tasks a scheduling turn to drain `service_event_receiver`
                // before pulling more `ServiceTask`s on low-core runtimes.
                tokio::task::yield_now().await;
            }
            #[cfg(not(target_family = "wasm"))]
            self.try_update_listens();
            let has_pending = self.has_pending_outbound();
            let action = {
                let handle_sender = &mut self.handle_sender;
                let service_proto_handles = &mut self.service_proto_handles;
                let session_proto_handles = &mut self.session_proto_handles;
                let sessions = &mut self.sessions;
                let session_event_receiver = &mut self.session_event_receiver;
                let service_task_receiver = &mut self.service_task_receiver;

                tokio::select! {
                    biased;
                    _ = poll_fn(|cx| {
                        Self::poll_flush_outbound(
                            handle_sender,
                            service_proto_handles,
                            session_proto_handles,
                            sessions,
                            cx,
                        )
                    }), if has_pending => RunAction::Flushed,
                    Some(event) = session_event_receiver.next() => {
                        RunAction::SessionEvent(event)
                    },
                    Some((priority, task)) = service_task_receiver.next() => {
                        RunAction::ServiceTask(priority, task)
                    },
                    else => RunAction::Closed,
                }
            };

            match action {
                RunAction::Flushed => {}
                RunAction::SessionEvent(event) => self.handle_session_event(event),
                RunAction::ServiceTask(priority, task) => self.handle_service_task(task, priority),
                RunAction::Closed => {
                    debug!("shutdown because all channels closed");
                    self.wait_handle_poll().await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod broadcast_limit_tests {
    use super::*;
    use futures::executor::block_on;

    fn make_controller(
        id: usize,
        channel_size: usize,
        send_buffer_size: usize,
    ) -> (SessionController, priority_mpsc::Receiver<SessionEvent>) {
        let (tx, rx) = priority_mpsc::channel(channel_size);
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
    fn test_broadcast_refuses_full_recipient_closes_it_and_delivers_to_healthy_peer() {
        let send_buffer_size = 100;
        let channel_size = 4;
        let (handle_tx, mut handle_rx) = mpsc::channel(16);
        let mut handle_sender = Buffer::new(handle_tx);

        let (mut full_peer, mut full_rx) = make_controller(1, channel_size, send_buffer_size);
        let (mut healthy_peer, mut healthy_rx) = make_controller(2, channel_size, send_buffer_size);

        // Pre-fill `full_peer` to 80 bytes out of 100 while its receiver is paused.
        InnerService::<secio::NoopKeyProvider>::send_message_to_session(
            &mut handle_sender,
            &mut full_peer,
            ProtocolId::new(1),
            Priority::Normal,
            Bytes::from(vec![1u8; 80]),
            send_buffer_size,
        );
        assert_eq!(full_peer.inner.pending_data_size(), 80);

        // Broadcast a 40-byte payload to both peers.
        let payload = Bytes::from(vec![2u8; 40]);
        for ctrl in [&mut full_peer, &mut healthy_peer] {
            InnerService::<secio::NoopKeyProvider>::send_message_to_session(
                &mut handle_sender,
                ctrl,
                ProtocolId::new(1),
                Priority::Normal,
                payload.clone(),
                send_buffer_size,
            );
        }

        // Full recipient refused the 40-byte frame (no extra pending bytes),
        // marked itself closing, queued high-priority SessionClose, and emitted SessionBlocked.
        assert_eq!(full_peer.inner.pending_data_size(), 80);
        assert!(full_peer.is_closing());
        let (prio, first_full_event) = block_on(full_rx.next()).unwrap();
        assert!(prio.is_high());
        assert!(matches!(
            first_full_event,
            SessionEvent::SessionClose { id } if id == SessionId::new(1)
        ));
        let err = block_on(handle_rx.next()).unwrap();
        assert!(matches!(
            err,
            ServiceEventAndError::Error(ServiceError::SessionBlocked { session_context })
                if session_context.id == SessionId::new(1)
        ));

        // Healthy recipient still received the broadcast message unaffected.
        assert!(!healthy_peer.is_closing());
        assert_eq!(healthy_peer.inner.pending_data_size(), 40);
        let (prio, healthy_event) = block_on(healthy_rx.next()).unwrap();
        assert!(!prio.is_high());
        assert!(matches!(
            healthy_event,
            SessionEvent::ProtocolMessage { proto_id, data }
                if proto_id == ProtocolId::new(1) && data == payload
        ));
    }
}
