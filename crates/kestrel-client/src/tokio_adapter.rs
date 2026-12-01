//! The tokio adapter (feature `tokio`): drives the sans-I/O [`Client`] over
//! TCP or TLS ([`Transport`]).
//!
//! ```text
//!   AsyncClient ──Command (bounded mpsc)──► driver task ◄──TLS/TCP──► broker
//!   Messages    ◄──Message (bounded mpsc)──┘   owns the stream + the core
//! ```
//!
//! The driver is generic over the stream (`Driver<S>`): the same code runs
//! on a `TcpStream` and on a `TlsStream<TcpStream>`, because both implement
//! tokio's `AsyncRead + AsyncWrite`. The compiler makes one copy of the
//! driver per stream type (monomorphisation), so there is no runtime cost.
//!
//! One task owns both the socket and the core, so neither needs a lock: the
//! same "one owner, talk over channels" pattern as the broker's router. The
//! task loops: send whatever the core wants to send, hand events out, then
//! wait (`select!`) for whichever comes first: bytes from the socket, a
//! command from the application, or the core's next timer.

use std::collections::{BTreeMap, VecDeque};
use std::vec::Vec;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::tls::Transport;
use crate::{
    Client, ClientError, ClientOptions, ConnectionInfo, Event, Message, OutgoingMessage,
    ReasonCode, Subscription, TopicFilter,
};

/// How many incoming messages wait for [`Messages::recv`] before the driver
/// stops reading the socket (back-pressure towards the broker).
const MESSAGE_BUFFER: usize = 1024;
/// How many commands may wait for the driver.
const COMMAND_BUFFER: usize = 64;

type Reply<T> = oneshot::Sender<Result<T, ClientError>>;

/// What the application asks the driver task to do.
#[derive(Debug)]
enum Command {
    Publish(OutgoingMessage, Reply<ReasonCode>),
    Subscribe(Vec<Subscription>, Reply<Vec<ReasonCode>>),
    Unsubscribe(Vec<TopicFilter>, Reply<Vec<ReasonCode>>),
    Disconnect(ReasonCode, Reply<()>),
}

/// An MQTT 5 client connected over TCP or TLS. Cheap to share: methods
/// take `&self`.
#[derive(Debug)]
pub struct AsyncClient {
    commands: mpsc::Sender<Command>,
    task: JoinHandle<Result<(), ClientError>>,
    info: ConnectionInfo,
}

/// Messages arriving on this client's subscriptions.
#[derive(Debug)]
pub struct Messages {
    rx: mpsc::Receiver<Message>,
}

impl Messages {
    /// The next message, or `None` once the connection has ended.
    pub async fn recv(&mut self) -> Option<Message> {
        self.rx.recv().await
    }
}

impl AsyncClient {
    /// Connects to `addr` over **plain TCP** and waits for CONNACK. Use
    /// [`connect_with`](Self::connect_with) and [`Transport::Tls`] for TLS.
    pub async fn connect(
        addr: impl ToSocketAddrs,
        options: ClientOptions,
    ) -> Result<(Self, Messages), ClientError> {
        Self::connect_with(addr, &Transport::Tcp, options).await
    }

    /// Connects to `addr` over `transport` and waits for CONNACK. The TCP
    /// connect and the TLS handshake must finish within
    /// `options.connect_timeout_ms`, like the CONNACK after them.
    pub async fn connect_with(
        addr: impl ToSocketAddrs,
        transport: &Transport,
        options: ClientOptions,
    ) -> Result<(Self, Messages), ClientError> {
        let limit = std::time::Duration::from_millis(options.connect_timeout_ms);
        let open = async {
            // When `addr` resolves to several addresses (`localhost` →
            // `::1`, `127.0.0.1`), tokio tries them in order until one
            // accepts the TCP connection. Only TCP failures move on to the
            // next address: a TLS failure below is final, never a reason
            // to try another server.
            let tcp = TcpStream::connect(addr).await.map_err(io_error)?;
            // MQTT packets are small and latency matters more than batching.
            let _ = tcp.set_nodelay(true);
            Ok::<_, ClientError>(tcp)
        };
        let tcp = tokio::time::timeout(limit, open)
            .await
            .map_err(|_| ClientError::ConnectTimeout)??;
        match transport {
            Transport::Tcp => Self::start(tcp, options).await,
            Transport::Tls {
                config,
                server_name,
            } => {
                let name = ServerName::try_from(server_name.clone())
                    .map_err(|err| ClientError::Tls(format!("{server_name:?}: {err}")))?;
                // Which of the resolved addresses answered, for the error
                // message ("localhost" may be ::1 or 127.0.0.1).
                let peer = tcp
                    .peer_addr()
                    .map_or_else(|_| "?".to_owned(), |addr| addr.to_string());
                let handshake =
                    TlsConnector::from(std::sync::Arc::clone(config)).connect(name, tcp);
                let tls = tokio::time::timeout(limit, handshake)
                    .await
                    .map_err(|_| ClientError::ConnectTimeout)?
                    .map_err(|err| crate::tls::handshake_error(peer, &err))?;
                Self::start(tls, options).await
            }
        }
    }

    /// Spawns the driver on an open stream and waits for CONNACK.
    async fn start<S>(stream: S, options: ClientOptions) -> Result<(Self, Messages), ClientError>
    where
        // What the driver task needs from a stream: readable, writable,
        // movable after pinning (`Unpin`), and `Send + 'static` so the task
        // can run on any runtime thread.
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let clock = Instant::now();
        let mut core = Client::new(options);
        core.connect(0)?;

        let (command_tx, command_rx) = mpsc::channel(COMMAND_BUFFER);
        let (message_tx, message_rx) = mpsc::channel(MESSAGE_BUFFER);
        let (connected_tx, connected_rx) = oneshot::channel();
        let driver = Driver {
            core,
            stream,
            clock,
            commands: command_rx,
            messages: message_tx,
            connected: Some(connected_tx),
            waiting_acks: BTreeMap::new(),
            waiting_subs: BTreeMap::new(),
            blocked: VecDeque::new(),
        };
        let task = tokio::spawn(driver.run());
        match connected_rx.await {
            Ok(Ok(info)) => Ok((
                Self {
                    commands: command_tx,
                    task,
                    info,
                },
                Messages { rx: message_rx },
            )),
            Ok(Err(err)) => Err(err),
            // The driver ended before CONNACK: its own result says why.
            Err(_) => Err(match task.await {
                Ok(Err(err)) => err,
                _ => ClientError::ConnectionClosed,
            }),
        }
    }

    /// What the server granted in CONNACK.
    #[must_use]
    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// Publishes. QoS 0 returns once the packet is written; QoS 1/2 wait for
    /// PUBACK / PUBCOMP and return the server's reason code. Waits for room
    /// if too many messages are in flight.
    pub async fn publish(&self, message: OutgoingMessage) -> Result<ReasonCode, ClientError> {
        self.request(|reply| Command::Publish(message, reply)).await
    }

    /// Subscribes; returns one reason code per subscription (granted QoS or
    /// a refusal ≥ 0x80).
    pub async fn subscribe(
        &self,
        subscriptions: Vec<Subscription>,
    ) -> Result<Vec<ReasonCode>, ClientError> {
        self.request(|reply| Command::Subscribe(subscriptions, reply))
            .await
    }

    /// Unsubscribes; one reason code per filter.
    pub async fn unsubscribe(
        &self,
        filters: Vec<TopicFilter>,
    ) -> Result<Vec<ReasonCode>, ClientError> {
        self.request(|reply| Command::Unsubscribe(filters, reply))
            .await
    }

    /// Sends DISCONNECT (normal, `0x00`: the server discards the Will) and
    /// waits for the connection to close.
    pub async fn disconnect(self) -> Result<(), ClientError> {
        self.disconnect_with(ReasonCode::Success).await
    }

    /// Like [`disconnect`](Self::disconnect) with a chosen reason (e.g.
    /// `DisconnectWithWillMessage`).
    pub async fn disconnect_with(self, reason: ReasonCode) -> Result<(), ClientError> {
        let sent = self
            .request(|reply| Command::Disconnect(reason, reply))
            .await;
        let ended = self
            .task
            .await
            .unwrap_or(Err(ClientError::ConnectionClosed));
        // If the connection had already ended (e.g. the server sent
        // DISCONNECT), its reason says more than "channel closed".
        ended.and(sent)
    }

    /// Waits for the connection to end (e.g. the broker closed it) and
    /// returns why.
    pub async fn closed(self) -> Result<(), ClientError> {
        drop(self.commands);
        self.task
            .await
            .unwrap_or(Err(ClientError::ConnectionClosed))
    }

    async fn request<T>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T, ClientError> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(command(reply))
            .await
            .map_err(|_| ClientError::ConnectionClosed)?;
        rx.await.unwrap_or(Err(ClientError::ConnectionClosed))
    }
}

/// The task that owns the stream and the core.
struct Driver<S> {
    core: Client,
    stream: S,
    clock: Instant,
    commands: mpsc::Receiver<Command>,
    messages: mpsc::Sender<Message>,
    connected: Option<oneshot::Sender<Result<ConnectionInfo, ClientError>>>,
    /// QoS 1/2 publishes waiting for PUBACK / PUBCOMP, by packet id.
    waiting_acks: BTreeMap<u16, Reply<ReasonCode>>,
    /// SUBSCRIBE / UNSUBSCRIBE waiting for SUBACK / UNSUBACK, by packet id.
    waiting_subs: BTreeMap<u16, Reply<Vec<ReasonCode>>>,
    /// Publishes that hit the in-flight limit; retried after acks.
    blocked: VecDeque<(OutgoingMessage, Reply<ReasonCode>)>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    fn now(&self) -> u64 {
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    async fn run(mut self) -> Result<(), ClientError> {
        let result = self.drive().await;
        // Whatever ended the connection, nobody waiting may hang forever.
        let err = result
            .clone()
            .err()
            .unwrap_or(ClientError::ConnectionClosed);
        if let Some(tx) = self.connected.take() {
            let _ = tx.send(Err(err.clone()));
        }
        for (_, reply) in core::mem::take(&mut self.waiting_acks) {
            let _ = reply.send(Err(err.clone()));
        }
        for (_, reply) in core::mem::take(&mut self.waiting_subs) {
            let _ = reply.send(Err(err.clone()));
        }
        for (_, reply) in self.blocked.drain(..) {
            let _ = reply.send(Err(err.clone()));
        }
        result
    }

    async fn drive(&mut self) -> Result<(), ClientError> {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            self.flush().await?;
            self.dispatch_events().await?;
            if !self.core.is_connected() && self.connected.is_none() {
                // Disconnected after having been connected (we sent
                // DISCONNECT): everything is flushed, we're done.
                return Ok(());
            }
            let deadline = self
                .core
                .next_deadline()
                .map(|ms| self.clock + std::time::Duration::from_millis(ms));
            let space = self.core.receive_capacity().min(buf.len());
            let read_buf = buf.get_mut(..space).unwrap_or_default();
            tokio::select! {
                // All three futures are cancel-safe: if another branch wins,
                // nothing is lost (an unfinished read reads nothing).
                read = self.stream.read(read_buf), if space > 0 => {
                    let n = read.map_err(io_error)?;
                    if n == 0 {
                        self.core.connection_lost();
                        return Err(ClientError::ConnectionClosed);
                    }
                    let now = self.now();
                    let bytes = buf.get(..n).unwrap_or_default();
                    if let Err(err) = self.core.handle_bytes(bytes, now) {
                        return Err(self.salvage(err).await);
                    }
                }
                command = self.commands.recv(), if self.blocked.is_empty() => {
                    if let Some(command) = command {
                        self.apply(command);
                    } else {
                        // Every handle dropped: disconnect politely.
                        let now = self.now();
                        let _ = self.core.disconnect(ReasonCode::Success, now);
                    }
                }
                () = sleep_until(deadline) => {
                    let now = self.now();
                    if let Err(err) = self.core.handle_timeout(now) {
                        return Err(self.salvage(err).await);
                    }
                }
            }
        }
    }

    /// Writes everything the core wants to send.
    async fn flush(&mut self) -> Result<(), ClientError> {
        while let Some(bytes) = self.core.poll_transmit() {
            self.stream.write_all(&bytes).await.map_err(io_error)?;
        }
        // TLS buffers encrypted records; `flush` pushes them to the socket
        // (a no-op for plain TCP).
        self.stream.flush().await.map_err(io_error)
    }

    /// The core reported a dead connection (`err`), but packets decoded
    /// before that (messages, acks, SUBACKs, e.g. just before a server
    /// DISCONNECT) are already events: hand them over and send the acks
    /// queued for them (best effort) before giving up.
    async fn salvage(&mut self, err: ClientError) -> ClientError {
        let _ = self.flush().await;
        let _ = self.deliver_events().await;
        let _ = self.flush().await;
        err
    }

    /// Hands events to the application and completes waiting requests.
    async fn dispatch_events(&mut self) -> Result<(), ClientError> {
        let acked = self.deliver_events().await;
        if let Some(reason_code) = acked.disconnected {
            return Err(ClientError::ServerDisconnected(reason_code));
        }
        // Taking events may have made room to decode bytes already buffered.
        let now = self.now();
        if let Err(err) = self.core.handle_bytes(&[], now) {
            return Err(self.salvage(err).await);
        }
        if acked.publishes {
            self.retry_blocked();
        }
        Ok(())
    }

    /// Drains every queued event; never stops early, so nothing decoded
    /// before a server DISCONNECT is lost.
    async fn deliver_events(&mut self) -> Delivered {
        let mut delivered = Delivered::default();
        while let Some(event) = self.core.poll_event() {
            match event {
                Event::Connected(info) => {
                    if let Some(tx) = self.connected.take() {
                        let _ = tx.send(Ok(info));
                    }
                }
                Event::Message(message) => {
                    // Waits if the application is slow: back-pressure. If it
                    // dropped `Messages`, incoming messages are discarded.
                    let _ = self.messages.send(message).await;
                }
                Event::Published {
                    packet_id,
                    reason_code,
                } => {
                    delivered.publishes = true;
                    if let Some(reply) = self.waiting_acks.remove(&packet_id.get()) {
                        let _ = reply.send(Ok(reason_code));
                    }
                }
                Event::PublishFailed {
                    packet_id,
                    reason_code,
                } => {
                    delivered.publishes = true;
                    if let Some(reply) = self.waiting_acks.remove(&packet_id.get()) {
                        let _ = reply.send(Err(match reason_code {
                            Some(code) => ClientError::PublishRefused(code),
                            None => ClientError::SessionLost,
                        }));
                    }
                }
                Event::Subscribed {
                    packet_id,
                    reason_codes,
                }
                | Event::Unsubscribed {
                    packet_id,
                    reason_codes,
                } => {
                    if let Some(reply) = self.waiting_subs.remove(&packet_id.get()) {
                        let _ = reply.send(Ok(reason_codes));
                    }
                }
                Event::RequestFailed { packet_id } => {
                    if let Some(reply) = self.waiting_subs.remove(&packet_id.get()) {
                        let _ = reply.send(Err(ClientError::SessionLost));
                    }
                }
                Event::Disconnected { reason_code } => {
                    delivered.disconnected = Some(reason_code);
                }
            }
        }
        delivered
    }

    fn apply(&mut self, command: Command) {
        let now = self.now();
        match command {
            Command::Publish(message, reply) => self.try_publish(message, reply),
            Command::Subscribe(subscriptions, reply) => {
                match self.core.subscribe(subscriptions, now) {
                    Ok(id) => {
                        self.waiting_subs.insert(id.get(), reply);
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err));
                    }
                }
            }
            Command::Unsubscribe(filters, reply) => match self.core.unsubscribe(filters, now) {
                Ok(id) => {
                    self.waiting_subs.insert(id.get(), reply);
                }
                Err(err) => {
                    let _ = reply.send(Err(err));
                }
            },
            Command::Disconnect(reason, reply) => {
                let _ = reply.send(self.core.disconnect(reason, now));
            }
        }
    }

    fn try_publish(&mut self, message: OutgoingMessage, reply: Reply<ReasonCode>) {
        let now = self.now();
        match self.core.publish(message.clone(), now) {
            Ok(Some(id)) => {
                self.waiting_acks.insert(id.get(), reply);
            }
            // QoS 0: "done" once queued; the next flush writes it.
            Ok(None) => {
                let _ = reply.send(Ok(ReasonCode::Success));
            }
            Err(ClientError::InflightFull) => self.blocked.push_back((message, reply)),
            Err(err) => {
                let _ = reply.send(Err(err));
            }
        }
    }

    fn retry_blocked(&mut self) {
        let mut waiting = core::mem::take(&mut self.blocked);
        while let Some((message, reply)) = waiting.pop_front() {
            if !self.blocked.is_empty() {
                // Keep the order: once one is blocked again, the rest wait.
                self.blocked.push_back((message, reply));
                continue;
            }
            self.try_publish(message, reply);
        }
    }
}

/// What [`Driver::deliver_events`] saw.
#[derive(Default)]
struct Delivered {
    /// A publish completed (or failed): blocked ones may fit now.
    publishes: bool,
    /// The server sent DISCONNECT with this reason.
    disconnected: Option<ReasonCode>,
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::needless_pass_by_value, reason = "used as `map_err(io_error)`")]
fn io_error(err: std::io::Error) -> ClientError {
    ClientError::Io(err.to_string())
}
