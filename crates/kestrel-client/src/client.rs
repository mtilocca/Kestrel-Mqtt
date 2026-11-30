//! The sans-I/O client: a state machine with no socket and no clock.
//!
//! ```text
//!            bytes from the server              bytes to send
//!   socket ──────────────────────► handle_bytes   poll_transmit ──────► socket
//!                                        │             ▲
//!   timer  ── now (ms) ──► handle_timeout│             │ publish / subscribe /
//!                                        ▼             │ unsubscribe / disconnect
//!                                   [ Client ] ────────┘
//!                                        │
//!                              poll_event ▼  Connected, Message, Published, ...
//! ```
//!
//! **Sans-I/O** means the protocol logic never reads or writes a socket and
//! never asks for the time. Whoever drives it (the tokio adapter on Linux,
//! a firmware main loop on an ESP32) moves the bytes and passes the current
//! time in. That's what lets one tested implementation run everywhere.
//!
//! **`poll_*` style**: instead of callbacks, the driver asks "anything to
//! send?" (`poll_transmit`) and "anything happened?" (`poll_event`) until
//! the answer is `None`, after every input. No hidden threads, no `async`.
//!
//! **Time** is a plain `u64` of milliseconds from any monotonic clock the
//! platform has (`tokio::time::Instant`, `esp_timer_get_time() / 1000`,
//! a `SysTick` counter...). Only differences between two values are used.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use bytes::{Bytes, BytesMut};
use kestrel_codec::{
    ConnAck, Connect, ConnectProperties, Disconnect, Packet, PacketId, Password, Publish,
    PublishAck, PublishProperties, QoS, ReasonCode, Subscribe, SubscribeProperties, Subscription,
    Unsubscribe, Will, decode, encode,
};
use kestrel_topic::{TopicFilter, TopicName};

use crate::{ClientError, ClientOptions, ConnectionInfo, Event, Message};

/// A message to publish (see [`Client::publish`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    /// Where to publish.
    pub topic: TopicName,
    /// What to publish.
    pub payload: Bytes,
    /// Delivery guarantee.
    pub qos: QoS,
    /// Store as the topic's retained message.
    pub retain: bool,
    /// Properties (content type, expiry, user properties...).
    pub properties: PublishProperties,
}

impl OutgoingMessage {
    /// A QoS 0, non-retained message without properties.
    #[must_use]
    pub fn new(topic: TopicName, payload: impl Into<Bytes>) -> Self {
        Self {
            topic,
            payload: payload.into(),
            qos: QoS::AtMostOnce,
            retain: false,
            properties: PublishProperties::default(),
        }
    }
}

/// Connection state. An enum, so the compiler makes every method handle
/// every state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Never connected, or the last connection ended. Session state (QoS
    /// 1/2 messages in flight) is kept for a resume.
    Disconnected,
    /// CONNECT queued at this time, waiting for CONNACK.
    Connecting { since: u64 },
    /// CONNACK Success received.
    Connected,
}

/// Where one of *our* QoS 1/2 messages stands (spec 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "named after the packet each stage waits for (spec 4.3)"
)]
enum Outbound {
    /// QoS 1 PUBLISH sent, waiting for PUBACK. Keeps the message to resend.
    AwaitPubAck(Publish),
    /// QoS 2 PUBLISH sent, waiting for PUBREC.
    AwaitPubRec(Publish),
    /// QoS 2: PUBREC received, PUBREL sent, waiting for PUBCOMP.
    AwaitPubComp,
}

/// One outbound message in flight, with its send order (resends keep it).
#[derive(Debug, Clone, PartialEq, Eq)]
struct InFlight {
    order: u64,
    stage: Outbound,
    /// Not (re)sent on this connection yet: after a resume, only as many
    /// messages as the server's new Receive Maximum go out at once; the rest
    /// wait here, in order, until acks free a slot.
    held: bool,
}

/// What a SUBSCRIBE / UNSUBSCRIBE packet id is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingAck {
    SubAck,
    UnsubAck,
}

/// An MQTT 5 client connection, without I/O. See the module docs.
#[derive(Debug)]
pub struct Client {
    options: ClientOptions,
    state: State,
    /// Bytes received but not decoded yet.
    rx: BytesMut,
    /// Bytes waiting to be sent.
    tx: BytesMut,
    events: VecDeque<Event>,
    // What the server granted in CONNACK.
    keep_alive_ms: u64,
    server_receive_maximum: u16,
    server_max_packet_size: Option<u32>,
    server_max_qos: QoS,
    retain_available: bool,
    // Session state (survives a reconnect with `clean_start: false`).
    outbound: BTreeMap<u16, InFlight>,
    inbound_awaiting_pubrel: BTreeSet<u16>,
    pending_acks: BTreeMap<u16, PendingAck>,
    next_packet_id: u16,
    next_order: u64,
    // Timers.
    last_sent: u64,
    ping_sent_at: Option<u64>,
}

impl Client {
    /// A disconnected client. Call [`connect`](Self::connect) to start.
    #[must_use]
    pub fn new(options: ClientOptions) -> Self {
        Self {
            keep_alive_ms: u64::from(options.keep_alive_secs) * 1000,
            options,
            state: State::Disconnected,
            rx: BytesMut::new(),
            tx: BytesMut::new(),
            events: VecDeque::new(),
            server_receive_maximum: u16::MAX,
            server_max_packet_size: None,
            server_max_qos: QoS::ExactlyOnce,
            retain_available: true,
            outbound: BTreeMap::new(),
            inbound_awaiting_pubrel: BTreeSet::new(),
            pending_acks: BTreeMap::new(),
            next_packet_id: 1,
            next_order: 0,
            last_sent: 0,
            ping_sent_at: None,
        }
    }

    /// The options this client was created with.
    #[must_use]
    pub fn options(&self) -> &ClientOptions {
        &self.options
    }

    /// Changes whether the next [`connect`](Self::connect) starts a clean
    /// session. Set it to `false` before reconnecting to resume the session
    /// (messages in flight are then resent, spec 4.4).
    pub fn set_clean_start(&mut self, clean_start: bool) {
        self.options.clean_start = clean_start;
    }

    /// True between CONNACK Success and the end of the connection.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Queues CONNECT for a new transport connection (the driver must have
    /// opened a fresh socket). `now` is the current time in milliseconds.
    pub fn connect(&mut self, now: u64) -> Result<(), ClientError> {
        if self.state != State::Disconnected {
            return Err(ClientError::AlreadyConnected);
        }
        // A new transport: nothing half-received or half-sent carries over.
        self.rx.clear();
        self.tx.clear();
        self.ping_sent_at = None;
        // A SUBSCRIBE / UNSUBSCRIBE from the last connection is never
        // answered on this one: fail it and free its packet id.
        self.fail_pending_requests();
        if self.options.clean_start {
            // [MQTT-3.1.2-4]: a clean start discards the client's session
            // state too. Report what's lost.
            self.discard_session();
        }
        let packet = Packet::Connect(alloc::boxed::Box::new(self.build_connect()));
        self.queue(&packet, now)?;
        self.state = State::Connecting { since: now };
        Ok(())
    }

    /// The transport closed without DISCONNECT (socket error or EOF). Keeps
    /// the session state for a later resume.
    pub fn connection_lost(&mut self) {
        self.state = State::Disconnected;
        self.ping_sent_at = None;
        self.fail_pending_requests();
    }

    /// Room left in the receive buffer: feed at most this many bytes to
    /// [`handle_bytes`](Self::handle_bytes).
    #[must_use]
    pub fn receive_capacity(&self) -> usize {
        self.rx_limit().saturating_sub(self.rx.len())
    }

    /// Feeds bytes received from the server (may be empty: then it just
    /// resumes decoding after events were taken). Decodes as many packets as
    /// the event queue has room for.
    pub fn handle_bytes(&mut self, data: &[u8], now: u64) -> Result<(), ClientError> {
        if data.len() > self.receive_capacity() {
            return Err(ClientError::ReceiveBufferFull);
        }
        self.rx.extend_from_slice(data);
        self.process(now)
    }

    /// The next bytes to send, or `None`. Call until `None` after every
    /// input; the result is a cheap reference-counted buffer.
    pub fn poll_transmit(&mut self) -> Option<Bytes> {
        if self.tx.is_empty() {
            None
        } else {
            Some(self.tx.split().freeze())
        }
    }

    /// The next event, or `None`.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When [`handle_timeout`](Self::handle_timeout) should be called next
    /// (milliseconds, same clock as `now`), or `None` if no timer is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        match self.state {
            State::Disconnected => None,
            State::Connecting { since } => {
                Some(since.saturating_add(self.options.connect_timeout_ms))
            }
            State::Connected if self.keep_alive_ms == 0 => None,
            State::Connected => Some(match self.ping_sent_at {
                // Waiting for PINGRESP: give up one keep-alive later.
                Some(sent) => sent.saturating_add(self.keep_alive_ms),
                // Idle: ping when a keep-alive has passed without sending.
                None => self.last_sent.saturating_add(self.keep_alive_ms),
            }),
        }
    }

    /// Runs timers: CONNACK timeout, keep-alive PINGREQ, PINGRESP timeout.
    /// An `Err` means the connection is dead (the driver closes the socket).
    pub fn handle_timeout(&mut self, now: u64) -> Result<(), ClientError> {
        match self.state {
            State::Disconnected => Ok(()),
            State::Connecting { since } => {
                if now.saturating_sub(since) >= self.options.connect_timeout_ms {
                    self.state = State::Disconnected;
                    return Err(ClientError::ConnectTimeout);
                }
                Ok(())
            }
            State::Connected => {
                if self.keep_alive_ms == 0 {
                    return Ok(());
                }
                if let Some(sent) = self.ping_sent_at {
                    if now.saturating_sub(sent) >= self.keep_alive_ms {
                        self.connection_lost();
                        return Err(ClientError::PingTimeout);
                    }
                } else if now.saturating_sub(self.last_sent) >= self.keep_alive_ms {
                    self.queue(&Packet::PingReq, now)?;
                    self.ping_sent_at = Some(now);
                }
                Ok(())
            }
        }
    }

    /// Publishes a message. Returns the packet id for QoS 1/2 (its outcome
    /// arrives as [`Event::Published`] or [`Event::PublishFailed`]), `None`
    /// for QoS 0.
    pub fn publish(
        &mut self,
        message: OutgoingMessage,
        now: u64,
    ) -> Result<Option<PacketId>, ClientError> {
        self.require_connected()?;
        if qos_rank(message.qos) > qos_rank(self.server_max_qos) {
            return Err(ClientError::QosNotSupported(self.server_max_qos));
        }
        if message.retain && !self.retain_available {
            return Err(ClientError::RetainNotSupported);
        }
        let packet_id = if message.qos == QoS::AtMostOnce {
            None
        } else {
            // Held messages count too: new ones must not overtake them.
            if self.outbound.len() >= self.window() {
                return Err(ClientError::InflightFull);
            }
            Some(self.allocate_packet_id()?)
        };
        let publish = Publish {
            dup: false,
            qos: message.qos,
            retain: message.retain,
            topic: Some(message.topic),
            packet_id,
            properties: message.properties,
            payload: message.payload,
        };
        // Encode first: a packet the server can't accept never gets state.
        let packet = Packet::Publish(publish);
        self.queue(&packet, now)?;
        if let (Some(id), Packet::Publish(publish)) = (packet_id, packet) {
            let stage = if publish.qos == QoS::AtLeastOnce {
                Outbound::AwaitPubAck(publish)
            } else {
                Outbound::AwaitPubRec(publish)
            };
            let order = self.next_order;
            self.next_order = self.next_order.wrapping_add(1);
            self.outbound.insert(
                id.get(),
                InFlight {
                    order,
                    stage,
                    held: false,
                },
            );
        }
        Ok(packet_id)
    }

    /// Subscribes; the result arrives as [`Event::Subscribed`].
    pub fn subscribe(
        &mut self,
        subscriptions: Vec<Subscription>,
        now: u64,
    ) -> Result<PacketId, ClientError> {
        self.require_connected()?;
        self.require_pending_room()?;
        let packet_id = self.allocate_packet_id()?;
        let packet = Packet::Subscribe(Subscribe {
            packet_id,
            properties: SubscribeProperties::default(),
            subscriptions,
        });
        self.queue(&packet, now)?;
        self.pending_acks
            .insert(packet_id.get(), PendingAck::SubAck);
        Ok(packet_id)
    }

    /// Unsubscribes; the result arrives as [`Event::Unsubscribed`].
    pub fn unsubscribe(
        &mut self,
        filters: Vec<TopicFilter>,
        now: u64,
    ) -> Result<PacketId, ClientError> {
        self.require_connected()?;
        self.require_pending_room()?;
        let packet_id = self.allocate_packet_id()?;
        let packet = Packet::Unsubscribe(Unsubscribe {
            packet_id,
            user_properties: Vec::new(),
            filters,
        });
        self.queue(&packet, now)?;
        self.pending_acks
            .insert(packet_id.get(), PendingAck::UnsubAck);
        Ok(packet_id)
    }

    /// Queues DISCONNECT and ends the connection. `0x00` = normal (the
    /// server discards the Will), `0x04` = disconnect with Will. Session
    /// state is kept for a later resume.
    pub fn disconnect(&mut self, reason_code: ReasonCode, now: u64) -> Result<(), ClientError> {
        self.require_connected()?;
        let result = self.queue(&Packet::Disconnect(Disconnect::new(reason_code)), now);
        self.state = State::Disconnected;
        result
    }

    // --- incoming packets --------------------------------------------------

    /// Bound of the receive buffer: one maximal packet plus some slack.
    fn rx_limit(&self) -> usize {
        usize::try_from(self.options.max_packet_size)
            .unwrap_or(usize::MAX)
            .saturating_add(16 * 1024)
    }

    /// Decodes packets while there is room for their consequences (events,
    /// acks to send): back-pressure instead of unbounded queues.
    fn process(&mut self, now: u64) -> Result<(), ClientError> {
        while self.state != State::Disconnected
            && self.events.len() < self.options.max_events
            && self.tx.len() < self.options.max_transmit_buffer
        {
            match decode(&mut self.rx, self.options.max_packet_size) {
                Ok(Some(packet)) => self.on_packet(packet, now)?,
                Ok(None) => break,
                Err(err) => {
                    let reason = err.reason_code();
                    self.fail(reason, now);
                    return Err(ClientError::Decode(err));
                }
            }
        }
        Ok(())
    }

    fn on_packet(&mut self, packet: Packet, now: u64) -> Result<(), ClientError> {
        match (self.state, packet) {
            (State::Connecting { .. }, Packet::ConnAck(connack)) => self.on_connack(*connack, now),
            (State::Connecting { .. }, _) => {
                self.state = State::Disconnected;
                Err(ClientError::Protocol("expected CONNACK first"))
            }
            (State::Connected, Packet::Publish(publish)) => self.on_publish(publish, now),
            (State::Connected, Packet::PubAck(ack)) => self.on_puback(&ack, now),
            (State::Connected, Packet::PubRec(ack)) => self.on_pubrec(&ack, now),
            (State::Connected, Packet::PubRel(ack)) => self.on_pubrel(&ack, now),
            (State::Connected, Packet::PubComp(ack)) => self.on_pubcomp(&ack, now),
            (State::Connected, Packet::SubAck(ack)) => {
                if self.pending_acks.get(&ack.packet_id.get()) == Some(&PendingAck::SubAck) {
                    self.pending_acks.remove(&ack.packet_id.get());
                    self.events.push_back(Event::Subscribed {
                        packet_id: ack.packet_id,
                        reason_codes: ack.reason_codes,
                    });
                }
                Ok(())
            }
            (State::Connected, Packet::UnsubAck(ack)) => {
                if self.pending_acks.get(&ack.packet_id.get()) == Some(&PendingAck::UnsubAck) {
                    self.pending_acks.remove(&ack.packet_id.get());
                    self.events.push_back(Event::Unsubscribed {
                        packet_id: ack.packet_id,
                        reason_codes: ack.reason_codes,
                    });
                }
                Ok(())
            }
            (State::Connected, Packet::PingResp) => {
                self.ping_sent_at = None;
                Ok(())
            }
            (State::Connected, Packet::Disconnect(disconnect)) => {
                self.state = State::Disconnected;
                self.events.push_back(Event::Disconnected {
                    reason_code: disconnect.reason_code,
                });
                Err(ClientError::ServerDisconnected(disconnect.reason_code))
            }
            // Packets only a client sends, or AUTH (extended auth isn't
            // supported): a protocol error by the server.
            (State::Connected, _) => {
                self.fail(ReasonCode::ProtocolError, now);
                Err(ClientError::Protocol("unexpected packet from the server"))
            }
            (State::Disconnected, _) => Ok(()),
        }
    }

    fn on_connack(&mut self, connack: ConnAck, now: u64) -> Result<(), ClientError> {
        if connack.reason_code.is_error() {
            self.state = State::Disconnected;
            return Err(ClientError::ConnectRefused(connack.reason_code));
        }
        let props = connack.properties;
        let keep_alive_secs = props
            .server_keep_alive
            .unwrap_or(self.options.keep_alive_secs);
        self.keep_alive_ms = u64::from(keep_alive_secs) * 1000;
        self.server_receive_maximum = props.receive_maximum.unwrap_or(u16::MAX);
        self.server_max_packet_size = props.maximum_packet_size;
        self.server_max_qos = props.maximum_qos.unwrap_or(QoS::ExactlyOnce);
        self.retain_available = props.retain_available.unwrap_or(true);
        self.state = State::Connected;
        self.last_sent = now;

        if connack.session_present {
            self.resend_in_flight(now)?;
        } else {
            // [MQTT-3.2.2-4]: the server has no session for us, so ours is
            // meaningless now. Tell the application what was lost.
            self.discard_session();
        }
        self.events.push_back(Event::Connected(ConnectionInfo {
            session_present: connack.session_present,
            assigned_client_id: props.assigned_client_identifier,
            keep_alive_secs,
            session_expiry_secs: props.session_expiry_interval,
            receive_maximum: self.server_receive_maximum,
            maximum_packet_size: props.maximum_packet_size,
            maximum_qos: self.server_max_qos,
            retain_available: self.retain_available,
        }));
        Ok(())
    }

    fn on_publish(&mut self, publish: Publish, now: u64) -> Result<(), ClientError> {
        // We never announce a Topic Alias Maximum, so the server must always
        // send the topic ([MQTT-3.1.2-26]).
        let Some(topic) = publish.topic else {
            self.fail(ReasonCode::TopicAliasInvalid, now);
            return Err(ClientError::Protocol("topic alias used without permission"));
        };
        let message = Message {
            topic,
            payload: publish.payload,
            qos: publish.qos,
            retain: publish.retain,
            properties: publish.properties,
        };
        match (publish.qos, publish.packet_id) {
            (QoS::AtMostOnce, _) => self.events.push_back(Event::Message(message)),
            (QoS::AtLeastOnce, Some(id)) => {
                self.events.push_back(Event::Message(message));
                self.queue(&Packet::PubAck(PublishAck::new(id)), now)?;
            }
            (QoS::ExactlyOnce, Some(id)) => {
                // Exactly once: report a packet id only the first time; a
                // resend (DUP) before our PUBREC was seen just gets PUBREC again.
                if !self.inbound_awaiting_pubrel.contains(&id.get()) {
                    if self.inbound_awaiting_pubrel.len()
                        >= usize::from(self.options.receive_maximum)
                    {
                        self.fail(ReasonCode::ReceiveMaximumExceeded, now);
                        return Err(ClientError::Protocol("server exceeded our Receive Maximum"));
                    }
                    self.inbound_awaiting_pubrel.insert(id.get());
                    self.events.push_back(Event::Message(message));
                }
                self.queue(&Packet::PubRec(PublishAck::new(id)), now)?;
            }
            // The codec guarantees a packet id for QoS 1/2.
            (_, None) => {}
        }
        Ok(())
    }

    fn on_puback(&mut self, ack: &PublishAck, now: u64) -> Result<(), ClientError> {
        let id = ack.packet_id.get();
        if matches!(
            self.outbound.get(&id).map(|f| &f.stage),
            Some(Outbound::AwaitPubAck(_))
        ) {
            self.outbound.remove(&id);
            self.events.push_back(outcome(ack));
            return self.release_held(now);
        }
        Ok(())
    }

    fn on_pubrec(&mut self, ack: &PublishAck, now: u64) -> Result<(), ClientError> {
        let id = ack.packet_id.get();
        match self.outbound.get_mut(&id).map(|f| &mut f.stage) {
            Some(stage @ Outbound::AwaitPubRec(_)) => {
                if ack.reason_code.is_error() {
                    // The server won't deliver it: the flow ends here.
                    self.outbound.remove(&id);
                    self.events.push_back(outcome(ack));
                    return self.release_held(now);
                }
                *stage = Outbound::AwaitPubComp;
                self.queue(&Packet::PubRel(PublishAck::new(ack.packet_id)), now)
            }
            // A repeated PUBREC: repeat PUBREL.
            Some(Outbound::AwaitPubComp) => {
                self.queue(&Packet::PubRel(PublishAck::new(ack.packet_id)), now)
            }
            // Unknown id: release it so the server can free its state.
            _ => {
                let mut rel = PublishAck::new(ack.packet_id);
                rel.reason_code = ReasonCode::PacketIdentifierNotFound;
                self.queue(&Packet::PubRel(rel), now)
            }
        }
    }

    fn on_pubrel(&mut self, ack: &PublishAck, now: u64) -> Result<(), ClientError> {
        let mut comp = PublishAck::new(ack.packet_id);
        if !self.inbound_awaiting_pubrel.remove(&ack.packet_id.get()) {
            comp.reason_code = ReasonCode::PacketIdentifierNotFound;
        }
        self.queue(&Packet::PubComp(comp), now)
    }

    fn on_pubcomp(&mut self, ack: &PublishAck, now: u64) -> Result<(), ClientError> {
        let id = ack.packet_id.get();
        if matches!(
            self.outbound.get(&id).map(|f| &f.stage),
            Some(Outbound::AwaitPubComp)
        ) {
            self.outbound.remove(&id);
            self.events.push_back(outcome(ack));
            return self.release_held(now);
        }
        Ok(())
    }

    // --- helpers ------------------------------------------------------------

    fn build_connect(&self) -> Connect {
        let o = &self.options;
        Connect {
            client_id: o.client_id.clone(),
            keep_alive: o.keep_alive_secs,
            clean_start: o.clean_start,
            will: o.will.as_ref().map(|w| Will {
                topic: w.topic.clone(),
                payload: w.payload.clone(),
                qos: w.qos,
                retain: w.retain,
                properties: w.properties.clone(),
            }),
            username: o.username.clone(),
            password: o.password.clone().map(Password::new),
            properties: ConnectProperties {
                session_expiry_interval: (o.session_expiry_secs > 0)
                    .then_some(o.session_expiry_secs),
                receive_maximum: (o.receive_maximum != u16::MAX).then_some(o.receive_maximum),
                maximum_packet_size: Some(o.max_packet_size),
                ..ConnectProperties::default()
            },
        }
    }

    /// Resends our unacknowledged messages after a session resume (spec 4.4):
    /// PUBLISH with DUP = 1, or PUBREL, in the original order.
    ///
    /// The server may have come back with a *smaller* Receive Maximum than
    /// before, and resent messages count against it ([MQTT-4.9.0-2]). So
    /// everything is marked held, and `release_held` sends the oldest ones
    /// up to the window; the rest follow as acks arrive.
    fn resend_in_flight(&mut self, now: u64) -> Result<(), ClientError> {
        for flight in self.outbound.values_mut() {
            flight.held = true;
        }
        self.release_held(now)
    }

    /// The in-flight window: ours and the server's, whichever is smaller.
    fn window(&self) -> usize {
        usize::from(self.options.max_inflight.min(self.server_receive_maximum))
    }

    /// Sends held messages, oldest first, while the window has room.
    fn release_held(&mut self, now: u64) -> Result<(), ClientError> {
        let active = self.outbound.values().filter(|f| !f.held).count();
        let mut room = self.window().saturating_sub(active);
        if room == 0 {
            return Ok(());
        }
        let mut in_order: Vec<(u64, u16)> = self
            .outbound
            .iter()
            .filter(|(_, f)| f.held)
            .map(|(id, f)| (f.order, *id))
            .collect();
        in_order.sort_unstable();
        for (_, id) in in_order {
            if room == 0 {
                break;
            }
            let packet = match self.outbound.get(&id).map(|f| &f.stage) {
                Some(Outbound::AwaitPubAck(p) | Outbound::AwaitPubRec(p)) => {
                    let mut p = p.clone();
                    p.dup = true;
                    Packet::Publish(p)
                }
                Some(Outbound::AwaitPubComp) => match PacketId::new(id) {
                    Some(pid) => Packet::PubRel(PublishAck::new(pid)),
                    None => continue,
                },
                None => continue,
            };
            match self.queue(&packet, now) {
                Ok(()) => {
                    if let Some(flight) = self.outbound.get_mut(&id) {
                        flight.held = false;
                    }
                    room -= 1;
                }
                // The server came back with a smaller Maximum Packet Size
                // than this message: it can never be sent. Drop it (the
                // application gets `PublishFailed`) and go on with the next
                // one instead of failing the whole resume.
                Err(ClientError::PacketTooLarge { .. }) => {
                    self.outbound.remove(&id);
                    if let Some(packet_id) = PacketId::new(id) {
                        self.events.push_back(Event::PublishFailed {
                            packet_id,
                            reason_code: Some(ReasonCode::PacketTooLarge),
                        });
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Forgets the session: messages in flight are reported as failed.
    fn discard_session(&mut self) {
        for id in self.outbound.keys() {
            if let Some(packet_id) = PacketId::new(*id) {
                self.events.push_back(Event::PublishFailed {
                    packet_id,
                    reason_code: None,
                });
            }
        }
        self.outbound.clear();
        self.inbound_awaiting_pubrel.clear();
        self.fail_pending_requests();
    }

    /// Reports every unanswered SUBSCRIBE / UNSUBSCRIBE as
    /// [`Event::RequestFailed`] and frees its packet id. Acks for them never
    /// come on a new connection, so keeping them would only pile up until
    /// `TooManyPending`.
    fn fail_pending_requests(&mut self) {
        for id in core::mem::take(&mut self.pending_acks).into_keys() {
            if let Some(packet_id) = PacketId::new(id) {
                self.events.push_back(Event::RequestFailed { packet_id });
            }
        }
    }

    /// Ends the connection with DISCONNECT `reason` (best effort).
    fn fail(&mut self, reason: ReasonCode, now: u64) {
        if self.state == State::Connected {
            // A reason DISCONNECT can't carry falls back to Protocol Error.
            let reason = match reason {
                ReasonCode::UnsupportedProtocolVersion | ReasonCode::BadUserNameOrPassword => {
                    ReasonCode::ProtocolError
                }
                other => other,
            };
            let _ = self.queue(&Packet::Disconnect(Disconnect::new(reason)), now);
        }
        self.state = State::Disconnected;
    }

    /// Encodes `packet` into the transmit buffer. Refuses packets bigger
    /// than the server's Maximum Packet Size ([MQTT-3.1.2-24]).
    fn queue(&mut self, packet: &Packet, now: u64) -> Result<(), ClientError> {
        let mut encoded = BytesMut::new();
        encode(packet, &mut encoded)?;
        if let Some(max) = self.server_max_packet_size
            && usize::try_from(max).is_ok_and(|max| encoded.len() > max)
        {
            return Err(ClientError::PacketTooLarge {
                size: encoded.len(),
                max,
            });
        }
        self.tx.extend_from_slice(&encoded);
        self.last_sent = now;
        Ok(())
    }

    fn require_connected(&self) -> Result<(), ClientError> {
        if self.state == State::Connected {
            Ok(())
        } else {
            Err(ClientError::NotConnected)
        }
    }

    fn require_pending_room(&self) -> Result<(), ClientError> {
        if self.pending_acks.len() >= usize::from(self.options.max_pending_acks) {
            Err(ClientError::TooManyPending)
        } else {
            Ok(())
        }
    }

    /// The next free packet id (1..=65535), round-robin, skipping ids in use.
    fn allocate_packet_id(&mut self) -> Result<PacketId, ClientError> {
        for _ in 0..u16::MAX {
            let candidate = self.next_packet_id;
            self.next_packet_id = candidate.checked_add(1).unwrap_or(1);
            if self.outbound.contains_key(&candidate) || self.pending_acks.contains_key(&candidate)
            {
                continue;
            }
            if let Some(id) = PacketId::new(candidate) {
                return Ok(id);
            }
        }
        Err(ClientError::NoPacketId)
    }
}

/// The event for a final PUBACK / PUBREC (error) / PUBCOMP.
fn outcome(ack: &PublishAck) -> Event {
    if ack.reason_code.is_error() {
        Event::PublishFailed {
            packet_id: ack.packet_id,
            reason_code: Some(ack.reason_code),
        }
    } else {
        Event::Published {
            packet_id: ack.packet_id,
            reason_code: ack.reason_code,
        }
    }
}

/// QoS as a number, for "at most" comparisons.
fn qos_rank(qos: QoS) -> u8 {
    qos as u8
}
