//! The connection task: one per client, from TCP accept to close.
//!
//! ```text
//!   accept ─► wait for CONNECT ─► CONNACK ─► router.connect ─► loop (select!):
//!                 │                                   ├─ packet   → Session::handle → reply / ask the router
//!                 ├─ timeout / not CONNECT → close    ├─ outbox   → PUBLISH to the client (Phase 3: QoS 0)
//!                 ├─ MQTT 3.x → 3.1.1 refusal         │             or DISCONNECT 0x8E (session taken over)
//!                 └─ bad CONNECT → CONNACK (reason)   ├─ silence > 1.5 × keep-alive → DISCONNECT 0x8D
//!                                                     └─ DISCONNECT / EOF / error → close
//!                                     then: router.disconnect(connection, Will if it must be published)
//! ```
//!
//! # Async in one paragraph (for Go / C++ / Python readers)
//!
//! An `async fn` doesn't run when you call it: it returns a *future*, a value
//! describing work to do, like a Python coroutine object. Nothing happens
//! until something `.await`s it or hands it to `tokio::spawn` (≈ `go f()`).
//! At each `.await` the task may pause (e.g. waiting for socket data) and
//! tokio runs other tasks on the same thread meanwhile, so thousands of
//! connections need only a few OS threads. **Dropping a future cancels it**:
//! that's how timeouts work. `timeout(d, fut)` simply stops polling `fut`
//! and drops it after `d`.

use std::borrow::Cow;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use kestrel_codec::{
    ConnAck, ConnAckProperties, Connect, DecodeError, Disconnect, Packet, PacketType, ReasonCode,
};
use kestrel_core::{
    ClientId, ConnectionId, Delivery, DisconnectReason, Outbound, OutboxReceiver, RouterHandle,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::codec::Framed;
use tracing::{debug, info};

use crate::budget::ReadBudget;
use crate::client_id;
use crate::codec::{MqttCodec, ReadError, WriteError};
use crate::config::ConnectionConfig;
use crate::session::{self, Action, Session};

/// Initial read buffer per connection (docs/01 §6). It grows to the size of
/// a packet while that packet arrives (never beyond the current max packet
/// size) and is replaced by a fresh small buffer afterwards if it grew past
/// [`SHRINK_ABOVE`]: an idle client holds only this much.
const READ_BUFFER_INITIAL: usize = 4 * 1024;

/// Initial write buffer. Our replies are a few bytes; `Framed`'s default is
/// 8 KiB per connection. It grows if a big reply needs it, and is swapped back
/// afterwards like the read buffer.
const WRITE_BUFFER_INITIAL: usize = 1024;

/// A buffer bigger than this is swapped for a fresh small one once empty.
const SHRINK_ABOVE: usize = 16 * 1024;

/// After we send a final packet (DISCONNECT, refusing CONNACK) we keep
/// reading and discarding input for at most this long / this many bytes
/// before closing. Closing a socket with unread input makes the kernel send
/// a TCP reset, which can destroy our final packet before the client reads
/// it (notably on Linux).
const DRAIN_TIME: Duration = Duration::from_secs(1);
const DRAIN_BYTES: usize = 64 * 1024;

/// Longest attacker-controlled string we put into a log field.
const LOG_FIELD_MAX_CHARS: usize = 64;

/// MQTT 3.1.1 CONNACK with return code 1, "unacceptable protocol version".
/// Sent to 3.x clients in *their* format, which they can parse.
const V3_CONNACK_UNSUPPORTED_VERSION: [u8; 4] = [0x20, 0x02, 0x00, 0x01];

/// Why a connection ended. Returned by [`handle_connection`] for logging and
/// tests.
#[derive(Debug)]
#[non_exhaustive]
pub enum Closed {
    /// No complete CONNECT within `connect_timeout`.
    ConnectTimeout,
    /// The first packet wasn't a CONNECT (or wasn't valid MQTT at all).
    NoConnect,
    /// CONNECT was refused with a CONNACK carrying this reason code.
    Refused(ReasonCode),
    /// An MQTT 3.x client, refused with a 3.1.1-format CONNACK.
    UnsupportedProtocol {
        /// Protocol version the client asked for.
        version: u8,
    },
    /// The client sent DISCONNECT with this reason code.
    ClientDisconnect(ReasonCode),
    /// We sent DISCONNECT with this reason code and closed.
    ServerDisconnect(ReasonCode),
    /// The TCP connection ended without a DISCONNECT.
    ConnectionLost,
    /// The client didn't read what we sent within `write_timeout`.
    WriteTimeout,
    /// Reading from the socket failed.
    Read(ReadError),
    /// Writing failed, or a packet didn't fit the client's Maximum Packet Size.
    Write(WriteError),
}

/// Runs one client connection to completion.
///
/// Generic over the stream type `S`, so the same code serves TCP today, TLS
/// in Phase 6, and in-memory pipes in tests. The bounds say what `S` must do:
/// read and write asynchronously (`AsyncRead + AsyncWrite`), and be `Unpin`,
/// meaning it doesn't care whether it's moved around in memory. Most types
/// are `Unpin` (sockets, pipes); the opposite, `!Unpin`, is mostly
/// compiler-generated futures that must stay put once polled.
///
/// To be passed to `tokio::spawn`, the returned future must also be `Send`
/// (it may move between threads) and `'static` (it can't borrow anything
/// from the caller, who moves on immediately). That's why `config` comes in
/// an `Arc`: a shared, reference-counted pointer every task can own a copy of.
/// `budget` is the broker-wide pool for buffering large packets (ADR-020), and
/// `router` is this connection's handle to the router task (Phase 3).
pub async fn handle_connection<S>(
    stream: S,
    config: Arc<ConnectionConfig>,
    budget: ReadBudget,
    router: RouterHandle,
) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // `Framed` = socket + read buffer + our codec. `.next()` gives packets,
    // `.send()` writes them. Until CONNACK, only small packets are accepted.
    let small = config.small_packet_limit.get();
    let codec = MqttCodec::with_budget(small, usize::try_from(small).unwrap_or(usize::MAX), budget);
    let mut framed = Framed::with_capacity(stream, codec, READ_BUFFER_INITIAL);
    *framed.write_buffer_mut() = BytesMut::with_capacity(WRITE_BUFFER_INITIAL);

    let Established {
        session,
        keep_alive,
        client_id,
        will,
    } = match establish(&mut framed, &config).await {
        Ok(established) => established,
        Err(closed) => return closed,
    };

    // Register with the router. It hands back this connection's outbox, and
    // if another connection already uses `client_id`, tells that one to close
    // (session takeover, `0x8E`).
    let connection = ConnectionId::new();
    let Ok(mut outbox) = router.connect(client_id, connection).await else {
        return disconnect(&mut framed, ReasonCode::ServerShuttingDown, &config).await;
    };

    let link = RouterLink {
        router: &router,
        connection,
    };
    let closed = run_session(
        &mut framed,
        session,
        keep_alive,
        &config,
        &link,
        &mut outbox,
    )
    .await;

    // Tell the router we're gone, with the Will if it must be published. If
    // the router has stopped there's nobody left to tell: ignore the error.
    let _ = router
        .disconnect(connection, will_on_close(&closed, will))
        .await;
    closed
}

/// Whether the Will is published when the connection ends with `closed`
/// (spec 3.1.2.5): always, except after the client's DISCONNECT with reason
/// `0x00` Normal disconnection, which deletes it [MQTT-3.14.4-3]. DISCONNECT
/// `0x04` "Disconnect with Will Message" (what `mosquitto_sub` sends on
/// Ctrl-C) and any other reason keep it. On a session takeover we still hand
/// the Will over; the router discards it there (ADR-022: the client is
/// evidently still alive), so that rule lives in one place.
fn will_on_close(closed: &Closed, will: Option<kestrel_core::Will>) -> Option<kestrel_core::Will> {
    match closed {
        Closed::ClientDisconnect(ReasonCode::Success) => None,
        _ => will,
    }
}

/// What a successful CONNECT leaves us with.
struct Established {
    session: Session,
    keep_alive: u16,
    client_id: ClientId,
    will: Option<kestrel_core::Will>,
}

/// The router handle plus our identity in its eyes. Bundled because every
/// router call needs both.
struct RouterLink<'a> {
    router: &'a RouterHandle,
    connection: ConnectionId,
}

/// CONNECT → CONNACK. Returns the new session, keep-alive, client id and Will.
///
/// The decoded `Connect` lives only inside this function: everything the
/// session needs is copied out, and the rest is dropped before the session
/// starts. A `Connect` can be far bigger in memory than on the wire (a 16 KiB
/// CONNECT of tiny User Properties decodes to ~190 KB), and its `Bytes`
/// fields would keep the whole receive buffer alive (ADR-020).
async fn establish<S>(
    framed: &mut Framed<S, MqttCodec>,
    config: &ConnectionConfig,
) -> Result<Established, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connect = wait_for_connect(framed, config).await?;
    // [MQTT-3.1.2-24]: from now on, never send this client more than it accepts.
    framed
        .codec_mut()
        .set_peer_max_packet_size(connect.properties.maximum_packet_size);

    if let Some(reason) = refusal_reason(&connect, config) {
        debug!(?reason, "CONNECT refused");
        return Err(refuse(framed, reason, config).await);
    }

    let (connack, keep_alive) = accept(&connect, config);
    // `ClientId` is an `Arc<str>`: one allocation, shared by the session, the
    // router and the Will without copying the string again.
    let client_id: ClientId = connack
        .properties
        .assigned_client_identifier
        .as_deref()
        .unwrap_or(&connect.client_id)
        .into();
    let clean_start = connect.clean_start;
    // `*connect` moves the struct out of its `Box`; the pattern keeps only the
    // Will, and every other field is dropped at the end of this statement.
    let Connect { will, .. } = *connect;
    // Spec 3.1.3.2.2: the Will goes out when its delay ends *or* when the
    // session ends, whichever is first: min(Will Delay, granted Session
    // Expiry). Phase 3 keeps no sessions (CONNACK grants Session Expiry 0,
    // see `accept`), so the session ends with the connection and that minimum
    // is always 0 (ADR-025). Phase 4 (sessions) turns this into a real `min`.
    let will = will.map(|will| kestrel_core::Will {
        delay_secs: 0,
        ..session::will_from_connect(will, &client_id)
    });
    let session = Session::new(config, client_id.clone());

    send(framed, Packet::ConnAck(Box::new(connack)), config).await?;

    // Connected (logged only now that CONNACK really went out). Fill in the
    // `client_id` field of the span the broker created for this connection,
    // so every later log line carries it (truncated: the client chose it).
    tracing::Span::current().record("client_id", for_log(&client_id).as_ref());
    info!(keep_alive, clean_start, "client connected");
    // From now on the full packet size applies (large ones use the budget).
    framed
        .codec_mut()
        .set_max_packet_size(config.max_packet_size.get());
    Ok(Established {
        session,
        keep_alive,
        client_id,
        will,
    })
}

/// Waits for the first packet, which must be a valid CONNECT.
async fn wait_for_connect<S>(
    framed: &mut Framed<S, MqttCodec>,
    config: &ConnectionConfig,
) -> Result<Box<Connect>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // `timeout` wraps the future `framed.next()`. If the deadline passes
    // first, the inner future is dropped (cancelled) and we get `Err(Elapsed)`.
    let first = match tokio::time::timeout(config.connect_timeout, framed.next()).await {
        Err(_elapsed) => return Err(Closed::ConnectTimeout),
        Ok(None) => return Err(Closed::ConnectionLost),
        Ok(Some(result)) => result,
    };

    match first {
        Ok(Packet::Connect(connect)) => Ok(connect),
        // Anything else first: just close. DISCONNECT isn't allowed before
        // CONNACK, and we don't owe a non-MQTT peer an answer.
        Ok(other) => {
            debug!(packet = ?other.packet_type(), "first packet was not CONNECT");
            Err(Closed::NoConnect)
        }
        // A CONNECT we couldn't accept: tell the client why, if we can.
        // (Includes a CONNECT over `small_packet_limit`: CONNACK 0x95.)
        Err(ReadError::Decode {
            packet_type: Some(PacketType::Connect),
            error,
        }) => Err(refuse_connect_error(framed, &error, config).await),
        Err(ReadError::Decode { error, .. }) => {
            debug!(error = %for_log(&error.to_string()), "invalid first packet");
            Err(Closed::NoConnect)
        }
        // Can't happen before CONNACK (no packet may exceed the small limit),
        // but if it did, closing is the safe answer.
        Err(ReadError::BudgetExhausted { .. }) => Err(Closed::NoConnect),
        Err(err @ ReadError::Io(_)) => Err(Closed::Read(err)),
    }
}

/// Reasons to refuse a CONNECT that decoded fine.
fn refusal_reason(connect: &Connect, config: &ConnectionConfig) -> Option<ReasonCode> {
    // Extended authentication (AUTH exchange) isn't supported before v1.0.
    if connect.properties.authentication_method.is_some() {
        return Some(ReasonCode::BadAuthenticationMethod);
    }
    // (Phase 2 refused a Will with Retain = 1 here, because it announced
    // Retain Available = 0. Retained messages are supported since Phase 3.)
    // Client ids are chosen by the client; cap them (ADR-020).
    if connect.client_id.len() > config.max_client_id_len {
        return Some(ReasonCode::ClientIdentifierNotValid);
    }
    // Per-packet User Property limit, CONNECT and Will together (ADR-020).
    let user_properties = connect.properties.user_properties.len()
        + connect
            .will
            .as_ref()
            .map_or(0, |w| w.properties.user_properties.len());
    if user_properties > config.max_user_properties {
        return Some(ReasonCode::PacketTooLarge);
    }
    // Topic limits (ADR-028) for the Will topic and its Response Topic.
    let limits = session::TopicLimits::from(config);
    if let Some(will) = &connect.will {
        let response_ok = will
            .properties
            .response_topic
            .as_ref()
            .is_none_or(|t| limits.allow_name(t));
        if !limits.allow_name(&will.topic) || !response_ok {
            return Some(ReasonCode::TopicNameInvalid);
        }
    }
    None
}

/// Answers a CONNECT that failed to decode, then the caller closes.
async fn refuse_connect_error<S>(
    framed: &mut Framed<S, MqttCodec>,
    error: &DecodeError,
    config: &ConnectionConfig,
) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let DecodeError::UnsupportedProtocol { version, .. } = error
        && matches!(version, 3 | 4)
    {
        // An MQTT 3.x client can't parse an MQTT 5 CONNACK, so answer in
        // 3.1.1 format. We bypass the codec and write raw bytes to the
        // socket: `get_mut()` borrows the stream inside `Framed`.
        let stream = framed.get_mut();
        let write = async {
            stream.write_all(&V3_CONNACK_UNSUPPORTED_VERSION).await?;
            stream.flush().await
        };
        return match tokio::time::timeout(config.write_timeout, write).await {
            Ok(Ok(())) => {
                close_gracefully(framed).await;
                Closed::UnsupportedProtocol { version: *version }
            }
            Ok(Err(err)) => Closed::Write(WriteError::Io(err)),
            Err(_elapsed) => Closed::WriteTimeout,
        };
    }
    // The error text can quote the client's protocol name: keep it short.
    debug!(error = %for_log(&error.to_string()), "invalid CONNECT");
    refuse(framed, error.reason_code(), config).await
}

/// Sends CONNACK with a failure reason code, then closes gracefully.
async fn refuse<S>(
    framed: &mut Framed<S, MqttCodec>,
    reason: ReasonCode,
    config: &ConnectionConfig,
) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connack = Packet::ConnAck(Box::new(ConnAck::new(reason)));
    match send(framed, connack, config).await {
        Ok(()) => {
            close_gracefully(framed).await;
            Closed::Refused(reason)
        }
        Err(closed) => closed,
    }
}

/// Builds the success CONNACK and decides the keep-alive (in seconds, 0 = off).
fn accept(connect: &Connect, config: &ConnectionConfig) -> (ConnAck, u16) {
    let (keep_alive, server_keep_alive) = negotiate_keep_alive(
        connect.keep_alive,
        config.max_keep_alive.map(NonZeroU16::get),
    );

    let assigned_client_identifier = if connect.client_id.is_empty() {
        Some(client_id::assign())
    } else {
        None
    };

    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.properties = ConnAckProperties {
        receive_maximum: Some(config.receive_maximum.get()),
        maximum_packet_size: Some(config.max_packet_size.get()),
        // Honest about what the broker does (ADR-018, ADR-026). Absent
        // properties keep their spec defaults: Retain Available, Wildcard
        // Subscription Available and Subscription Identifiers Available are
        // all "supported" when absent (true since Phase 3); Topic Alias
        // Maximum absent = 0 (no aliases). Shared subscriptions: Phase 4.
        shared_subscription_available: Some(false),
        // No sessions are kept yet (Phase 4): the session ends with the
        // connection. A client asking for a longer Session Expiry is told 0,
        // the value the server actually uses (spec 3.2.2.3.2); without this
        // the client's request would silently count as granted.
        session_expiry_interval: connect
            .properties
            .session_expiry_interval
            .filter(|requested| *requested > GRANTED_SESSION_EXPIRY)
            .map(|_| GRANTED_SESSION_EXPIRY),
        assigned_client_identifier,
        server_keep_alive,
        ..ConnAckProperties::default()
    };
    (connack, keep_alive)
}

/// Session Expiry Interval the broker grants, in seconds: 0, the session ends
/// when the connection does. Phase 4 (sessions) makes this configurable.
const GRANTED_SESSION_EXPIRY: u32 = 0;

/// Returns `(effective keep-alive, Server Keep Alive property to send)`.
///
/// With a configured maximum, a client asking for more, or for 0 (= never
/// time out), is told to use the maximum instead (spec 3.2.2.3.14).
fn negotiate_keep_alive(requested: u16, max: Option<u16>) -> (u16, Option<u16>) {
    match max {
        Some(max) if requested == 0 || requested > max => (max, Some(max)),
        _ => (requested, None),
    }
}

/// What woke the connection loop up.
enum Event {
    /// A packet (or read error / EOF) from the client.
    Packet(Option<Result<Packet, ReadError>>),
    /// Something from the router (or `None`: the router is gone).
    Outbound(Option<Outbound>),
}

/// The connected phase: read packets, answer them, deliver what the router
/// sends, watch the timers.
async fn run_session<S>(
    framed: &mut Framed<S, MqttCodec>,
    mut session: Session,
    keep_alive: u16,
    config: &ConnectionConfig,
    link: &RouterLink<'_>,
    outbox: &mut OutboxReceiver,
) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Spec 3.1.2.10: close if no packet arrives within 1.5 × Keep Alive.
    // An absolute deadline, moved forward each time a packet arrives.
    // (Deliveries *to* the client don't count: keep-alive is about hearing
    // from the client.)
    let idle_limit = (keep_alive > 0).then(|| Duration::from_millis(u64::from(keep_alive) * 1500));
    let mut idle_deadline = idle_limit.map(|limit| Instant::now() + limit);

    loop {
        // When to check the large-packet deadline next: its real deadline if a
        // large packet is arriving, otherwise one period from now (one may
        // start while we wait, so it's noticed within 2 × large_packet_timeout).
        let large_check = framed.codec().large_packet_started().map_or_else(
            || Instant::now() + config.large_packet_timeout,
            |started| started + config.large_packet_timeout,
        );

        // `select!` waits on several futures and runs the branch of whichever
        // finishes first, like Go's `select`. The losing futures are dropped,
        // so every future in here must be "cancel safe" (lose nothing when
        // dropped half-way):
        // * `framed.next()` keeps partially received bytes in `framed`'s
        //   buffer, so a packet half-read when another branch wins is simply
        //   finished on the next round.
        // * `outbox.recv()` (a tokio channel receive) either takes a delivery
        //   or doesn't; a dropped call never loses one.
        // * `sleep_until` just waits.
        // Sending is deliberately NOT done in here: a write cancelled half-way
        // would leave half a packet in the socket. So these branches only say
        // *what happened* (an `Event`), and the sends happen below, after
        // `select!` has finished, where only the write timeout can interrupt
        // them (and that ends the connection anyway).
        // The `if` guard disables the keep-alive branch when keep-alive is off.
        let event = tokio::select! {
            next = framed.next() => Event::Packet(next),
            outbound = outbox.recv() => Event::Outbound(outbound),
            () = tokio::time::sleep_until(idle_deadline.unwrap_or(large_check)), if idle_deadline.is_some() => {
                debug!("keep-alive expired");
                return disconnect(framed, ReasonCode::KeepAliveTimeout, config).await;
            }
            () = tokio::time::sleep_until(large_check) => {
                if framed
                    .codec()
                    .large_packet_started()
                    .is_some_and(|started| started.elapsed() >= config.large_packet_timeout)
                {
                    // It's holding part of the shared budget for too long (ADR-020).
                    debug!("large packet not completed in time");
                    return disconnect(framed, ReasonCode::QuotaExceeded, config).await;
                }
                continue; // nothing due yet: recompute the deadlines and wait again
            }
        };

        let next = match event {
            Event::Outbound(outbound) => {
                if let Err(closed) = handle_outbound(framed, outbound, config).await {
                    return closed;
                }
                continue;
            }
            Event::Packet(next) => next,
        };

        let packet = match next {
            None => return Closed::ConnectionLost,
            Some(Ok(packet)) => packet,
            Some(Err(ReadError::Decode { error, .. })) => {
                debug!(error = %for_log(&error.to_string()), "invalid packet");
                return disconnect(framed, disconnect_reason(error.reason_code()), config).await;
            }
            Some(Err(ReadError::BudgetExhausted { size })) => {
                debug!(size, "large-packet buffer budget exhausted");
                return disconnect(framed, ReasonCode::QuotaExceeded, config).await;
            }
            Some(Err(err @ ReadError::Io(_))) => return Closed::Read(err),
        };
        if let Some(limit) = idle_limit {
            idle_deadline = Some(Instant::now() + limit); // a packet arrived
        }
        shrink_read_buffer(framed);

        // A large PUBLISH keeps its share of the large-packet budget until
        // the router has taken the message; anything else gives it back now
        // (ADR-029).
        let held = framed.codec_mut().take_completed_reservation();
        let action = session.handle(packet);
        let held = if matches!(action, Action::Publish { .. }) {
            held
        } else {
            drop(held);
            None
        };
        if let Err(closed) = act(framed, action, link, config, held).await {
            return closed;
        }
    }
}

/// Carries out what the session decided. `Err` = the connection ends.
async fn act<S>(
    framed: &mut Framed<S, MqttCodec>,
    action: Action,
    link: &RouterLink<'_>,
    config: &ConnectionConfig,
    held: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match action {
        Action::None => Ok(()),
        Action::Reply(packet) => reply(framed, packet, config).await,
        Action::Disconnect(reason) => Err(disconnect(framed, reason, config).await),
        Action::ClientDisconnected(reason) => Err(Closed::ClientDisconnect(reason)),
        // Router round trips. `RouterClosed` only happens when the broker is
        // going down: tell the client with 0x8B and close.
        Action::Subscribe {
            packet_id,
            requests,
            refused,
        } => match link.router.subscribe(link.connection, requests).await {
            // SUBACK goes out now. Retained messages the router queued for
            // these subscriptions wait in the outbox until the loop next reads
            // it, so the client sees SUBACK first.
            Ok(outcomes) => {
                let suback = session::suback(packet_id, &refused, &outcomes);
                reply(framed, suback, config).await
            }
            Err(_closed) => Err(router_gone(framed, config).await),
        },
        Action::Unsubscribe {
            packet_id,
            filters,
            refused,
        } => match link.router.unsubscribe(link.connection, filters).await {
            Ok(existed) => {
                let unsuback = session::unsuback(packet_id, &refused, &existed);
                reply(framed, unsuback, config).await
            }
            Err(_closed) => Err(router_gone(framed, config).await),
        },
        Action::Publish { message, ack } => {
            // Waits while the router is behind (its in-flight byte budget or
            // command channel is full): back-pressure on a fast publisher, by
            // design. Meanwhile `held` keeps a large message counted in the
            // large-packet budget, so many waiting publishers can't each hold
            // 256 KiB uncounted (ADR-029). Once the router has the message,
            // its own in-flight budget counts it, and `held` is released.
            let queued = link.router.publish(message).await;
            drop(held);
            if queued.is_err() {
                return Err(router_gone(framed, config).await);
            }
            match ack {
                Some(ack) => reply(framed, ack, config).await,
                None => Ok(()),
            }
        }
    }
}

/// Sends a reply. A reply over the client's Maximum Packet Size isn't sent;
/// say why with a 3-byte DISCONNECT (if even that doesn't fit, `disconnect`
/// ends with a plain close).
async fn reply<S>(
    framed: &mut Framed<S, MqttCodec>,
    packet: Packet,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match send(framed, packet, config).await {
        Ok(()) => Ok(()),
        Err(Closed::Write(WriteError::TooLargeForPeer { .. })) => {
            Err(disconnect(framed, ReasonCode::PacketTooLarge, config).await)
        }
        Err(closed) => Err(closed),
    }
}

/// Handles one item from the outbox. `Err` = the connection ends.
async fn handle_outbound<S>(
    framed: &mut Framed<S, MqttCodec>,
    outbound: Option<Outbound>,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match outbound {
        Some(Outbound::Deliver(delivery)) => deliver(framed, delivery, config).await,
        Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver)) => {
            debug!("session taken over by a new connection");
            Err(disconnect(framed, ReasonCode::SessionTakenOver, config).await)
        }
        // `DisconnectReason` is `#[non_exhaustive]`: reasons added later.
        Some(Outbound::Disconnect(other)) => {
            debug!(?other, "router closed the connection");
            Err(disconnect(framed, ReasonCode::UnspecifiedError, config).await)
        }
        // The router dropped our outbox: it has stopped.
        None => Err(router_gone(framed, config).await),
    }
}

/// Sends one delivery as a PUBLISH.
///
/// A PUBLISH bigger than the client's Maximum Packet Size must not be sent
/// [MQTT-3.1.2-25]; the spec lets the server discard it as if it had been
/// sent, so the connection carries on (unlike a too-big *reply*, which ends
/// it).
///
/// **Memory while writing.** Once taken from the outbox, a delivery is no
/// longer counted there, but its encoded PUBLISH sits in this connection's
/// write buffer until the client has read it. For a client that stops
/// reading that's up to `write_timeout` (then the connection ends); for one
/// that reads a trickle, much longer. With 1,000 such clients and 256 KiB
/// messages that would be 256 MB nobody counts. So a large delivery (over
/// `small_packet_limit`) reserves its size from the shared **write** budget
/// (`ConnectionConfig::write_budget`) for the duration of the write
/// (ADR-029). It's a separate pool from the inbound large-packet budget, so
/// slow subscribers can't get publishers refused. If the budget is full, the
/// QoS 0 delivery is discarded: the same rule as a full outbox.
async fn deliver<S>(
    framed: &mut Framed<S, MqttCodec>,
    delivery: Delivery,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let size = delivery.message.size();
    let _writing = if size > framed.codec().small_packet_limit()
        && let Some(budget) = &config.write_budget
    {
        let Some(permit) = budget.try_reserve(size) else {
            debug!(size, "write budget full: delivery discarded");
            return Ok(());
        };
        Some(permit) // released when this function returns, after the write
    } else {
        None
    };
    match send(framed, session::publish_for(delivery), config).await {
        Ok(()) => Ok(()),
        Err(Closed::Write(WriteError::TooLargeForPeer { size, max })) => {
            debug!(
                size,
                max, "delivery larger than the client accepts: discarded"
            );
            Ok(())
        }
        Err(closed) => Err(closed),
    }
}

/// The router has stopped (broker shutting down): DISCONNECT `0x8B`.
async fn router_gone<S>(framed: &mut Framed<S, MqttCodec>, config: &ConnectionConfig) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    debug!("router gone");
    disconnect(framed, ReasonCode::ServerShuttingDown, config).await
}

/// After a big packet, give its memory back: swap the read buffer for a
/// fresh small one (copying the few bytes of the next packet already read, if
/// any), so an idle client holds 4 KiB instead of 256 KiB.
///
/// Checking `capacity()` is not enough: after `split_to` the buffer *looks*
/// small but still shares the big allocation and reclaims it on the next
/// read (see `MqttCodec::large_packet_decoded`).
fn shrink_read_buffer<S>(framed: &mut Framed<S, MqttCodec>) {
    let large_packet = framed.codec().large_packet_decoded();
    let buffer = framed.read_buffer_mut();
    if (large_packet || buffer.capacity() > SHRINK_ABOVE) && buffer.len() <= READ_BUFFER_INITIAL {
        let mut fresh = BytesMut::with_capacity(READ_BUFFER_INITIAL);
        fresh.extend_from_slice(buffer); // at most 4 KiB: cheap
        *buffer = fresh;
        framed.codec_mut().clear_large_packet_decoded(); // only once really swapped
    }
}

/// The same for the write buffer after a big reply (e.g. a long SUBACK):
/// `Framed` never shrinks it, and after a write it still shares the big
/// allocation (`advance` only moves its start forward).
fn shrink_write_buffer<S>(framed: &mut Framed<S, MqttCodec>) {
    let large_packet = framed.codec().large_packet_encoded();
    let buffer = framed.write_buffer_mut();
    if (large_packet || buffer.capacity() > SHRINK_ABOVE) && buffer.is_empty() {
        *buffer = BytesMut::with_capacity(WRITE_BUFFER_INITIAL);
        framed.codec_mut().clear_large_packet_encoded();
    }
}

/// Sends DISCONNECT with `reason`, then closes gracefully.
async fn disconnect<S>(
    framed: &mut Framed<S, MqttCodec>,
    reason: ReasonCode,
    config: &ConnectionConfig,
) -> Closed
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let packet = Packet::Disconnect(Disconnect::new(reason));
    match send(framed, packet, config).await {
        Ok(()) => {
            close_gracefully(framed).await;
            Closed::ServerDisconnect(reason)
        }
        Err(closed) => closed,
    }
}

/// Lets our last packet reach the client before the socket goes away.
///
/// 1. `shutdown()` sends FIN: "no more data from us", after what we wrote.
/// 2. Read and discard whatever the client still sends, until it closes too,
///    for at most [`DRAIN_TIME`] / [`DRAIN_BYTES`].
///
/// Dropping a socket that still has unread input makes the kernel answer with
/// a TCP reset (RST), and an RST can discard our DISCONNECT on the client side
/// before the client application reads it.
async fn close_gracefully<S>(framed: &mut Framed<S, MqttCodec>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = framed.get_mut();
    let drain = async {
        if stream.shutdown().await.is_err() {
            return;
        }
        let mut scratch = [0u8; 1024];
        let mut drained = 0;
        while drained < DRAIN_BYTES {
            match stream.read(&mut scratch).await {
                Ok(0) | Err(_) => return, // client closed (or reset): done
                Ok(n) => drained += n,
            }
        }
    };
    // Whatever happens, stop after DRAIN_TIME; the drop then closes the socket.
    let _ = tokio::time::timeout(DRAIN_TIME, drain).await;
}

/// Maps a decode error's reason code to one DISCONNECT may carry.
/// Only "Unsupported Protocol Version" (from a second, MQTT 3 CONNECT) isn't
/// allowed in DISCONNECT; a second CONNECT is a protocol error anyway.
fn disconnect_reason(code: ReasonCode) -> ReasonCode {
    match code {
        ReasonCode::UnsupportedProtocolVersion => ReasonCode::ProtocolError,
        other => other,
    }
}

/// Writes one packet, giving up after `write_timeout`.
async fn send<S>(
    framed: &mut Framed<S, MqttCodec>,
    packet: Packet,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // `SinkExt::send` encodes into the write buffer *and* flushes it to the
    // socket. If the client stops reading, the socket fills up and the flush
    // waits; the timeout bounds that wait. A packet over the client's Maximum
    // Packet Size is refused by the codec (not sent) and ends the connection:
    // we send no optional properties (Reason String, User Property) that
    // could be left out to make it fit (ADR-020).
    match tokio::time::timeout(config.write_timeout, framed.send(packet)).await {
        Ok(Ok(())) => {
            shrink_write_buffer(framed); // the buffer is empty after a flush
            Ok(())
        }
        Ok(Err(err)) => {
            debug!(%err, "send failed");
            Err(Closed::Write(err))
        }
        Err(_elapsed) => Err(Closed::WriteTimeout),
    }
}

/// Shortens a client-controlled string for a log field: at most
/// [`LOG_FIELD_MAX_CHARS`] characters, then "…". (`Cow` = "borrowed if
/// unchanged, owned if we had to build a new string": no copy in the common
/// case.) The logger itself escapes newlines and control characters.
fn for_log(text: &str) -> Cow<'_, str> {
    match text.char_indices().nth(LOG_FIELD_MAX_CHARS) {
        None => Cow::Borrowed(text),
        Some((cut, _)) => Cow::Owned(format!("{}…", &text[..cut])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_alive_negotiation() {
        assert_eq!(negotiate_keep_alive(60, None), (60, None));
        assert_eq!(negotiate_keep_alive(0, None), (0, None));
        assert_eq!(negotiate_keep_alive(60, Some(120)), (60, None));
        assert_eq!(negotiate_keep_alive(300, Some(120)), (120, Some(120)));
        assert_eq!(negotiate_keep_alive(0, Some(120)), (120, Some(120)));
    }

    #[test]
    fn disconnect_reasons_are_valid_for_disconnect() {
        assert_eq!(
            disconnect_reason(ReasonCode::UnsupportedProtocolVersion),
            ReasonCode::ProtocolError
        );
        assert_eq!(
            disconnect_reason(ReasonCode::PacketTooLarge),
            ReasonCode::PacketTooLarge
        );
    }

    /// Regression for the review's F1 "big" mode: after a large packet the
    /// read buffer must not keep, or later reclaim, that packet's allocation.
    #[tokio::test]
    async fn big_packet_memory_is_released_from_the_read_buffer() {
        let (mut client, server) = tokio::io::duplex(512 * 1024);
        let mut framed = Framed::new(server, MqttCodec::new(1 << 20));

        // A complete ~200 KB PUBLISH (size computed from its own header, not
        // by hand), plus the first byte of the next packet.
        let mut bytes = vec![0x30, 0xC5, 0x9A, 0x0C, 0x00, 0x01, b't', 0x00];
        let size = kestrel_codec::packet_size(&bytes).unwrap().unwrap();
        assert!(size > 200_000);
        bytes.resize(size, b'p');
        bytes.push(0xC0);
        client.write_all(&bytes).await.unwrap();

        let packet = framed.next().await.unwrap().unwrap();
        assert!(matches!(packet, Packet::Publish(_)));
        shrink_read_buffer(&mut framed);
        drop(packet); // the packet's `Bytes` no longer holds the allocation...

        // ...so without the fix this `reserve` would reclaim all ~200 KB.
        framed.read_buffer_mut().reserve(1);
        assert!(framed.read_buffer().capacity() <= SHRINK_ABOVE);

        // The next packet (its first byte is still in the pipe: the buffer was
        // grown to exactly the big packet's size) arrives intact.
        client.write_all(&[0x00]).await.unwrap();
        assert!(matches!(framed.next().await, Some(Ok(Packet::PingReq))));
        assert!(framed.read_buffer().capacity() <= SHRINK_ABOVE);
    }

    /// Regression for N2: a big reply must not leave its allocation in the
    /// write buffer (where the next write would reclaim it).
    #[tokio::test]
    async fn big_reply_memory_is_released_from_the_write_buffer() {
        use kestrel_codec::{PacketId, SubscribeAck};
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let mut framed = Framed::new(server, MqttCodec::new(1 << 20));
        *framed.write_buffer_mut() = BytesMut::with_capacity(WRITE_BUFFER_INITIAL);

        // A 50 KB SUBACK (50,000 reason codes), sent the normal way.
        let big = Packet::SubAck(SubscribeAck::new(
            PacketId::new(1).unwrap(),
            vec![ReasonCode::Success; 50_000],
        ));
        send(&mut framed, big, &ConnectionConfig::default())
            .await
            .unwrap();
        let mut received = vec![0u8; 50_008];
        client.read_exact(&mut received[..50_000]).await.unwrap();

        // Without the fix this `reserve` would reclaim ~50 KB.
        framed.write_buffer_mut().reserve(1);
        assert!(framed.write_buffer().capacity() <= SHRINK_ABOVE);
        assert!(
            !framed.codec().large_packet_encoded(),
            "flag cleared after the swap"
        );
    }

    #[test]
    fn small_buffers_are_left_alone() {
        let (_client, server) = tokio::io::duplex(64);
        let mut framed = Framed::new(server, MqttCodec::new(1 << 20));
        let before = framed.read_buffer().as_ptr();
        shrink_read_buffer(&mut framed);
        assert_eq!(
            framed.read_buffer().as_ptr(),
            before,
            "no reallocation per packet"
        );
    }

    fn will() -> kestrel_core::Will {
        let publish = kestrel_codec::Publish::new(
            kestrel_topic::TopicName::parse("status/c").unwrap(),
            bytes::Bytes::from_static(b"gone"),
        );
        kestrel_core::Will {
            message: session::message_from_publish(
                kestrel_topic::TopicName::parse("status/c").unwrap(),
                publish,
                &ClientId::from("c"),
            ),
            delay_secs: 0,
        }
    }

    #[test]
    fn will_is_published_unless_the_client_disconnects_normally() {
        // Deleted only by DISCONNECT 0x00 [MQTT-3.14.4-3].
        assert_eq!(
            will_on_close(&Closed::ClientDisconnect(ReasonCode::Success), Some(will())),
            None
        );
        // Kept for 0x04 (mosquitto_sub's Ctrl-C), any other client reason,
        // a lost connection, our own DISCONNECTs (including takeover 0x8E).
        let keep = [
            Closed::ClientDisconnect(ReasonCode::DisconnectWithWillMessage),
            Closed::ClientDisconnect(ReasonCode::UnspecifiedError),
            Closed::ConnectionLost,
            Closed::WriteTimeout,
            Closed::ServerDisconnect(ReasonCode::KeepAliveTimeout),
            Closed::ServerDisconnect(ReasonCode::ProtocolError),
            Closed::ServerDisconnect(ReasonCode::SessionTakenOver),
        ];
        for closed in keep {
            // One Will, cloned: two `will()` calls differ in `published_at`.
            let w = will();
            assert_eq!(
                will_on_close(&closed, Some(w.clone())),
                Some(w),
                "{closed:?}"
            );
        }
        assert_eq!(will_on_close(&Closed::ConnectionLost, None), None);
    }

    fn delivery(payload_len: usize) -> Delivery {
        let publish = kestrel_codec::Publish::new(
            kestrel_topic::TopicName::parse("a/b").unwrap(),
            bytes::Bytes::from(vec![b'x'; payload_len]),
        );
        Delivery {
            message: Arc::new(session::message_from_publish(
                kestrel_topic::TopicName::parse("a/b").unwrap(),
                publish,
                &ClientId::from("pub"),
            )),
            qos: kestrel_codec::QoS::AtMostOnce,
            retain: false,
            subscription_identifiers: vec![4],
        }
    }

    #[tokio::test]
    async fn delivery_is_sent_as_a_publish() {
        let (client, server) = tokio::io::duplex(4096);
        let mut server = Framed::new(server, MqttCodec::new(1 << 20));
        let mut client = Framed::new(client, MqttCodec::new(1 << 20));

        deliver(&mut server, delivery(5), &ConnectionConfig::default())
            .await
            .unwrap();
        let Some(Ok(Packet::Publish(p))) = client.next().await else {
            panic!("expected a PUBLISH");
        };
        assert_eq!(p.topic.unwrap().as_str(), "a/b");
        assert_eq!(&p.payload[..], b"xxxxx");
        assert_eq!(p.properties.subscription_identifiers, [4]);
    }

    /// [MQTT-3.1.2-25]: never send more than the client's Maximum Packet
    /// Size. A too-big delivery is discarded; the connection carries on.
    #[tokio::test]
    async fn too_big_delivery_is_discarded_not_fatal() {
        let (client, server) = tokio::io::duplex(4096);
        let mut server = Framed::new(server, MqttCodec::new(1 << 20));
        server.codec_mut().set_peer_max_packet_size(Some(64));
        let mut client = Framed::new(client, MqttCodec::new(1 << 20));
        let config = ConnectionConfig::default();

        // Too big for the client: skipped, Ok(()).
        deliver(&mut server, delivery(100), &config).await.unwrap();
        // The next, small one still goes out, and it's the first thing the
        // client receives (nothing of the big one leaked onto the wire).
        deliver(&mut server, delivery(3), &config).await.unwrap();
        let Some(Ok(Packet::Publish(p))) = client.next().await else {
            panic!("expected a PUBLISH");
        };
        assert_eq!(&p.payload[..], b"xxx");
    }

    #[test]
    fn log_fields_are_truncated_on_char_boundaries() {
        assert_eq!(for_log("short"), "short");
        let long = "é".repeat(100); // 2 bytes per char: cutting by bytes could split one
        let shown = for_log(&long);
        assert_eq!(shown.chars().count(), LOG_FIELD_MAX_CHARS + 1);
        assert!(shown.ends_with('…'));
    }
}
