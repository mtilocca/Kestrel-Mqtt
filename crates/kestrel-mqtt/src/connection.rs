//! The connection task: one per client, from TCP accept to close.
//!
//! ```text
//!   accept ─► wait for CONNECT ─► router.connect_session ─► CONNACK ─► re-send in-flight ─► loop (select!):
//!                 │                                   ├─ packet   → Session::handle → reply / ask the router
//!                 ├─ timeout / not CONNECT → close    ├─ outbox   → PUBLISH at its QoS (QoS 1/2: tracked until acked;
//!                 ├─ MQTT 3.x → 3.1.1 refusal         │             paused while the window is full)
//!                 └─ bad CONNECT → CONNACK (reason)   │             or DISCONNECT 0x8E (session taken over)
//!                                                     ├─ silence > 1.5 × keep-alive → DISCONNECT 0x8D
//!                                                     └─ DISCONNECT / EOF / error → close
//!                 then: router.disconnect_session(connection, Will if it must be published, QoS 1/2 state)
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
    ConnAck, ConnAckProperties, Connect, DecodeError, Disconnect, Packet, PacketType, QoS,
    ReasonCode,
};
use kestrel_core::{
    Action as AclAction, ClientId, ConnectError, ConnectionId, Delivery, DisconnectReason,
    Outbound, OutboxReceiver, RouterHandle, RouterStats, SessionRequest,
};
use secrecy::SecretSlice;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::codec::Framed;
use tracing::{debug, info};

use crate::auth::{AuthDecision, AuthRequest, PeerInfo};
use crate::budget::ReadBudget;
use crate::client_id;
use crate::codec::{MqttCodec, ReadError, WriteError};
use crate::config::ConnectionConfig;
use crate::session::{self, Action, Delivered, Session};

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
    /// The broker shut down before this client finished connecting (it is
    /// closed without a CONNACK; a connected client gets
    /// `ServerDisconnect(ServerShuttingDown)` instead).
    ServerShutdown,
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
    handle_connection_with_peer(stream, PeerInfo::default(), config, budget, router).await
}

/// [`handle_connection`] with what the broker knows about the peer: its
/// address, the identity from its client certificate (mTLS) and the
/// deadline for CONNECT, set at TCP accept so the TLS handshake counts
/// inside `connect_timeout` (ADR-063). The peer goes to the
/// [`Authenticator`](crate::Authenticator) with the CONNECT's credentials.
pub async fn handle_connection_with_peer<S>(
    stream: S,
    peer: PeerInfo,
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
        mut session,
        keep_alive,
        will,
        connection,
        mut outbox,
        resend,
    } = match establish(&mut framed, &config, &router, peer).await {
        Ok(established) => established,
        Err(closed) => return closed,
    };

    let link = RouterLink {
        router: &router,
        connection,
        principal: session.principal().clone(),
        denials: DenialLog::default(),
    };
    // A delivery taken from the outbox but not sent yet, because the
    // outbound QoS 1/2 window was full. It lives out here so that, whatever
    // ends the connection, it goes back to the router with the session state.
    let mut pending = None;
    // A resumed session first re-sends what was in flight (spec 4.4).
    let closed = match resend_in_flight(&mut framed, &mut session, resend, &config).await {
        Err(closed) => closed,
        Ok(()) => {
            run_session(
                &mut framed,
                &mut session,
                keep_alive,
                &config,
                &link,
                &mut outbox,
                &mut pending,
            )
            .await
        }
    };

    // Tell the router we're gone: the Will if it must be published, and the
    // QoS 1/2 state, which it keeps if the session outlives the connection.
    // Deliveries taken but not sent (the parked one, then whatever is still
    // in the outbox) go back too, so the session queue gets them first next
    // time; before, they were dropped with the outbox (audit finding C3).
    // If the router has stopped there's nobody left to tell: ignore the error.
    let mut state = session.into_state();
    state.unsent = unsent(pending, &mut outbox);
    let _ = router
        .disconnect_session(connection, will_on_close(&closed, will), state)
        .await;
    closed
}

/// The QoS 1/2 deliveries this connection took from the router but never
/// sent, oldest first: `parked`, then the rest of the outbox. QoS 0 ones
/// are simply dropped (at most once).
fn unsent(parked: Option<Delivery>, outbox: &mut OutboxReceiver) -> Vec<Delivery> {
    parked
        .into_iter()
        .chain(outbox.drain())
        .filter(|d| d.qos != QoS::AtMostOnce)
        .collect()
}

/// Whether the Will is handed to the router when the connection ends with
/// `closed` (spec 3.1.2.5): always, except after the client's DISCONNECT with
/// reason `0x00` Normal disconnection, which deletes it [MQTT-3.14.4-3].
/// DISCONNECT `0x04` "Disconnect with Will Message" (what `mosquitto_sub`
/// sends on Ctrl-C) and any other reason keep it. On a session takeover the
/// Will is handed over too; whether and when it is published then (Will Delay,
/// [MQTT-3.1.3-9] cancellation when the client is back) is the router's rule
/// (ADR-022), so it lives in one place.
fn will_on_close(closed: &Closed, will: Option<kestrel_core::Will>) -> Option<kestrel_core::Will> {
    match closed {
        // Broker shutdown (ADR-052): the client did nothing wrong, every
        // subscriber is being disconnected at the same moment, and sessions
        // live in memory until Phase 9, so a Will would reach nobody and
        // would wrongly signal a device failure. Not published.
        Closed::ClientDisconnect(ReasonCode::Success)
        | Closed::ServerDisconnect(ReasonCode::ServerShuttingDown)
        | Closed::ServerShutdown => None,
        _ => will,
    }
}

/// Waits until the broker shuts down, or forever without a shutdown token.
/// Cancel-safe (it only waits), so it can sit in a `select!`.
async fn shutdown_requested(config: &ConnectionConfig) {
    match &config.shutdown {
        Some(token) => token.cancelled().await,
        None => core::future::pending().await,
    }
}

/// What a successful CONNECT leaves us with.
struct Established {
    session: Session,
    keep_alive: u16,
    will: Option<kestrel_core::Will>,
    /// Our identity in the router's eyes.
    connection: ConnectionId,
    /// Deliveries from the router.
    outbox: OutboxReceiver,
    /// Packets to re-send first (a resumed session's QoS 1/2 in flight).
    resend: Vec<Packet>,
}

/// The router handle plus our identity in its eyes. Bundled because every
/// router call needs both.
struct RouterLink<'a> {
    router: &'a RouterHandle,
    connection: ConnectionId,
    /// Who this connection is, for the denial log.
    principal: kestrel_core::Principal,
    /// Rate limit for "not authorized" log lines.
    denials: DenialLog,
}

/// How often one connection may log a refused PUBLISH / SUBSCRIBE at INFO.
const DENIAL_LOG_EVERY: Duration = Duration::from_secs(10);

/// Logs refused PUBLISH / SUBSCRIBE (ADR-068): one INFO line per connection
/// per [`DENIAL_LOG_EVERY`], the rest at debug, so a client hammering a
/// forbidden topic can't flood the log. Principal and topic are escaped and
/// truncated ([`for_log`]); payloads are never logged.
///
/// A `Mutex` (uncontended: one task) rather than a `Cell`, because the
/// connection future holds `&RouterLink` across `.await`s and must be
/// `Send`, which needs the type to be `Sync`.
#[derive(Debug, Default)]
struct DenialLog {
    last_info: std::sync::Mutex<Option<Instant>>,
    suppressed: std::sync::atomic::AtomicU64,
}

impl DenialLog {
    fn log(&self, what: &'static str, principal: &kestrel_core::Principal, topic: &str) {
        use std::sync::atomic::Ordering;
        let now = Instant::now();
        let mut last = self
            .last_info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_none_or(|at| now.duration_since(at) >= DENIAL_LOG_EVERY) {
            *last = Some(now);
            let suppressed = self.suppressed.swap(0, Ordering::Relaxed);
            info!(?principal, topic = ?for_log(topic), suppressed,
                "{what} not authorized (more from this connection in the next 10 s at debug)");
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            debug!(?principal, topic = ?for_log(topic), "{what} not authorized");
        }
    }
}

/// CONNACK reason for a refused [`RouterHandle::connect_session`]: the
/// router stopped (shutting down), or the session belongs to another user
/// (ADR-059).
fn connect_refusal(err: ConnectError) -> ReasonCode {
    match err {
        ConnectError::RouterClosed => ReasonCode::ServerUnavailable,
        ConnectError::NotAuthorized => ReasonCode::NotAuthorized,
    }
}

/// CONNECT → (router) → CONNACK. Returns the session, keep-alive, Will and
/// the router link (outbox, packets to re-send).
///
/// The router is asked *before* CONNACK goes out, because CONNACK must say
/// whether a stored session was resumed (Session Present). Registering also
/// performs a takeover if another connection has this client id (`0x8E`).
///
/// The decoded `Connect` lives only inside this function: everything the
/// session needs is copied out, and the rest is dropped before the session
/// starts. A `Connect` can be far bigger in memory than on the wire (a 16 KiB
/// CONNECT of tiny User Properties decodes to ~190 KB), and its `Bytes`
/// fields would keep the whole receive buffer alive (ADR-020).
#[allow(
    clippy::too_many_lines,
    reason = "the CONNECT sequence reads top to bottom; splitting it hides the order"
)]
async fn establish<S>(
    framed: &mut Framed<S, MqttCodec>,
    config: &ConnectionConfig,
    router: &RouterHandle,
    peer: PeerInfo,
) -> Result<Established, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = peer
        .connect_deadline
        .unwrap_or_else(|| Instant::now() + config.connect_timeout);
    let connect = wait_for_connect(framed, config, deadline).await?;
    // [MQTT-3.1.2-24]: from now on, never send this client more than it accepts.
    framed
        .codec_mut()
        .set_peer_max_packet_size(connect.properties.maximum_packet_size);

    // A handshake slot (ADR-038), held until CONNACK is out. Taken only now
    // that a complete CONNECT arrived, so silent sockets can't hold slots.
    // `_slot` (not `_`): a binding starting with `_` still lives to the end
    // of the scope, while `let _ = ...` would drop the permit immediately.
    let _slot = if let Some(limit) = &config.handshakes {
        // The accept-time deadline, not a fresh `connect_timeout`: the whole
        // way to CONNACK (TLS, CONNECT, this wait, authentication) fits in it.
        let wait = deadline.saturating_duration_since(Instant::now());
        let Some(permit) = limit.acquire_within(wait).await else {
            debug!("no handshake slot in time");
            return Err(refuse(framed, ReasonCode::ServerBusy, config).await);
        };
        Some(permit)
    } else {
        None
    };

    if let Some(reason) = refusal_reason(&connect, config) {
        debug!(?reason, "CONNECT refused");
        return Err(refuse(framed, reason, config).await);
    }

    // An empty client id gets a fresh, random one (ADR-039). If the OS
    // can't provide randomness, refuse rather than hand out a guessable id.
    let assigned = if connect.client_id.is_empty() {
        let Some(id) = client_id::assign() else {
            debug!("no randomness for an assigned client id");
            return Err(refuse(framed, ReasonCode::ImplementationSpecificError, config).await);
        };
        Some(id)
    } else {
        None
    };
    let Accepted {
        mut connack,
        keep_alive,
        session_expiry,
    } = accept(&connect, config, assigned);
    // `ClientId` is an `Arc<str>`: one allocation, shared by the session, the
    // router and the Will without copying the string again.
    let client_id: ClientId = connack
        .properties
        .assigned_client_identifier
        .as_deref()
        .unwrap_or(&connect.client_id)
        .into();
    // A freshly assigned id never resumes anything: no session can exist for
    // an id nobody has seen yet, and treating it as Clean Start makes sure a
    // session planted under it (by guessing) can't be inherited (C1).
    let clean_start =
        connect.clean_start || connack.properties.assigned_client_identifier.is_some();
    let requested_expiry = connect.properties.session_expiry_interval.unwrap_or(0);
    let client_receive_maximum = connect.properties.receive_maximum;

    // Authentication (ADR-064): who is this? The password is copied into a
    // `SecretSlice` (wiped on drop, never printed). Bounded by
    // `connect_timeout`: a password check queued behind many others must not
    // hold this handshake slot forever.
    let request = AuthRequest {
        username: connect.username.clone(),
        password: connect
            .password
            .as_ref()
            .map(|p| SecretSlice::from(p.expose().to_vec())),
        client_id: client_id.clone(),
        peer,
    };
    let decision =
        tokio::time::timeout_at(deadline, config.authenticator.authenticate(request)).await;
    let principal = match decision {
        Ok(AuthDecision::Allow(principal)) => principal,
        Ok(AuthDecision::Refuse(reason)) => {
            debug!(?reason, "authentication refused");
            return Err(refuse(framed, reason, config).await);
        }
        Err(_elapsed) => {
            debug!("authentication took too long");
            return Err(refuse(framed, ReasonCode::ServerBusy, config).await);
        }
    };
    // A Will is a PUBLISH the broker makes later on the client's behalf.
    // Refuse it now if its topic isn't allowed, rather than accept a Will
    // that will be dropped silently (the router checks again when it is
    // published, against the session's owner: rules may change meanwhile).
    if let Some(will) = &connect.will
        && !config
            .authorizer
            .authorize(&principal, AclAction::Publish, will.topic.as_str())
    {
        debug!("Will topic not authorised");
        return Err(refuse(framed, ReasonCode::NotAuthorized, config).await);
    }
    // `*connect` moves the struct out of its `Box`; the pattern keeps only the
    // Will, and every other field is dropped at the end of this statement.
    let Connect { will, .. } = *connect;
    // Spec 3.1.3.2.2: the Will goes out when its delay ends *or* when the
    // session ends, whichever is first: min(Will Delay, granted Session
    // Expiry). With Session Expiry 0 the session ends with the connection,
    // so the Will goes out at once.
    let mut will = will.map(|will| {
        let mut will = session::will_from_connect(will, &client_id);
        will.delay_secs = will.delay_secs.min(session_expiry);
        will
    });

    let connection = ConnectionId::new();
    let request = SessionRequest {
        clean_start,
        expiry_secs: session_expiry,
        // Who owns the session (ADR-059): the router refuses a client id
        // whose session belongs to another user.
        principal: principal.clone(),
    };
    let connected = match router
        .connect_session(client_id.clone(), connection, request)
        .await
    {
        Ok(connected) => connected,
        Err(err) => return Err(refuse(framed, connect_refusal(err), config).await),
    };
    connack.session_present = connected.session_present;
    // The router has the last word on the session expiry (e.g. 0 past its
    // cap on persistent sessions): CONNACK, the session and the Will delay
    // all use what it actually granted.
    let session_expiry = connected.granted_expiry_secs;
    connack.properties.session_expiry_interval = announced_expiry(requested_expiry, session_expiry);
    if let Some(will) = &mut will {
        will.delay_secs = will.delay_secs.min(session_expiry);
    }
    let mut session = Session::new(config, client_id.clone())
        .with_client_receive_maximum(config, client_receive_maximum)
        .with_session_expiry(session_expiry)
        .with_principal(principal.clone());
    let resend = session.resume(connected.resumed, Instant::now());

    if let Err(closed) = send(framed, Packet::ConnAck(Box::new(connack)), config).await {
        // The router already counts us as connected: give everything back.
        let mut outbox = connected.outbox;
        let mut state = session.into_state();
        state.unsent = unsent(None, &mut outbox);
        let _ = router
            .disconnect_session(connection, will_on_close(&closed, will), state)
            .await;
        return Err(closed);
    }

    // Connected (logged only now that CONNACK really went out). Fill in the
    // `client_id` field of the span the broker created for this connection,
    // so every later log line carries it (truncated: the client chose it).
    // `debug` (quoted, escaped): a client id may contain a newline (M2).
    tracing::Span::current().record("client_id", tracing::field::debug(for_log(&client_id)));
    info!(
        principal = ?principal,
        keep_alive,
        clean_start,
        session_expiry,
        session_present = connected.session_present,
        "client connected"
    );
    // From now on the full packet size applies (large ones use the budget).
    framed
        .codec_mut()
        .set_max_packet_size(config.max_packet_size.get());
    Ok(Established {
        session,
        keep_alive,
        will,
        connection,
        outbox: connected.outbox,
        resend,
    })
}

/// Re-sends a resumed session's in-flight packets (spec 4.4), in order. A
/// PUBLISH now over the client's Maximum Packet Size (it may have changed)
/// is dropped, as for a new delivery [MQTT-3.1.2-25].
/// A resumed session may hold more in flight than the client's (new, lower)
/// Receive Maximum allows: those re-sends wait in the session and go out here
/// as acknowledgements make room (spec 4.9, Phase 4 audit §5).
async fn send_deferred<S>(
    framed: &mut Framed<S, MqttCodec>,
    session: &mut Session,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let packets: Vec<Packet> = std::iter::from_fn(|| session.next_deferred_resend()).collect();
    if packets.is_empty() {
        return Ok(());
    }
    resend_in_flight(framed, session, packets, config).await
}

async fn resend_in_flight<S>(
    framed: &mut Framed<S, MqttCodec>,
    session: &mut Session,
    packets: Vec<Packet>,
    config: &ConnectionConfig,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for packet in packets {
        let packet_id = match &packet {
            Packet::Publish(publish) => publish.packet_id,
            _ => None,
        };
        match send(framed, packet, config).await {
            Ok(()) => {}
            Err(Closed::Write(WriteError::TooLargeForPeer { .. })) => {
                if let Some(id) = packet_id {
                    session.forget(id);
                }
            }
            Err(closed) => return Err(closed),
        }
    }
    Ok(())
}

/// Waits for the first packet, which must be a valid CONNECT.
async fn wait_for_connect<S>(
    framed: &mut Framed<S, MqttCodec>,
    config: &ConnectionConfig,
    deadline: Instant,
) -> Result<Box<Connect>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // `timeout` wraps the future `framed.next()`. If the deadline passes
    // first, the inner future is dropped (cancelled) and we get `Err(Elapsed)`.
    // Raced against shutdown: an unauthenticated socket must not keep a
    // shutting-down broker waiting for its connect timeout (ADR-052).
    let next = tokio::select! {
        next = tokio::time::timeout_at(deadline, framed.next()) => next,
        () = shutdown_requested(config) => return Err(Closed::ServerShutdown),
    };
    let first = match next {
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
            debug!(error = ?for_log(&error.to_string()), "invalid first packet");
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
    debug!(error = ?for_log(&error.to_string()), "invalid CONNECT");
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

/// The success CONNACK (Session Present still to be filled in from the
/// router) and what was negotiated.
struct Accepted {
    connack: ConnAck,
    /// Effective keep-alive in seconds (0 = off).
    keep_alive: u16,
    /// Granted Session Expiry Interval in seconds (0 = ends with the
    /// connection).
    session_expiry: u32,
}

/// Builds the success CONNACK and decides keep-alive and session expiry.
fn accept(connect: &Connect, config: &ConnectionConfig, assigned: Option<String>) -> Accepted {
    let (keep_alive, server_keep_alive) = negotiate_keep_alive(
        connect.keep_alive,
        &KeepAliveRules {
            min: config.min_keep_alive,
            max: config.max_keep_alive.map(NonZeroU16::get),
            allow_zero: config.allow_zero_keep_alive,
        },
    );

    // An empty client id gets one assigned [MQTT-3.1.3-6] (`assigned`,
    // drawn by the caller), also with Clean Start 0: the client learns the
    // id from CONNACK and can resume that session later (ADR-035, ADR-039).
    let assigned_client_identifier = assigned;

    // Session Expiry (spec 3.1.2.11.2): absent = 0. We grant at most our
    // maximum, and say so in CONNACK whenever we grant something different
    // from what was asked (spec 3.2.2.3.2), so the client knows the real value.
    let requested = connect.properties.session_expiry_interval.unwrap_or(0);
    let session_expiry = requested.min(config.max_session_expiry_secs);
    let announced = announced_expiry(requested, session_expiry);

    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.properties = ConnAckProperties {
        receive_maximum: Some(config.receive_maximum.get()),
        maximum_packet_size: Some(config.max_packet_size.get()),
        // Honest about what the broker does (ADR-018, ADR-026, ADR-037).
        // Absent properties keep their spec defaults, all "supported": Retain
        // Available, Wildcard / Shared Subscription Available, Subscription
        // Identifiers Available; Maximum QoS absent = 2.
        topic_alias_maximum: (config.topic_alias_maximum > 0).then_some(config.topic_alias_maximum),
        session_expiry_interval: announced,
        assigned_client_identifier,
        server_keep_alive,
        ..ConnAckProperties::default()
    };
    Accepted {
        connack,
        keep_alive,
        session_expiry,
    }
}

/// The Session Expiry Interval to announce in CONNACK: the granted value
/// whenever it differs from what the client asked for (spec 3.2.2.3.2), so
/// the client learns the real one; nothing when they agree.
fn announced_expiry(requested: u32, granted: u32) -> Option<u32> {
    (granted != requested).then_some(granted)
}

/// The broker's keep-alive policy (see `ConnectionConfig`).
struct KeepAliveRules {
    min: u16,
    max: Option<u16>,
    allow_zero: bool,
}

/// Returns `(effective keep-alive, Server Keep Alive property to send)`.
///
/// Instead of refusing a client whose keep-alive we don't like, we tell it
/// the value to use with Server Keep Alive (spec 3.2.2.3.14; the client must
/// then use it):
/// * above the maximum, or 0 (= never time out) while a maximum is set → the
///   maximum;
/// * 0 when zero isn't allowed (and there's no maximum) → the minimum, or
///   60 s if there's none;
/// * below the minimum (but not 0) → the minimum.
fn negotiate_keep_alive(requested: u16, rules: &KeepAliveRules) -> (u16, Option<u16>) {
    let mut keep_alive = requested;
    if keep_alive == 0 {
        if let Some(max) = rules.max {
            keep_alive = max;
        } else if !rules.allow_zero {
            keep_alive = if rules.min > 0 { rules.min } else { 60 };
        }
    } else {
        keep_alive = keep_alive.max(rules.min);
        if let Some(max) = rules.max {
            keep_alive = keep_alive.min(max);
        }
    }
    (keep_alive, (keep_alive != requested).then_some(keep_alive))
}

/// What woke the connection loop up.
enum Event {
    /// A packet (or read error / EOF) from the client.
    Packet(Option<Result<Packet, ReadError>>),
    /// Something from the router (or `None`: the router is gone).
    Outbound(Option<Outbound>),
    /// Time to try a delivery parked for lack of in-flight bytes again.
    RetryParked,
}

/// The next thing from the router. While a delivery is parked only the
/// control lane (disconnect orders) is read, so the deliveries wait in the
/// outbox (flow control) but a takeover is still seen at once (C5). Cancel
/// safe: both receives are channel receives.
async fn next_outbound(outbox: &mut OutboxReceiver, parked: bool) -> Option<Outbound> {
    if parked {
        outbox.recv_control().await.map(Outbound::Disconnect)
    } else {
        outbox.recv().await
    }
}

/// The connected phase: read packets, answer them, deliver what the router
/// sends, watch the timers.
///
/// **Flow control (ADR-036).** While the outbound QoS 1/2 window is full, a
/// QoS 1/2 delivery taken from the outbox is parked in `pending` and the
/// outbox isn't read again until an acknowledgement frees a slot. The router
/// then sees this connection's outbox fill up (its back-pressure signal). A
/// client that stops acknowledging altogether is disconnected after
/// `inflight_stall_timeout` (0x97); the session keeps its messages.
async fn run_session<S>(
    framed: &mut Framed<S, MqttCodec>,
    session: &mut Session,
    keep_alive: u16,
    config: &ConnectionConfig,
    link: &RouterLink<'_>,
    outbox: &mut OutboxReceiver,
    pending: &mut Option<Delivery>,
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
    let mut stall = Stall::new(session.outbound_in_flight());
    // When to retry a delivery parked for lack of in-flight *bytes* while the
    // window is empty (no acknowledgement will come to wake it up).
    let mut park_retry = None;

    loop {
        if let Err(closed) = send_deferred(framed, session, config).await {
            return closed;
        }
        let in_flight = session.outbound_in_flight();
        let stall_deadline = stall.deadline(in_flight, config.inflight_stall_timeout);
        let retry_deadline = park_retry.filter(|_| pending.is_some() && in_flight == 0);
        let large_check = next_large_check(framed, config);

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
        // An `if` guard disables a branch: the keep-alive one when keep-alive
        // is off, the outbox one while a delivery is parked (flow control),
        // the stall one while nothing is in flight. While a delivery is
        // parked, the outbox's *control* lane is still watched, so a takeover
        // or a router disconnect is acted on at once (audit finding C5).
        let event = tokio::select! {
            next = framed.next() => Event::Packet(next),
            outbound = next_outbound(outbox, pending.is_some()) => Event::Outbound(outbound),
            () = tokio::time::sleep_until(retry_deadline.unwrap_or(large_check)), if retry_deadline.is_some() => {
                Event::RetryParked
            }
            () = tokio::time::sleep_until(stall_deadline.unwrap_or(large_check)), if stall_deadline.is_some() => {
                debug!(in_flight = session.outbound_in_flight(), "client stopped acknowledging");
                return disconnect(framed, ReasonCode::QuotaExceeded, config).await;
            }
            // Broker shutting down (ADR-052): DISCONNECT 0x8B, then return.
            () = shutdown_requested(config) => return disconnect(framed, ReasonCode::ServerShuttingDown, config).await,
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
            Event::RetryParked => {
                let stats = link.router.stats();
                if let Err(closed) =
                    unpark(framed, session, pending, &mut park_retry, config, stats).await
                {
                    return closed;
                }
                continue;
            }
            Event::Outbound(outbound) => {
                match handle_outbound(framed, session, outbound, config, link.router.stats()).await
                {
                    Err(closed) => return closed,
                    // Window full, or no in-flight bytes for it now: park it;
                    // the outbox branch pauses until it goes out (flow
                    // control, see above).
                    Ok(again) => park(pending, &mut park_retry, again),
                }
                continue;
            }
            Event::Packet(next) => next,
        };

        let packet = match received(framed, next, config).await {
            Ok(packet) => packet,
            Err(closed) => return closed,
        };
        if let Some(limit) = idle_limit {
            idle_deadline = Some(Instant::now() + limit); // a packet arrived
        }
        shrink_read_buffer(framed);

        // A large PUBLISH keeps its share of the large-packet budget until
        // the router has taken the message; anything else gives it back now
        // (ADR-029).
        let held = framed.codec_mut().take_completed_reservation();
        let in_flight_before = session.outbound_in_flight();
        let action = handle_packet(session, packet, link);
        let held = if matches!(action, Action::Publish { .. }) {
            held
        } else {
            drop(held);
            None
        };
        if let Err(closed) = act(framed, action, link, config, held).await {
            return closed;
        }

        // An acknowledgement freed a slot: that's progress, and a parked
        // delivery can go out now.
        if session.outbound_in_flight() < in_flight_before {
            stall.progress();
        }
        if pending.is_some()
            && session.outbound_has_room()
            && let Err(closed) = unpark(
                framed,
                session,
                pending,
                &mut park_retry,
                config,
                link.router.stats(),
            )
            .await
        {
            return closed;
        }
    }
}

/// `Session::handle`, plus the denial log for a PUBLISH the ACL refused.
fn handle_packet(session: &mut Session, packet: Packet, link: &RouterLink<'_>) -> Action {
    let action = session.handle(packet);
    if let Some(topic) = session.take_denied_publish() {
        link.denials.log("PUBLISH", &link.principal, topic.as_str());
    }
    action
}

/// What `framed.next()` gave: a packet, or how the connection ends.
async fn received<S>(
    framed: &mut Framed<S, MqttCodec>,
    next: Option<Result<Packet, ReadError>>,
    config: &ConnectionConfig,
) -> Result<Packet, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match next {
        None => Err(Closed::ConnectionLost),
        Some(Ok(packet)) => Ok(packet),
        Some(Err(ReadError::Decode { error, .. })) => {
            debug!(error = ?for_log(&error.to_string()), "invalid packet");
            Err(disconnect(framed, disconnect_reason(error.reason_code()), config).await)
        }
        Some(Err(ReadError::BudgetExhausted { size })) => {
            debug!(size, "large-packet buffer budget exhausted");
            Err(disconnect(framed, ReasonCode::QuotaExceeded, config).await)
        }
        Some(Err(err @ ReadError::Io(_))) => Err(Closed::Read(err)),
    }
}

/// Tries the parked delivery again; parks it again if there's still no
/// room in the in-flight byte limits.
async fn unpark<S>(
    framed: &mut Framed<S, MqttCodec>,
    session: &mut Session,
    pending: &mut Option<Delivery>,
    retry: &mut Option<Instant>,
    config: &ConnectionConfig,
    stats: &RouterStats,
) -> Result<(), Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    *retry = None;
    if let Some(delivery) = pending.take() {
        let again = deliver(framed, session, delivery, config, stats).await?;
        park(pending, retry, again);
    }
    Ok(())
}

/// When to check the large-packet deadline next: its real deadline if a
/// large packet is arriving, otherwise one period from now (one may start
/// while we wait, so it's noticed within 2 × `large_packet_timeout`).
fn next_large_check<S>(framed: &Framed<S, MqttCodec>, config: &ConnectionConfig) -> Instant {
    framed.codec().large_packet_started().map_or_else(
        || Instant::now() + config.large_packet_timeout,
        |started| started + config.large_packet_timeout,
    )
}

/// Watches the outbound window for progress: the last time an
/// acknowledgement freed a slot, or the window went from empty to non-empty.
/// Checked whenever something is in flight, parked delivery or not (audit
/// finding C8: before, a client could keep a message unacknowledged forever).
struct Stall {
    last_progress: Instant,
    was_in_flight: usize,
}

impl Stall {
    fn new(in_flight: usize) -> Self {
        Self {
            last_progress: Instant::now(),
            was_in_flight: in_flight,
        }
    }

    /// When the client counts as stalled, given what is in flight now.
    fn deadline(&mut self, in_flight: usize, timeout: Duration) -> Option<Instant> {
        if self.was_in_flight == 0 && in_flight > 0 {
            self.progress();
        }
        self.was_in_flight = in_flight;
        (in_flight > 0).then(|| self.last_progress + timeout)
    }

    fn progress(&mut self) {
        self.last_progress = Instant::now();
    }
}

/// How soon a delivery parked for lack of in-flight bytes, with nothing in
/// flight, is tried again.
const PARK_RETRY: Duration = Duration::from_millis(50);

/// Parks `again` (a delivery that found no in-flight bytes), with a retry
/// time in case nothing is in flight to wake it up.
fn park(pending: &mut Option<Delivery>, retry: &mut Option<Instant>, again: Option<Delivery>) {
    if let Some(delivery) = again {
        *pending = Some(delivery);
        *retry = Some(Instant::now() + PARK_RETRY);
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
        } => {
            // Kept for the denial log (the requests move to the router).
            let filters: Vec<_> = requests.iter().map(|r| r.filter.clone()).collect();
            match link.router.subscribe(link.connection, requests).await {
                // SUBACK goes out now. Retained messages the router queued for
                // these subscriptions wait in the outbox until the loop next reads
                // it, so the client sees SUBACK first.
                Ok(outcomes) => {
                    for (filter, outcome) in filters.iter().zip(&outcomes) {
                        if *outcome == kestrel_core::SubscribeOutcome::NotAuthorized {
                            link.denials
                                .log("SUBSCRIBE", &link.principal, filter.as_str());
                        }
                    }
                    let suback = session::suback(packet_id, &refused, &outcomes);
                    reply(framed, suback, config).await
                }
                Err(_closed) => Err(router_gone(framed, config).await),
            }
        }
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
            // `publish_from`: the router drops it if this connection was
            // taken over meanwhile (audit finding C5).
            let queued = link.router.publish_from(link.connection, message).await;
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
    session: &mut Session,
    outbound: Option<Outbound>,
    config: &ConnectionConfig,
    stats: &RouterStats,
) -> Result<Option<Delivery>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match outbound {
        Some(Outbound::Deliver(delivery)) => {
            deliver(framed, session, delivery, config, stats).await
        }
        Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver)) => {
            debug!("session taken over by a new connection");
            Err(disconnect(framed, ReasonCode::SessionTakenOver, config).await)
        }
        // A slow QoS 1/2 subscriber whose session queue is full (ADR-032).
        Some(Outbound::Disconnect(DisconnectReason::QuotaExceeded)) => {
            debug!("router: session queue full, slow client disconnected");
            Err(disconnect(framed, ReasonCode::QuotaExceeded, config).await)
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

/// Sends one delivery as a PUBLISH (QoS 1/2: tracked in the session's
/// in-flight window until acknowledged).
///
/// * Expired while queued (Message Expiry Interval): not sent.
/// * Bigger than the client's Maximum Packet Size: not sent
///   [MQTT-3.1.2-25]; the spec lets the server discard it as if it had been
///   sent, so the connection carries on (unlike a too-big *reply*, which
///   ends it), and a QoS 1/2 one stops being tracked.
///
/// **Memory while writing.** Once taken from the outbox, a delivery is no
/// longer counted there, but its encoded PUBLISH sits in this connection's
/// write buffer until the client has read it. With 1,000 slow clients and
/// 256 KiB messages that would be 256 MB nobody counts. So a large delivery
/// (over `small_packet_limit`) reserves its size from the shared **write**
/// budget (`ConnectionConfig::write_budget`) for the duration of the write
/// (ADR-029), and must be read within `slow_client_timeout`, shorter than the
/// normal write timeout, so a stuck client gives its share back sooner
/// (Phase 3 N1, ADR-038). When the budget is full, a QoS 0 delivery is
/// discarded (the same rule as a full outbox); a QoS 1/2 one waits up to
/// `slow_client_timeout` for room, and if there is none, the connection ends
/// with 0x97 (the message stays in the session and is re-sent later).
///
/// `Ok(Some(delivery))`: a QoS 1/2 delivery over the in-flight byte limits
/// (ADR-041), not started: the caller parks it.
async fn deliver<S>(
    framed: &mut Framed<S, MqttCodec>,
    session: &mut Session,
    delivery: Delivery,
    config: &ConnectionConfig,
    stats: &RouterStats,
) -> Result<Option<Delivery>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Every delivery dropped here, after the router handed it over, is
    // counted in the router's stats too (Phase 3 known item N5).
    let (packet, packet_id) = match session.deliver(&delivery, Instant::now()) {
        Delivered::Send(packet, packet_id) => (packet, packet_id),
        Delivered::Expired => {
            stats.count_discarded_write();
            debug!("delivery expired while queued: dropped");
            return Ok(None);
        }
        Delivered::NoRoom => return Ok(Some(delivery)),
    };
    let size = delivery.message.size();
    let small_limit = usize::try_from(config.small_packet_limit.get()).unwrap_or(usize::MAX);
    let large = size > small_limit;
    let _writing = match (large, &config.write_budget, packet_id) {
        (true, Some(budget), None) => {
            let Some(permit) = budget.try_reserve(size) else {
                stats.count_discarded_write();
                debug!(size, "write budget full: QoS 0 delivery discarded");
                return Ok(None);
            };
            Some(permit) // released when this function returns, after the write
        }
        (true, Some(budget), Some(_)) => {
            let Some(permit) = budget
                .reserve_within(size, config.slow_client_timeout)
                .await
            else {
                debug!(
                    size,
                    "write budget full: QoS 1/2 delivery deferred to the session"
                );
                return Err(disconnect(framed, ReasonCode::QuotaExceeded, config).await);
            };
            Some(permit)
        }
        _ => None,
    };
    let timeout = if large {
        config.slow_client_timeout
    } else {
        config.write_timeout
    };
    match send_within(framed, packet, timeout).await {
        Ok(()) => Ok(None),
        Err(Closed::Write(WriteError::TooLargeForPeer { size, max })) => {
            stats.count_discarded_write();
            debug!(
                size,
                max, "delivery larger than the client accepts: discarded"
            );
            if let Some(id) = packet_id {
                session.forget(id);
            }
            Ok(None)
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
    // With a short Reason String: some clients (Paho Python 2.1) ignore the
    // reason *code* of a DISCONNECT and report "normal disconnection" for a
    // takeover or a shutdown; the text survives. If the client's Maximum
    // Packet Size is too small for it, send the bare form instead.
    let mut with_text = Disconnect::new(reason);
    with_text.properties.reason_string = Some(reason_text(reason).to_owned());
    let sent = match send(framed, Packet::Disconnect(with_text), config).await {
        Err(Closed::Write(WriteError::TooLargeForPeer { .. })) => {
            send(framed, Packet::Disconnect(Disconnect::new(reason)), config).await
        }
        other => other,
    };
    match sent {
        Ok(()) => {
            close_gracefully(framed).await;
            Closed::ServerDisconnect(reason)
        }
        Err(closed) => closed,
    }
}

/// The Reason String for a server DISCONNECT: a few words, for humans.
fn reason_text(reason: ReasonCode) -> &'static str {
    match reason {
        ReasonCode::ServerShuttingDown => "server shutting down",
        ReasonCode::SessionTakenOver => "session taken over by another connection",
        ReasonCode::KeepAliveTimeout => "keep alive timeout",
        ReasonCode::QuotaExceeded => "quota exceeded",
        ReasonCode::PacketTooLarge => "packet too large",
        ReasonCode::ProtocolError => "protocol error",
        ReasonCode::MalformedPacket => "malformed packet",
        ReasonCode::TopicNameInvalid => "topic name invalid",
        ReasonCode::TopicAliasInvalid => "topic alias invalid",
        ReasonCode::ReceiveMaximumExceeded => "receive maximum exceeded",
        ReasonCode::PayloadFormatInvalid => "payload format invalid",
        ReasonCode::NotAuthorized => "not authorized",
        _ => "disconnected by the server",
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
    send_within(framed, packet, config.write_timeout).await
}

/// Writes one packet, giving up after `timeout`.
async fn send_within<S>(
    framed: &mut Framed<S, MqttCodec>,
    packet: Packet,
    timeout: Duration,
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
    match tokio::time::timeout(timeout, framed.send(packet)).await {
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
/// case.)
///
/// **Log it with `?` (Debug), never `%` (Display)** (M2): Debug quotes the
/// text and escapes newlines and control characters, so a client id like
/// `"x\nINFO fake line"` can't forge a log line. The text formatter writes
/// `%` fields as they are.
#[must_use]
pub fn for_log(text: &str) -> Cow<'_, str> {
    match text.char_indices().nth(LOG_FIELD_MAX_CHARS) {
        None => Cow::Borrowed(text),
        Some((cut, _)) => Cow::Owned(format!("{}…", &text[..cut])),
    }
}

#[cfg(test)]
mod tests {
    /// Router counters for tests that call `deliver` directly. Leaked:
    /// `RouterStats` has no public constructor, and a test-only router per
    /// call would outlive the statement anyway.
    fn test_stats() -> &'static kestrel_core::RouterStats {
        let (router, _task) = kestrel_core::spawn_router(kestrel_core::RouterConfig::default());
        let router: &'static kestrel_core::RouterHandle = Box::leak(Box::new(router));
        router.stats()
    }

    use super::*;

    #[test]
    fn keep_alive_negotiation() {
        let rules = |min, max, allow_zero| KeepAliveRules {
            min,
            max,
            allow_zero,
        };
        let open = rules(0, None, true);
        assert_eq!(negotiate_keep_alive(60, &open), (60, None));
        assert_eq!(negotiate_keep_alive(0, &open), (0, None));
        let capped = rules(0, Some(120), true);
        assert_eq!(negotiate_keep_alive(60, &capped), (60, None));
        assert_eq!(negotiate_keep_alive(300, &capped), (120, Some(120)));
        assert_eq!(negotiate_keep_alive(0, &capped), (120, Some(120)));
        // Minimum: raised via Server Keep Alive, never refused.
        let floor = rules(30, Some(120), true);
        assert_eq!(negotiate_keep_alive(5, &floor), (30, Some(30)));
        assert_eq!(negotiate_keep_alive(30, &floor), (30, None));
        // Zero not allowed and no maximum: the minimum, or 60 s.
        assert_eq!(
            negotiate_keep_alive(0, &rules(30, None, false)),
            (30, Some(30))
        );
        assert_eq!(
            negotiate_keep_alive(0, &rules(0, None, false)),
            (60, Some(60))
        );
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

    fn delivery_at(payload_len: usize, qos: kestrel_codec::QoS) -> Delivery {
        let mut d = delivery(payload_len);
        d.qos = qos;
        d
    }

    fn test_session() -> Session {
        Session::new(&ConnectionConfig::default(), ClientId::from("sub"))
    }

    type Pipe = Framed<tokio::io::DuplexStream, MqttCodec>;

    fn pipe(capacity: usize) -> (Pipe, Pipe) {
        let (client, server) = tokio::io::duplex(capacity);
        (
            Framed::new(server, MqttCodec::new(1 << 20)),
            Framed::new(client, MqttCodec::new(1 << 20)),
        )
    }

    async fn next_publish(client: &mut Pipe) -> kestrel_codec::Publish {
        let Some(Ok(Packet::Publish(p))) = client.next().await else {
            panic!("expected a PUBLISH");
        };
        p
    }

    #[tokio::test]
    async fn delivery_is_sent_as_a_publish() {
        let (mut server, mut client) = pipe(4096);
        let mut session = test_session();

        deliver(
            &mut server,
            &mut session,
            delivery(5),
            &ConnectionConfig::default(),
            test_stats(),
        )
        .await
        .unwrap();
        let p = next_publish(&mut client).await;
        assert_eq!(p.topic.unwrap().as_str(), "a/b");
        assert_eq!(&p.payload[..], b"xxxxx");
        assert_eq!(p.properties.subscription_identifiers, [4]);
        assert_eq!(p.qos, kestrel_codec::QoS::AtMostOnce);
        assert_eq!(p.packet_id, None);
    }

    /// QoS 1/2 deliveries get packet ids and stay tracked until acknowledged.
    #[tokio::test]
    async fn qos1_and_qos2_deliveries_are_tracked() {
        use kestrel_codec::{PublishAck, QoS};
        let (mut server, mut client) = pipe(4096);
        let mut session = test_session();
        let config = ConnectionConfig::default();

        deliver(
            &mut server,
            &mut session,
            delivery_at(1, QoS::AtLeastOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        deliver(
            &mut server,
            &mut session,
            delivery_at(1, QoS::ExactlyOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        let one = next_publish(&mut client).await;
        let two = next_publish(&mut client).await;
        assert_eq!((one.qos, two.qos), (QoS::AtLeastOnce, QoS::ExactlyOnce));
        let (Some(id1), Some(id2)) = (one.packet_id, two.packet_id) else {
            panic!("QoS 1/2 need packet ids");
        };
        assert_ne!(id1, id2);
        assert!(!one.dup);
        assert_eq!(session.outbound_in_flight(), 2);

        // PUBACK ends QoS 1; PUBREC → PUBREL, PUBCOMP ends QoS 2.
        assert_eq!(
            session.handle(Packet::PubAck(PublishAck::new(id1))),
            Action::None
        );
        assert_eq!(
            session.handle(Packet::PubRec(PublishAck::new(id2))),
            Action::Reply(Packet::PubRel(PublishAck::new(id2)))
        );
        assert_eq!(session.outbound_in_flight(), 1, "id 2 waits for PUBCOMP");
        session.handle(Packet::PubComp(PublishAck::new(id2)));
        assert_eq!(session.outbound_in_flight(), 0);
    }

    /// [MQTT-3.1.2-25]: never send more than the client's Maximum Packet
    /// Size. A too-big delivery is discarded; the connection carries on.
    #[tokio::test]
    async fn too_big_delivery_is_discarded_not_fatal() {
        let (mut server, mut client) = pipe(4096);
        server.codec_mut().set_peer_max_packet_size(Some(64));
        let mut session = test_session();
        let config = ConnectionConfig::default();

        // Too big for the client: skipped, Ok(()). A QoS 1 one stops being
        // tracked (treated as delivered), so it doesn't block the window.
        deliver(
            &mut server,
            &mut session,
            delivery(100),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        deliver(
            &mut server,
            &mut session,
            delivery_at(100, kestrel_codec::QoS::AtLeastOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        assert_eq!(session.outbound_in_flight(), 0);
        // The next, small one still goes out, and it's the first thing the
        // client receives (nothing of the big ones leaked onto the wire).
        deliver(
            &mut server,
            &mut session,
            delivery(3),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        assert_eq!(&next_publish(&mut client).await.payload[..], b"xxx");
    }

    /// Message Expiry (spec 3.3.2.3.3): the remaining lifetime is sent, and a
    /// message that expired while queued isn't sent at all.
    #[tokio::test(start_paused = true)]
    async fn message_expiry_counts_down_while_queued() {
        let (mut server, mut client) = pipe(4096);
        let mut session = test_session();
        let config = ConnectionConfig::default();
        let mut with_expiry = delivery(1);
        Arc::make_mut(&mut with_expiry.message)
            .properties
            .message_expiry_interval = Some(10);

        tokio::time::advance(Duration::from_secs(4)).await;
        deliver(
            &mut server,
            &mut session,
            with_expiry.clone(),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        let p = next_publish(&mut client).await;
        assert_eq!(p.properties.message_expiry_interval, Some(6), "10 - 4 s");

        tokio::time::advance(Duration::from_secs(6)).await;
        deliver(
            &mut server,
            &mut session,
            with_expiry,
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        deliver(
            &mut server,
            &mut session,
            delivery(2),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        // The expired one was skipped: the next thing is the 2-byte one.
        assert_eq!(next_publish(&mut client).await.payload.len(), 2);
    }

    /// N3: a large QoS 0 delivery is discarded when the write budget is full;
    /// a large QoS 1 one ends the connection with 0x97 but stays tracked in
    /// the session (re-sent after a reconnect).
    #[tokio::test(start_paused = true)]
    async fn large_delivery_with_a_full_write_budget() {
        let (mut server, mut client) = pipe(1 << 20);
        let mut session = test_session();
        let config = ConnectionConfig {
            write_budget: Some(ReadBudget::new(1000)), // smaller than one large delivery
            ..ConnectionConfig::default()
        };
        let big = 20 * 1024; // over small_packet_limit (16 KiB)

        deliver(
            &mut server,
            &mut session,
            delivery(big),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        deliver(
            &mut server,
            &mut session,
            delivery(1),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        assert_eq!(
            next_publish(&mut client).await.payload.len(),
            1,
            "QoS 0 large delivery discarded, the small one went out"
        );

        let closed = deliver(
            &mut server,
            &mut session,
            delivery_at(big, kestrel_codec::QoS::AtLeastOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            closed,
            Closed::ServerDisconnect(ReasonCode::QuotaExceeded)
        ));
        assert_eq!(session.outbound_in_flight(), 1, "kept for the session");
    }

    /// Exactly once across a reconnect, inbound: a QoS 2 PUBLISH re-sent
    /// after a resume (same id, PUBREC already sent before the drop) is
    /// acknowledged again but not routed twice.
    #[test]
    fn resumed_inbound_qos2_is_not_routed_twice() {
        use kestrel_codec::{PacketId, Publish, PublishAck, QoS};
        let id = PacketId::new(7).unwrap();
        let mut first = test_session();
        let mut publish = Publish::new(
            kestrel_topic::TopicName::parse("t").unwrap(),
            bytes::Bytes::from_static(b"x"),
        );
        publish.qos = QoS::ExactlyOnce;
        publish.packet_id = Some(id);
        assert!(matches!(
            first.handle(Packet::Publish(publish.clone())),
            Action::Publish { .. }
        ));
        // Connection drops before PUBREL: the state goes to the router...
        let state = first.into_state();
        assert_eq!(state.inbound_awaiting_pubrel, [id]);

        // ...and comes back on resume. The client re-sends with DUP = 1.
        let mut second = test_session();
        assert_eq!(second.resume(state, Instant::now()), Vec::<Packet>::new());
        publish.dup = true;
        assert_eq!(
            second.handle(Packet::Publish(publish)),
            Action::Reply(Packet::PubRec(PublishAck::new(id))),
            "acknowledged, not published again"
        );
        assert_eq!(
            second.handle(Packet::PubRel(PublishAck::new(id))),
            Action::Reply(Packet::PubComp(PublishAck::new(id)))
        );
    }

    /// Exactly once across a reconnect, outbound: what was in flight is
    /// re-sent first, PUBLISH with DUP = 1 and the same id, or PUBREL.
    #[tokio::test]
    async fn resumed_outbound_state_is_resent() {
        use kestrel_codec::{PublishAck, QoS};
        let (mut server, mut client) = pipe(4096);
        let mut first = test_session();
        let config = ConnectionConfig::default();
        deliver(
            &mut server,
            &mut first,
            delivery_at(1, QoS::AtLeastOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        deliver(
            &mut server,
            &mut first,
            delivery_at(1, QoS::ExactlyOnce),
            &config,
            test_stats(),
        )
        .await
        .unwrap();
        let id1 = next_publish(&mut client).await.packet_id.unwrap();
        let id2 = next_publish(&mut client).await.packet_id.unwrap();
        let _ = first.handle(Packet::PubRec(PublishAck::new(id2))); // → waits for PUBCOMP
        // Only what was really sent is in flight (a parked delivery goes
        // back to the router as `unsent`, without a packet id).
        let state = first.into_state();
        assert_eq!(state.outbound.len(), 2);

        let mut second = test_session();
        let resend = second.resume(state, Instant::now());
        let Packet::Publish(again) = &resend[0] else {
            panic!("expected the QoS 1 PUBLISH again");
        };
        assert_eq!((again.packet_id, again.dup), (Some(id1), true));
        assert_eq!(resend[1], Packet::PubRel(PublishAck::new(id2)));
        assert_eq!(resend.len(), 2);
        resend_in_flight(&mut server, &mut second, resend, &config)
            .await
            .unwrap();
        assert!(next_publish(&mut client).await.dup);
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
