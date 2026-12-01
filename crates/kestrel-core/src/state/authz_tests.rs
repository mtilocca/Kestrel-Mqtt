//! Authorisation in the router: one test per path of ADR-044 (Wills,
//! SUBSCRIBE, live fan-out, retained replay, shared-group picks, session
//! queue flush, resumed in-flight messages), session ownership (ADR-059)
//! and a reload applying to stored messages.
//!
//! A child module of `state` (the file lives in `src/state/`), so it can
//! use `RouterState`'s private methods through `super::*`.
#![allow(
    clippy::field_reassign_with_default,
    clippy::assert_is_empty,
    reason = "test code: readability over style"
)]

use super::*;
use crate::acl::{Acl, AclRules, Permission, Role, Rule, SharedAcl, UserRoles};
use crate::auth::AuthMethod;
use crate::outbox::OutboxReceiver;
use crate::types::{Inflight, MessageProperties, Outbound};
use bytes::Bytes;
use kestrel_codec::PacketId;
use kestrel_topic::TopicName;

/// alice reads `a/#` except `a/secret/#` and may write `will/alice`;
/// bob reads `a/public`; carol reads `a/#`. Nobody may read `x/#`.
fn rules() -> AclRules {
    let role = |name: &str, rules: &[(Permission, &str)]| Role {
        name: name.into(),
        rules: rules
            .iter()
            .map(|(permission, pattern)| Rule {
                permission: *permission,
                pattern: (*pattern).into(),
            })
            .collect(),
    };
    let user = |name: &str, role: &str| UserRoles {
        username: name.into(),
        roles: vec![role.into()],
    };
    AclRules {
        roles: vec![
            role(
                "alice",
                &[
                    (Permission::Read, "a/#"),
                    (Permission::Deny, "a/secret/#"),
                    (Permission::Write, "will/alice"),
                ],
            ),
            role("bob", &[(Permission::Read, "a/public")]),
            role("carol", &[(Permission::Read, "a/#")]),
        ],
        users: vec![
            user("alice", "alice"),
            user("bob", "bob"),
            user("carol", "carol"),
        ],
        anonymous_roles: Vec::new(),
    }
}

/// A router state using `acl`; returns it with the ACL handle for reloads.
fn state_with_acl(rules: AclRules) -> (RouterState, Arc<SharedAcl>) {
    let acl = Arc::new(SharedAcl::new(Acl::compile(rules).unwrap()));
    let config = RouterConfig::default();
    let state = RouterState::new(
        config,
        Arc::new(RouterStats::new(config.outbox_budget_bytes)),
        // `Arc<SharedAcl>` → `Arc<dyn Authorizer>`: an unsizing coercion,
        // the same pointer seen through the trait.
        Arc::clone(&acl) as Arc<dyn Authorizer>,
    );
    (state, acl)
}

fn principal(name: &str, client_id: &str) -> Principal {
    Principal {
        username: Some(Arc::from(name)),
        method: AuthMethod::Password,
        client_id: Arc::from(client_id),
    }
}

fn request(name: &str, client_id: &str, clean_start: bool, expiry_secs: u32) -> SessionRequest {
    SessionRequest {
        clean_start,
        expiry_secs,
        principal: principal(name, client_id),
    }
}

/// Connects through the ownership check, like the router task does.
fn try_join(
    state: &mut RouterState,
    client_id: &str,
    request: SessionRequest,
) -> Result<(ConnectionId, Connected), ConnectError> {
    let connection = ConnectionId::new();
    let (reply, mut rx) = oneshot::channel();
    state.connect_or_defer(client_id.into(), connection, request, reply, Instant::now());
    let answer = rx.try_recv().expect("answered at once");
    answer.map(|connected| (connection, connected))
}

/// `name` connects with client id `name`, persistent session.
fn join(state: &mut RouterState, name: &str) -> (ConnectionId, OutboxReceiver) {
    let (connection, connected) = try_join(state, name, request(name, name, false, 3600)).unwrap();
    (connection, connected.outbox)
}

fn msg(topic: &str, payload: &str, retain: bool) -> Message {
    Message {
        topic: TopicName::parse(topic).unwrap(),
        payload: Bytes::copy_from_slice(payload.as_bytes()),
        qos: QoS::AtLeastOnce,
        retain,
        properties: MessageProperties::default(),
        origin: None,
        published_at: Instant::now(),
    }
}

fn sub(filter: &str) -> SubscriptionRequest {
    let mut options = SubscriptionOptions::default();
    options.max_qos = QoS::AtLeastOnce;
    SubscriptionRequest {
        filter: TopicFilter::parse(filter).unwrap(),
        options,
        identifier: None,
    }
}

fn payloads(rx: &mut OutboxReceiver) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(item) = rx.try_recv() {
        if let Outbound::Deliver(d) = item {
            out.push(String::from_utf8(d.message.payload.to_vec()).unwrap());
        }
    }
    out
}

#[test]
fn subscribe_is_checked_on_the_filter_without_the_share_prefix() {
    let (mut s, _acl) = state_with_acl(rules());
    let (alice, _rx) = join(&mut s, "alice");
    let outcomes = s.subscribe(
        alice,
        vec![
            sub("a/#"),
            sub("$share/g/a/b"),
            sub("x/#"),
            sub("#"),
            sub("$share/g/x/y"),
        ],
    );
    assert_eq!(
        outcomes,
        [
            SubscribeOutcome::Granted(QoS::AtLeastOnce),
            SubscribeOutcome::Granted(QoS::AtLeastOnce),
            SubscribeOutcome::NotAuthorized,
            SubscribeOutcome::NotAuthorized,
            SubscribeOutcome::NotAuthorized,
        ]
    );
    assert_eq!(s.subscription_count(), 2, "refused filters aren't stored");
}

#[test]
fn live_fan_out_checks_every_subscriber() {
    let (mut s, _acl) = state_with_acl(rules());
    let (alice, mut alice_rx) = join(&mut s, "alice");
    let (bob, mut bob_rx) = join(&mut s, "bob");
    s.subscribe(alice, vec![sub("a/#")]);
    // bob may subscribe `a/public` only; `a/#` is refused…
    assert_eq!(
        s.subscribe(bob, vec![sub("a/#")]),
        [SubscribeOutcome::NotAuthorized]
    );
    s.subscribe(bob, vec![sub("a/public")]);

    s.publish(msg("a/public", "p", false));
    s.publish(msg("a/secret/key", "k", false)); // alice: overlapping deny
    assert_eq!(payloads(&mut alice_rx), ["p"]);
    assert_eq!(payloads(&mut bob_rx), ["p"]);
    assert_eq!(s.stats.denied_deliveries(), 1);
}

#[test]
fn retained_replay_is_checked() {
    let (mut s, _acl) = state_with_acl(rules());
    s.publish(msg("a/open", "open", true));
    s.publish(msg("a/secret/key", "key", true));
    let (alice, mut rx) = join(&mut s, "alice");
    s.subscribe(alice, vec![sub("a/#")]);
    assert_eq!(payloads(&mut rx), ["open"]);
    assert_eq!(s.stats.denied_deliveries(), 1);
}

#[test]
fn shared_group_picks_only_members_allowed_to_receive() {
    let (mut s, acl) = state_with_acl(rules());
    let (alice, mut alice_rx) = join(&mut s, "alice");
    let (carol, mut carol_rx) = join(&mut s, "carol");
    s.subscribe(alice, vec![sub("$share/g/a/#")]);
    s.subscribe(carol, vec![sub("$share/g/a/#")]);
    // Round-robin would give alice some of these; she may not read them.
    for i in 0..4 {
        s.publish(msg("a/secret/x", &i.to_string(), false));
    }
    assert!(payloads(&mut alice_rx).is_empty());
    assert_eq!(payloads(&mut carol_rx).len(), 4, "none lost to alice");

    // Nobody in the group may receive it: dropped and counted.
    acl.reload(Acl::compile(AclRules::default()).unwrap());
    s.publish(msg("a/open", "o", false));
    assert!(payloads(&mut alice_rx).is_empty());
    assert!(payloads(&mut carol_rx).is_empty());
    assert_eq!(s.stats.denied_deliveries(), 1);
}

#[test]
fn reload_applies_to_queued_messages_at_flush() {
    let (mut s, acl) = state_with_acl(rules());
    let (alice, _rx) = join(&mut s, "alice");
    s.subscribe(alice, vec![sub("a/#")]);
    s.disconnect(alice, None, Instant::now());
    s.publish(msg("a/one", "queued-1", false));
    s.publish(msg("a/two", "queued-2", false));

    // While alice is offline, the operator narrows her rules (SIGHUP).
    let mut narrower = rules();
    narrower.roles[0].rules.push(Rule {
        permission: Permission::Deny,
        pattern: "a/two".into(),
    });
    acl.reload(Acl::compile(narrower).unwrap());

    let (_alice, mut rx) = join(&mut s, "alice");
    assert_eq!(payloads(&mut rx), ["queued-1"]);
    assert_eq!(s.stats.denied_deliveries(), 1);
}

#[test]
fn resumed_in_flight_messages_are_rechecked() {
    let (mut s, acl) = state_with_acl(rules());
    let (alice, _rx) = join(&mut s, "alice");
    let delivery = |topic: &str| Delivery {
        message: Arc::new(msg(topic, "m", false)),
        qos: QoS::AtLeastOnce,
        retain: false,
        subscription_identifiers: Vec::new(),
    };
    let state = ConnectionState {
        outbound: vec![
            Inflight {
                packet_id: PacketId::new(1).unwrap(),
                stage: InflightStage::AwaitPubAck(delivery("a/ok")),
            },
            Inflight {
                packet_id: PacketId::new(2).unwrap(),
                stage: InflightStage::AwaitPubAck(delivery("a/later-denied")),
            },
            Inflight {
                packet_id: PacketId::new(3).unwrap(),
                stage: InflightStage::AwaitPubComp,
            },
        ],
        ..ConnectionState::default()
    };
    s.disconnect_session(alice, None, state, Instant::now());
    let mut narrower = rules();
    narrower.roles[0].rules.push(Rule {
        permission: Permission::Deny,
        pattern: "a/later-denied".into(),
    });
    acl.reload(Acl::compile(narrower).unwrap());

    let (_, connected) = try_join(&mut s, "alice", request("alice", "alice", false, 3600)).unwrap();
    let ids: Vec<u16> = connected
        .resumed
        .outbound
        .iter()
        .map(|i| i.packet_id.get())
        .collect();
    assert_eq!(ids, [1, 3], "the denied PUBLISH is dropped, PUBREL kept");
}

#[test]
fn wills_are_checked_against_the_owner_when_published() {
    let (mut s, acl) = state_with_acl(rules());
    let (carol, mut carol_rx) = join(&mut s, "carol");
    s.subscribe(carol, vec![sub("#")]);

    // alice may write `will/alice`: published.
    let (alice, _) = join(&mut s, "alice");
    let will = |topic: &str, delay_secs| Will {
        message: msg(topic, "gone", false),
        delay_secs,
    };
    s.disconnect(alice, Some(will("will/alice", 0)), Instant::now());
    assert_eq!(s.stats.wills_published(), 1);

    // bob may not write anywhere: his Will is dropped.
    let (bob, _) = join(&mut s, "bob");
    s.disconnect(bob, Some(will("will/alice", 0)), Instant::now());
    assert_eq!(s.stats.denied_wills(), 1);

    // Allowed at disconnect, revoked before the delay ends: dropped.
    let t0 = Instant::now();
    let (alice, _) = join(&mut s, "alice");
    s.disconnect(alice, Some(will("will/alice", 10)), t0);
    acl.reload(Acl::compile(AclRules::default()).unwrap());
    s.publish_due_wills(t0 + Duration::from_secs(10));
    assert_eq!(s.stats.denied_wills(), 2);
    assert_eq!(s.stats.wills_published(), 1);
    // carol (subscribed to `#`) only ever got the first one; after the
    // reload she may not read anything, but the Will wasn't sent anyway.
    let _ = carol_rx.try_recv();
}

#[test]
fn sessions_belong_to_their_principal_whatever_clean_start_says() {
    let (mut s, _acl) = state_with_acl(rules());
    // alice holds client id "dev" (online).
    let (alice, _rx) = try_join(&mut s, "dev", request("alice", "dev", false, 3600)).unwrap();

    // bob can't take over the live connection, with either Clean Start.
    for clean_start in [false, true] {
        let refused = try_join(&mut s, "dev", request("bob", "dev", clean_start, 3600));
        assert!(matches!(refused, Err(ConnectError::NotAuthorized)));
    }
    // A different method with the same name is another user too.
    let mut cert = request("alice", "dev", false, 3600);
    cert.principal.method = AuthMethod::Certificate;
    assert!(matches!(
        try_join(&mut s, "dev", cert),
        Err(ConnectError::NotAuthorized)
    ));

    // Stored (offline) session: bob can neither resume nor wipe it.
    s.disconnect(alice, None, Instant::now());
    for clean_start in [false, true] {
        let refused = try_join(&mut s, "dev", request("bob", "dev", clean_start, 0));
        assert!(matches!(refused, Err(ConnectError::NotAuthorized)));
    }
    // alice herself resumes it.
    let (_, connected) = try_join(&mut s, "dev", request("alice", "dev", false, 3600)).unwrap();
    assert!(connected.session_present);
}
