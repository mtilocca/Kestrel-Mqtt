# kestrel-core: the router

[← Diagrams index](README.md) · [Project README](../../README.md)

Phase 3. One router task owns all routing state; connections talk to it through bounded channels (actor pattern). Details: [Phase 3 plan](../10-phase-3-plan.md), ADR-021 to ADR-030.

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned

## Message flow

```mermaid
flowchart LR
    subgraph Broker["kestrel-broker process"]
        CA["Connection task A<br/>(publisher)"]
        R["Router task (kestrel-core)<br/>owns: SubscriptionTree,<br/>RetainedStore, client registry,<br/>pending Wills"]
        CB["Connection task B<br/>(subscriber)"]
        CC["Connection task C<br/>(subscriber)"]
    end
    CA -- "RouterCmd::Publish<br/>bounded mpsc" --> R
    R -- "Outbound::Deliver<br/>bounded outbox (msgs + bytes)" --> CB
    R -- "Outbound::Deliver" --> CC
    R -. "Outbound::Disconnect(0x8E)<br/>on takeover" .-> CA
```

* The router **never waits** for a connection: it uses `try_send` into each subscriber's outbox.
* Outboxes, stored subscriptions, the retained store, in-flight publishes and large writes each have a **byte budget** (ADR-028, ADR-029, ADR-030).
* Payloads are shared during fan-out (`Arc<Message>` / `Bytes`): 1,000 subscribers cost 1,000 pointers, not 1,000 copies.
