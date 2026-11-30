# kestrel-topic: topic names, filters, matching

[← Diagrams index](README.md) · [Project README](../../README.md)

Phase 0. Validated newtypes and the matching rules (MQTT 5 §4.7).

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned

## `kestrel-topic` (Phase 0, 🟩 done)

Validates topic strings and decides whether a subscription matches a topic.

```mermaid
flowchart LR
    subgraph kestrel-topic
        LIB["lib.rs<br/>re-exports, validate_common()<br/>MAX_TOPIC_LEN"]
        ERR["error.rs<br/>enum TopicError"]
        NAME["name.rs<br/>struct TopicName"]
        FILTER["filter.rs<br/>struct TopicFilter<br/>+ $share/ handling"]
        MATCH["matching.rs<br/>fn matches()"]
    end
    NAME --> LIB
    FILTER --> LIB
    NAME --> ERR
    FILTER --> ERR
    MATCH --> NAME
    MATCH --> FILTER
```

**The newtype idea.** `TopicName` wraps a `String`, but its field is private,
so the *only* way to get one is `TopicName::parse()`. Any function that
receives a `&TopicName` can therefore trust it is valid:

```mermaid
flowchart LR
    IN["&str from the network<br/>(untrusted)"] --> P{"TopicName::parse()"}
    P -- "Ok" --> T["TopicName<br/>(valid by construction)"]
    P -- "Err" --> E["TopicError<br/>Empty / TooLong /<br/>NullCharacter / WildcardInName"]
    T --> USE["matches(), router, ACLs...<br/>no re-checking needed"]
```

**How `matches(filter, topic)` works.** Walk both level by level:

```mermaid
flowchart TD
    START(["matches(filter, topic)"]) --> SYS{"topic starts with $<br/>and filter starts with + or #35;?"}
    SYS -- yes --> NO(["false"])
    SYS -- no --> NEXT{"next filter level?"}
    NEXT -- "none left" --> END{"topic levels<br/>also exhausted?"}
    END -- yes --> YES(["true"])
    END -- no --> NO
    NEXT -- "#35;" --> YES
    NEXT -- "+" --> PLUS{"topic has<br/>another level?"}
    PLUS -- yes --> NEXT
    PLUS -- no --> NO
    NEXT -- "literal" --> LIT{"next topic level<br/>equals it?"}
    LIT -- yes --> NEXT
    LIT -- no --> NO
```

| Filter | Topic | Match? | Why |
| --- | --- | --- | --- |
| `home/+/temp` | `home/kitchen/temp` | ✅ | `+` takes exactly one level |
| `home/#` | `home` | ✅ | `#` also matches the parent level |
| `+` | `a/b` | ❌ | `+` is one level only |
| `#` | `$SYS/uptime` | ❌ | wildcards never match a leading `$` |
| `$share/g/jobs/#` | `jobs/1` | ✅ | only the part after `$share/g/` is matched |
