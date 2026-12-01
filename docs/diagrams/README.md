# Diagrams

[Project README](../../README.md) · [Docs index](../README.md)

All Mermaid diagrams of the project, moved out of the README so it stays
short. GitHub and VS Code's Markdown preview render them.

| Page | What it shows |
| --- | --- |
| [Architecture overview](01-architecture.md) | roadmap, runtime picture (tasks and channels), crate dependency graph, life of one PUBLISH |
| [kestrel-topic](02-kestrel-topic.md) | module layout, the newtype idea, how `matches()` walks levels |
| [kestrel-codec](03-kestrel-codec.md) | modules, packet anatomy, property layers, streaming `decode()`, how the codec grew |
| [Connections](04-connection.md) | kestrel-session / kestrel-broker layout, connection lifecycle, memory bounds |
| [Router](05-router.md) | the router task, outboxes and budgets (Phase 3) |

Plans with their own diagrams: [Phase 3 plan](../10-phase-3-plan.md),
[Phase 4 plan](../11-phase-4-plan.md), [DDS plan](../08-future-protocols.md).

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned
