# 02 — Rust for Go / C++ / Python Developers

You already know systems programming (C++), concurrency (Go) and fast iteration
(Python). Rust takes C++'s zero-cost abstractions and RAII, adds Go's tooling
ergonomics, and replaces "be careful" with **compile-time proofs**. This page maps
what you know to Rust and lists the traps.

## 1. Mental model in one paragraph

Every value has **exactly one owner**. When the owner goes out of scope, the
value is dropped (RAII, like C++ destructors). You can hand out **either** one
mutable reference (`&mut T`) **or** any number of shared references (`&T`) —
never both at once. The compiler checks this (the *borrow checker*). That one
rule eliminates use-after-free, data races and iterator invalidation. Most of the
"fighting the borrow checker" phase is learning to design data so that
ownership is obvious.

## 2. Concept map

| Concept | Go | C++ | Python | Rust |
|---------|----|-----|--------|------|
| Build/deps | `go build`, go.mod | CMake + vcpkg/conan | pip/poetry | `cargo`, `Cargo.toml` |
| Formatting / lint | gofmt, go vet | clang-format, clang-tidy | black, ruff | `cargo fmt`, `cargo clippy` |
| Package | package | namespace + lib | module | crate (lib/bin) + `mod` |
| Struct + methods | struct + methods | class | class | `struct` + `impl` block |
| Interfaces | implicit interfaces | virtual / concepts | duck typing / Protocol | **traits** (explicit `impl Trait for T`) |
| Generics | type params | templates | — | generics + trait bounds (monomorphised like templates) |
| Runtime polymorphism | interface value | virtual + pointer | everything | `Box<dyn Trait>` / `&dyn Trait` |
| Sum types | — (iota + switch) | `std::variant` | — | **`enum` with data** + `match` (exhaustive!) |
| Null | `nil` | `nullptr` / `optional` | `None` | `Option<T>` — no null references exist |
| Errors | `error` return | exceptions / `expected` | exceptions | `Result<T, E>` + `?` operator |
| Heap pointer | pointer (GC) | `unique_ptr` | reference | `Box<T>` |
| Shared ownership | pointer (GC) | `shared_ptr` | reference | `Rc<T>` (single thread) / `Arc<T>` (threads) |
| Mutex | `sync.Mutex` (separate from data) | `std::mutex` (separate) | `threading.Lock` | `Mutex<T>` **wraps the data**; you can't touch data without the lock |
| Goroutine | `go f()` | `std::thread` / coroutines | asyncio task | `tokio::spawn(async { .. })` |
| Channel | `chan T` | — | `asyncio.Queue` | `tokio::sync::mpsc` / `oneshot` / `broadcast` / `watch` |
| `select` | `select {}` | — | `asyncio.wait` | `tokio::select! {}` |
| Context cancel | `context.Context` | stop_token | task.cancel() | `CancellationToken` (tokio-util) or dropping the future |
| Defer | `defer` | RAII | `with` | RAII via `Drop` (scope guards) |
| Slices | `[]byte` | `std::span` | memoryview | `&[u8]`, `&mut [u8]`; owned: `Vec<u8>`; shared: `bytes::Bytes` |
| Strings | `string` (bytes) | `std::string` | `str` | `String` (owned, UTF-8) / `&str` (borrowed view) |
| Tests | `_test.go` | gtest | pytest | `#[test]` in the same file, `cargo test` |
| Benchmarks | `testing.B` | google-benchmark | pytest-benchmark | `criterion` / `divan` |
| Fuzzing | `go test -fuzz` | libFuzzer | atheris | `cargo fuzz` (libFuzzer) |
| Unsafe | `unsafe` pkg | everything | ctypes | `unsafe {}` blocks — **we forbid it** (`#![forbid(unsafe_code)]`) |

## 3. Things that will feel different

### Coming from Go
- **No GC.** Memory is freed deterministically. Nice for embedded (no GC pauses).
- **async is not goroutines.** Rust futures are lazy state machines; nothing
  runs until polled by a runtime (tokio). Blocking inside `async` code (e.g.
  `std::thread::sleep`, heavy CPU, sync file I/O) stalls the worker thread.
  Use `tokio::time::sleep`, `spawn_blocking` for CPU-heavy work (e.g. Argon2).
- **Errors are values like Go, but `?` removes the `if err != nil` boilerplate**,
  and `Result` must be used (`#[must_use]`), so you can't silently ignore one.
- **Channels are typed and split** into `Sender`/`Receiver`; dropping all senders
  closes the channel (no explicit `close()`).
- **Explicit trait impls.** Unlike Go's implicit interfaces you write
  `impl Display for X`. You gain discoverability and blanket impls.

### Coming from C++
- **Move is the default** and the moved-from value is unusable (compile error),
  not "valid but unspecified". Copies are explicit via `.clone()` unless a type is `Copy`.
- **No constructors/overloading/inheritance.** Use `fn new()`, builder pattern,
  traits and composition.
- **Lifetimes** are the compiler-visible version of the dangling-reference rules
  you already keep in your head. Usually inferred; you'll write them explicitly
  mainly in the zero-copy decoder (Phase 1).
- **Templates → generics with bounds**: errors appear at the definition, not
  10 pages deep at instantiation.
- **Integer overflow** panics in debug, wraps in release. Use `checked_*`,
  `saturating_*` in parsing code — attacker-controlled lengths!

### Coming from Python
- Everything is typed and checked at compile time, but inference keeps it terse.
- `match` on enums replaces `isinstance` chains and is checked for completeness.
- Iterators (`.iter().filter().map().collect()`) feel like comprehensions but
  compile to tight loops.

## 4. The five traps (and the fix)

1. **"Cannot borrow as mutable because it is also borrowed as immutable."**
   You're holding a reference while mutating. Fix: shorten the borrow (do the
   read, copy out what you need, then mutate), or split the struct.
2. **Self-referential structs / graphs with back pointers.** Don't. Use indices
   into a `Vec` (arena), IDs into a `HashMap`, or `Arc` + `Weak`.
3. **Holding a `std::sync::Mutex` guard across `.await`.** Compile error (not
   `Send`) or a deadlock. Fix: scope the guard so it drops before `.await`, or use
   `tokio::sync::Mutex` only when you truly must hold across awaits.
4. **`.clone()` everywhere to silence the compiler.** OK while learning, but
   review: cloning `Arc`/`Bytes` is cheap; cloning `Vec`/`String` in hot paths isn't.
5. **`.unwrap()` everywhere.** Fine in tests/prototypes. In broker code, any panic
   triggered by network input is a DoS bug. Clippy lint: `clippy::unwrap_used`
   (deny in non-test code).

## 5. Learning resources (in recommended order)

1. *The Rust Programming Language* ("The Book") — chapters 1–10 before Phase 1,
   15–17 before Phase 3. Free at doc.rust-lang.org/book.
2. *Rust by Example* — quick syntax lookup.
3. **Rustlings** — small exercises; do them during Phase 0.
4. *Tokio tutorial* (tokio.rs/tokio/tutorial) — it literally builds a mini-Redis;
   do it right before Phase 2. Extremely relevant.
5. *Asynchronous Programming in Rust* (rust-lang.github.io/async-book).
6. *Rust for Rustaceans* (Jon Gjengset) — once you're comfortable (Phase 4+).
7. *Rust Atomics and Locks* (Mara Bos, free online) — when optimising the router.
8. *Effective Rust* (David Drysdale) — idioms, great for C++ people.

## 6. Recommended lints (workspace `Cargo.toml`)

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "warn"
panic = "deny"
indexing_slicing = "warn"       # prefer .get() in parsers
arithmetic_side_effects = "warn" # in codec crate: force checked math
```

(Relax per test module with `#[allow(...)]`.)
