# 09 — Reading the Code: Rust Explained on Kestrel Itself

Lost in the syntax? This guide walks through every Rust construct used in this
repo, always with a real snippet from our code. Read it top to bottom once,
then come back to the [cheat sheet](#13-symbol-cheat-sheet) when you get stuck.

Suggested reading order of the source after this guide:
`kestrel-topic/src/name.rs` → `filter.rs` → `matching.rs` →
`kestrel-codec/src/primitives.rs` → `decode.rs` → `properties.rs` →
`packet/disconnect.rs`.

---

## 1. Why is there no `main.rs`?

Because **everything so far is a library**, not a program.

Cargo decides what to build from file names:

| File | Cargo builds | Has `main()`? | How you run it |
| --- | --- | --- | --- |
| `src/lib.rs` | a **library** (code others call) | no | you don't; other code calls it |
| `src/main.rs` | a **binary** (a program) | yes | `cargo run` |
| `tests/*.rs` | one test program per file | generated | `cargo test` |
| `examples/*.rs` | one small program per file | yes | `cargo run --example name` |
| `///` doc comments with code | tiny test programs | generated | `cargo test --doc` |

`kestrel-topic` and `kestrel-codec` only have `src/lib.rs`. They are building
blocks, like a Go package without `package main`, or a Python module you
`import` but never run directly. Their code *does* run, though: in tests, doc
tests and examples, which Cargo compiles into small programs with their own
`main` behind the scenes.

```mermaid
flowchart TD
    WS["Workspace<br/>Cargo.toml (root)"] --> T["crate: kestrel-topic"]
    WS --> C["crate: kestrel-codec"]
    WS -.-> CLI["crate: kestrel-mqtt (Phase 5)"]

    T --> TL["src/lib.rs → library"]
    T --> TT["tests/properties.rs → test binary"]

    C --> CL["src/lib.rs → library"]
    C --> CT["tests/properties.rs → test binary"]
    C --> CE["examples/decode_hex.rs → binary with main()"]

    CLI -.-> CM["src/main.rs → the kestrel program"]
    CM -.->|uses| CL
    CM -.->|uses| TL
```

**When does a real `main.rs` arrive?**

* **Now, as an example:** [crates/kestrel-codec/examples/decode_hex.rs](../crates/kestrel-codec/examples/decode_hex.rs)
  has a `main`. Try it:
  `cargo run -p kestrel-codec --example decode_hex -- e0 01 8e`
* **Phase 2:** the first async server needs a program to start (`#[tokio::main] async fn main()`).
* **Phase 5:** `crates/kestrel-mqtt/src/main.rs` becomes the `kestrel` binary,
  and it is deliberately *thin*: parse arguments, then call the libraries.
  All the logic stays in libraries, where it is easy to test.

Here is that example's `main`, annotated:

```rust
// `main` can return a Result. Err → Rust prints it and exits with code 1.
// `Box<dyn std::error::Error>` = "any kind of error" (like Go's `error`).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = BytesMut::new();               // `mut`: we will change it
    for arg in std::env::args().skip(1) {        // like os.Args[1:] in Go
        let byte = u8::from_str_radix(&arg, 16)  // parse "8e" → 0x8E
            .map_err(|e| format!("bad byte: {e}"))?; // on error: return it
        buf.extend_from_slice(&[byte]);
    }
    // ...
    Ok(())                                       // last expression = return value
}
```

### Aside: `#![cfg_attr(not(test), no_std)]` at the top of our libraries

Rust's standard library is three layers: `core` (needs nothing), `alloc`
(needs a heap: `String`, `Vec`, `Box`) and `std` (needs an OS: files, sockets,
threads, clocks). `kestrel-codec` and `kestrel-topic` only use the first two,
so they declare `no_std` and also build for microcontrollers (ADR-014). That's
why their modules start with lines like:

```rust
use alloc::{string::String, vec::Vec};  // not automatic without `std`
```

If you add `std::time::Instant` or a `HashMap` there, `make check` fails on the
`thumbv7em-none-eabihf` build. That's the guard working, not a bug.

---

## 2. How files become a crate: modules

A crate is a **tree of modules**. The root is `lib.rs` (or `main.rs`).
A module is declared with `mod name;` and Cargo looks for `name.rs` next to it.

```mermaid
flowchart TD
    LIB["lib.rs (crate root)<br/>mod decode; mod encode; mod error;<br/>mod header; mod macros; mod packet;<br/>mod primitives; mod properties; mod reason;"]
    LIB --> DEC["decode.rs"]
    LIB --> ENC["encode.rs"]
    LIB --> ERR["error.rs"]
    LIB --> HDR["header.rs"]
    LIB --> MAC["macros.rs"]
    LIB --> PKT["packet.rs<br/>mod disconnect;"]
    LIB --> PRIM["primitives.rs"]
    LIB --> PROP["properties.rs"]
    LIB --> REA["reason.rs"]
    PKT --> DIS["packet/disconnect.rs"]
```

Unlike Go (every file in a folder is in the package) or Python (every file is
importable), **a Rust file is ignored until some `mod` line names it**.

### Visibility: who can see what

| Written | Visible to | Analogy |
| --- | --- | --- |
| *(nothing)* | this module and its children only | Go lowercase, C++ `private` |
| `pub(crate)` | anywhere inside this crate | Go `internal/` package |
| `pub` | everyone, including other crates | Go Uppercase, C++ `public` |

Example from `primitives.rs`: `pub(crate) fn read_u16(...)`. Every module in
`kestrel-codec` can call it, but the broker can't, so we can change it freely.

### `use` and `pub use`

```rust
use crate::{DecodeError, Packet};   // bring names into scope (like Go import)
use super::*;                       // everything from the parent module (tests do this)
pub use packet::{Packet, PacketType}; // RE-EXPORT: users write kestrel_codec::Packet
```

`crate::` means "from the root of this crate", `super::` means "the parent
module". `pub use` in `lib.rs` is how we choose the public API: modules are
private (`mod packet;`) but the types we want users to see are re-exported.

---

## 3. Reading a function signature

```rust
pub fn decode(buf: &mut BytesMut, max_packet_size: u32) -> Result<Option<Packet>, DecodeError>
```

| Piece | Meaning |
| --- | --- |
| `pub fn decode` | a public function named `decode` |
| `buf: &mut BytesMut` | borrows a `BytesMut` **mutably**: we may change it (consume bytes), the caller keeps ownership |
| `max_packet_size: u32` | an unsigned 32-bit integer, passed by value (copied) |
| `-> Result<..., DecodeError>` | either `Ok(value)` or `Err(DecodeError)` |
| `Option<Packet>` | either `Some(packet)` or `None` |

So: *"give me your buffer to modify; I'll return an error, or 'nothing yet',
or a packet"*. Rust packs all of that into the type, so you can't forget a case.

Name before type (`buf: &mut BytesMut`) like Go, return type after `->`.

---

## 4. Ownership: the one big new idea

Three rules:

1. Every value has **one owner** (a variable).
2. When the owner goes out of scope, the value is freed (no GC, no `free()`).
3. Assigning or passing by value **moves** ownership; the old variable can't be used anymore.

To use a value *without* taking ownership, you **borrow** it:

| You write | You get | Can modify? | Rule | Analogy |
| --- | --- | --- | --- | --- |
| `T` | ownership | yes | the value moves to you | C++ `std::move` |
| `&T` | shared borrow | no | many at once | C++ `const T&` |
| `&mut T` | exclusive borrow | yes | only one at a time, no `&T` meanwhile | C++ `T&` with a guarantee |

The compiler (the "borrow checker") enforces these rules, so data races and
use-after-free are impossible in safe Rust.

Real example from [name.rs](../crates/kestrel-topic/src/name.rs):

```rust
pub fn parse(s: &str) -> Result<Self, TopicError> {   // borrows the input text
    validate_common(s)?;                               // lends it on (still a borrow)
    // ...
    Ok(Self(s.to_owned()))   // copies it into a new String that WE own
}

pub fn as_str(&self) -> &str {   // borrows self, returns a borrow INTO self
    &self.0
}
```

### `String` vs `&str`, `Vec<u8>` vs `&[u8]`, `BytesMut` vs `Bytes`

| Owned (has the memory) | Borrowed view | Notes |
| --- | --- | --- |
| `String` | `&str` | text, always valid UTF-8 |
| `Vec<T>` | `&[T]` (a "slice") | growable array vs a window into one |
| `BytesMut` | | growable byte buffer, the socket read buffer |
| `Bytes` | | *shared* immutable bytes, reference-counted; `clone()` is cheap |

Rule of thumb: **take borrowed types as parameters** (`&str`, `&[u8]`) and
**store owned types in structs** (`String`, `Vec`).

### `Copy` vs `Clone`

Small plain values (`u8`, `u32`, `bool`, `ReasonCode`) are `Copy`: assigning
copies them, nothing moves. Bigger things (`String`, `Vec`) must be copied
explicitly with `.clone()`. Seeing `.clone()` in code means "a real copy happens here".

---

## 5. Types: `struct`, `enum`, `Option`, `Result`

### Structs: data with named fields

```rust
pub struct Disconnect {
    pub reason_code: ReasonCode,
    pub properties: DisconnectProperties,
}
pub struct TopicName(String);   // "tuple struct": one unnamed field, read as `self.0`
```

### Enums: one of several variants, each can carry data

This is the most important Rust type, and stronger than enums in Go/C++/Python.

```rust
pub enum Packet {
    PingReq,                  // no data
    PingResp,
    Disconnect(Disconnect),   // carries a Disconnect struct
}
```

A `Packet` value is *exactly one* of these. To use it you must ask which:

```rust
match packet {
    Packet::PingReq => write_header(PacketType::PingReq, 0, 0, buf),
    Packet::PingResp => write_header(PacketType::PingResp, 0, 0, buf),
    Packet::Disconnect(disconnect) => disconnect.encode(buf), // binds the inner data
}
```

If you add a variant and forget it in a `match`, **the code doesn't compile**.
That is why adding new packet types is safe: the compiler gives you a to-do list.

### `Option<T>` and `Result<T, E>`: just enums

```rust
enum Option<T> { Some(T), None }          // "maybe a value" (replaces null/nil)
enum Result<T, E> { Ok(T), Err(E) }       // "value or error" (replaces (T, error))
```

There is no `null` in Rust. If something may be missing, its type says so:
`session_expiry_interval: Option<u32>`.

### Ways to look inside

| Syntax | Use it when | From our code |
| --- | --- | --- |
| `match x { A => .., B => .. }` | handle every case | `decode_body` in decode.rs |
| `if let Some(v) = x { .. }` | care about one case only | `to_list` in disconnect.rs |
| `let Some(v) = x else { return .. };` | unwrap or leave early | top of `decode()` |
| `matches!(x, A \| B)` | just want a `bool` | `is_allowed` in disconnect.rs |
| `x?` | on `Err`/`None`, return it from this function | everywhere |

---

## 6. Error handling with `?`

`?` is Go's `if err != nil { return err }` in one character:

```rust
let reason_code = ReasonCode::try_from(read_u8(body)?)?;
//                                      ^^^^^^^^^^^^^ may fail → return the error
//              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ may fail → return the error
```

Helpers to convert between error types and `Option`/`Result`:

```rust
.map_err(|_| DecodeError::UnexpectedEof)   // change the error type
.ok_or(DecodeError::MalformedVarInt)       // Option → Result (None becomes this error)
.ok()                                      // Result → Option (drop the error)
.unwrap_or_default()                       // None → default value (0, "", ...)
```

We never use `.unwrap()` in library code: it **panics** (crashes) on `None`/`Err`.
Clippy is configured to reject it outside tests, because a broker that crashes
on a bad packet is a denial-of-service bug.

---

## 7. `impl`: methods and associated functions

Rust has no classes. Data (`struct`/`enum`) and behaviour (`impl`) are separate:

```rust
impl Disconnect {
    pub fn new(reason_code: ReasonCode) -> Self { .. }  // no self → "associated function"
                                                        // call: Disconnect::new(code)
    pub(crate) fn encode(&self, buf: &mut BytesMut) ..   // &self → method
                                                        // call: d.encode(buf)
}
```

| Receiver | Meaning | Go analogy |
| --- | --- | --- |
| `&self` | read-only access | `func (d *Disconnect)` without writes |
| `&mut self` | may modify | `func (d *Disconnect)` with writes |
| `self` | consumes the value | |
| *(none)* | static/constructor | `func NewDisconnect()` |

`Self` (capital S) is shorthand for "the type this `impl` is for".

---

## 8. Traits: shared behaviour (interfaces)

A trait is an interface. Unlike Go, you implement it **explicitly**:

```rust
impl fmt::Display for TopicName {                 // "TopicName can be printed with {}"
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
```

Traits you meet in this repo:

| Trait | Gives you | Where |
| --- | --- | --- |
| `Debug` | `{:?}` printing | `#[derive(Debug)]` almost everywhere |
| `Display` | `{}` printing, `.to_string()` | `TopicName`, errors (via `thiserror`) |
| `Clone`, `Copy` | `.clone()`, implicit copies | derived |
| `PartialEq`, `Eq` | `==` | derived; tests compare whole packets |
| `Default` | `T::default()` | `DisconnectProperties` (all `None`/empty) |
| `TryFrom<u8>` | `ReasonCode::try_from(byte)` | generated by `byte_enum!` |
| `FromStr` | `"a/b".parse::<TopicName>()` | name.rs, filter.rs |
| `Iterator` | `for` loops, `.map()`, `.collect()` | `PropertyIter` in properties.rs |

`#[derive(...)]` asks the compiler to write the implementation for you.

### Implementing `Iterator` (from properties.rs)

```rust
impl Iterator for PropertyIter {
    type Item = Result<Property, DecodeError>;      // what each step yields
    fn next(&mut self) -> Option<Self::Item> {      // None = finished
        if self.buf.is_empty() { return None; }
        Some(Property::read(&mut self.buf))
    }
}
// ...which lets us write:
for property in properties::read_block(body)? { .. }
```

Only `next()` is written by us; `for`, `map`, `filter`, `count`, `collect` come free.

### Generics: one function, many types

```rust
fn non_zero<T: PartialEq + Default>(value: T, id: PropertyId) -> Result<T, DecodeError>
//         ^ type parameter, with "bounds": T must support == and have a default (0)
```

Works for `u16` and `u32`. Like Go generics with constraints, or a C++
template with concepts. The compiler generates a copy per type used (fast).

---

## 9. Closures: small inline functions

```rust
.map_err(|_| DecodeError::UnexpectedEof)    // |args| body, `_` = ignore the argument
.filter(|v| *v <= MAX_VAR_INT)              // `*v` dereferences the borrowed value
.is_ok_and(|max| total_len > max)
```

Like Python `lambda` or Go `func(v uint32) bool { .. }`.

---

## 10. Lifetimes: the `'a` thing

A **lifetime** is the compiler's name for "how long a borrow is valid". You
rarely write them, because the compiler infers most ("elision"):

```rust
pub fn first_level(&self) -> &str
// really means:  fn first_level<'a>(&'a self) -> &'a str
// "the returned &str borrows from self; self must outlive it"
```

You write one when a **type** holds a borrow. From properties.rs:

```rust
enum Value<'a> {
    Str(&'a str),     // points into a Property's String, no copy
    Bin(&'a [u8]),
    U32(u32),         // plain values need no lifetime
    // ...
}
fn parts(&self) -> (PropertyId, Value<'_>)   // '_ = "the lifetime of &self"
```

`'static` means "valid for the whole program", e.g. string literals
(`"hello"`) or a `Value` with no borrowed data inside.

If the compiler says *"borrowed value does not live long enough"*, it caught a
dangling pointer that C++ would have let through.

---

## 11. Attributes: `#[...]` and `#![...]`

| Attribute | Meaning |
| --- | --- |
| `#[derive(Debug, Clone)]` | generate trait impls |
| `#[cfg(test)]` | compile this only when testing |
| `#[test]` | this function is a test |
| `#[must_use]` | warn if the caller ignores the return value |
| `#[non_exhaustive]` | other crates must handle "a variant added later" (`_ =>`) |
| `#[repr(u8)]` | store this enum as one byte, so `code as u8` is the wire value |
| `#[allow(lint, reason = "..")]` | silence a lint here, with a written reason |
| `#![warn(...)]` | `!` = applies to the *whole* enclosing item (here: the crate) |
| `#[rustfmt::skip]` | don't reformat this (used on hand-aligned byte arrays) |

---

## 12. Macros: anything ending in `!`

A macro generates code at compile time. They end in `!` so you can tell them
apart from functions.

| Macro | Does |
| --- | --- |
| `println!("{x}")`, `format!(..)` | print / build a string; `{x:?}` uses Debug, `{x:#?}` pretty Debug |
| `vec![1, 2, 3]` | build a `Vec` |
| `assert!`, `assert_eq!` | test checks; panic with a message on failure |
| `matches!(x, A \| B)` | pattern match → `bool` |
| `proptest! { .. }` | define property tests |
| `byte_enum! { .. }` | **ours**, in macros.rs: generates an enum + `TryFrom<u8>` |

---

## 13. Symbol cheat sheet

| Symbol | Meaning | Example |
| --- | --- | --- |
| `&x` | borrow `x` (read-only) | `validate_common(s)` with `s: &str` |
| `&mut x` | borrow `x` exclusively (may modify) | `decode(&mut buf, 1024)` |
| `*x` | follow a reference to the value | `Value::U32(*v)` |
| `x?` | return early on `Err`/`None` | `read_u8(body)?` |
| `a::b` | path: item `b` inside `a` | `ReasonCode::Success`, `crate::primitives` |
| `x.y()` | method call (auto-borrows `x`) | `buf.is_empty()` |
| `'a`, `'_`, `'static` | lifetimes | `Value<'a>` |
| `name!` | macro call | `vec![]` |
| `#[..]` | attribute | `#[derive(Debug)]` |
| `\|x\| expr` | closure | `.map_err(\|_\| E::Eof)` |
| `=>` | "then" in a `match` arm | `0 => Ok(false)` |
| `->` | return type | `fn id(&self) -> PropertyId` |
| `_` | "anything, ignore it" | `Self::Disconnect(_) =>` |
| `..` | "the rest" / a range | `Self::TooLong { .. }`, `0..=127`, `[low, ..]` |
| `T: A + B` | generic `T` that implements A and B | `non_zero<T: PartialEq + Default>` |
| `as` | numeric cast | `self.reason_code as u8` |
| no `;` at the end | that expression is the return value | `Ok(packet)` |
| `async fn` / `.await` | a function returning a future / wait for one | `handle_connection(...).await` |
| `async move { .. }` | a future that owns what it uses | the task in `kestrel-broker` `serve` |

---

## 14. How to explore

1. **Hover** any name in VS Code (rust-analyzer shows its type and docs). The
   inlay hints show inferred types of `let` variables.
2. **F12 / Cmd+click** jumps to the definition, including into `bytes`.
3. `cargo doc -p kestrel-codec --open` renders all `///` comments as a website.
4. Break something on purpose and read the compiler error. Rust's errors are
   usually precise and often suggest the fix.
5. Use `dbg!(x)` anywhere to print a value with file and line while experimenting.

### Small exercises

* In `examples/decode_hex.rs`, also print the packet back as hex after
  re-encoding it with `kestrel_codec::encode`. (Practice: `BytesMut`, `?`.)
* In `disconnect.rs`, delete one arm of the `match` in
  `DisconnectProperties::decode` and run the tests. Which tests fail and why?
* In `name.rs`, try to return `&str` from a function that builds a local
  `String`. Read the lifetime error, then fix it by returning `String`.

---

## 15. Async Rust (Phase 2: `kestrel-session`, `kestrel-broker`)

The broker handles thousands of connections with a few threads. Rust does
this with `async`/`await` on the **tokio** runtime.

| Concept | In Kestrel | Go / Python analogy |
| --- | --- | --- |
| `async fn f()` returns a **future**: work not started yet | `handle_connection(stream, cfg)` | Python: calling a coroutine function |
| `.await` runs it, pausing this task while it waits | `framed.next().await` | `await` in Python |
| `tokio::spawn(fut)` runs a future as an independent **task** | one per client in `serve` | `go f()` |
| `tokio::select! { a => .., b => .. }` takes whichever finishes first | packet vs keep-alive timer | Go `select` |
| **Dropping** a future cancels it | `timeout(d, fut)` drops `fut` after `d` | `context.WithTimeout` |
| `Arc<T>`: shared ownership across tasks | `Arc<ConnectionConfig>` | a pointer the GC keeps alive |
| `Send + 'static` on spawned futures | why the task gets `async move` + `Arc` | (Go doesn't check this) |

Four things that surprise newcomers:

1. **Futures are lazy.** `let f = handle_connection(s, cfg);` does nothing.
   Only `.await` or `tokio::spawn(f)` makes it run.
2. **`'static` for spawned tasks.** The task may outlive the function that
   spawned it, so it can't borrow local variables; it must *own* its data.
   That's why `serve` clones an `Arc` and moves it in with `async move`.
3. **Cancellation is just `drop`.** In `select!`, the branch that loses is
   dropped. That is only safe for "cancel-safe" futures: `framed.next()` is,
   because partially read bytes stay in `Framed`'s buffer.
4. **`Drop` releases resources, always.** A connection's slot
   (`OwnedSemaphorePermit` in `kestrel-broker`) and its share of the
   large-packet budget (`kestrel-session/src/budget.rs`) are values whose `Drop`
   gives them back, whether the task ends normally, errors, panics or is
   cancelled. No `defer`, no `finally`: the compiler inserts the drop.

Read in this order: `kestrel-broker/src/main.rs` (runtime setup, no
`#[tokio::main]` magic) → `kestrel-broker/src/lib.rs` (`serve`, the accept
loop) → `kestrel-session/src/connection.rs` (`handle_connection`, `select!`) →
`kestrel-session/src/session.rs` (the rules, plain sync code).

Tests use `#[tokio::test(start_paused = true)]`: tokio's clock stands still and
jumps to the next timer whenever all tasks are waiting, so timeout tests are
instant and deterministic (`kestrel-session/tests/connection.rs`).
