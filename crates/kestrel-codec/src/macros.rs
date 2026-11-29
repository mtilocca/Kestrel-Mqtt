//! Small code generators used inside this crate.

/// Defines a one-byte enum and its `TryFrom<u8>` from a single list, so the
/// enum and the byte-to-variant conversion can never get out of sync.
///
/// Usage:
///
/// ```text
/// byte_enum! {
///     /// Docs for the enum.
///     pub enum Color, error = DecodeError::InvalidColor;
///     /// Docs for each variant.
///     Red = 0x01,
///     Green = 0x02,
/// }
/// ```
///
/// How to read `macro_rules!`: the left side of `=>` is a *pattern* over Rust
/// tokens, the right side is the code it expands to.
/// * `$name:ident` captures an identifier, `$value:literal` a literal.
/// * `$( ... ),*` means "repeat this, separated by commas"; the same
///   `$( ... )*` on the right side repeats the output once per match.
/// * `$err:path` is anything callable like a function. Tuple enum variants
///   are functions too: `DecodeError::InvalidReasonCode` has type
///   `fn(u8) -> DecodeError`.
///
/// Run `cargo expand` (after `cargo install cargo-expand`) to see the code
/// this generates.
macro_rules! byte_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident, error = $err:path;
        $( $(#[$doc:meta])* $variant:ident = $value:literal ),* $(,)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum $name {
            $( $(#[$doc])* $variant = $value, )*
        }

        impl TryFrom<u8> for $name {
            type Error = crate::DecodeError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $( $value => Ok(Self::$variant), )*
                    other => Err($err(other)),
                }
            }
        }
    };
}

// Makes the macro importable by path (`use crate::macros::byte_enum;`),
// like a normal item, instead of relying on declaration order.
pub(crate) use byte_enum;
