//! `kestrel sub`: subscribe and print messages until Ctrl-C, `-C` messages,
//! or `-W` seconds.
//!
//! ```text
//! kestrel sub -t 'sensors/#' -q 1
//! kestrel sub -t 'sensors/#' -v                    # "topic payload" per line
//! kestrel sub -t 'sensors/#' --json | jq .         # one JSON object per line
//! kestrel sub -t jobs -C 10 -W 30                  # 10 messages, at most 30 s
//! kestrel sub -t alerts -i ops -c -q 1             # persistent session
//! ```
//!
//! Output: the payload (default), `topic payload` with `-v`, or with
//! `--json` an object per line: topic, qos, retain, payload (UTF-8 text, or
//! `payload_base64` when it isn't), and the properties that were set.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::ExitCode;

use anyhow::{Context as _, bail};
use clap::Args;
use kestrel_client::{
    Message, QoS, RetainHandling, Subscription, SubscriptionOptions, TopicFilter,
};

use super::conn::{self, ConnArgs, parse_filter, parse_qos};

/// Subscribe and print messages.
#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command-line switch"
)]
pub struct SubArgs {
    #[command(flatten)]
    conn: ConnArgs,
    /// Topic filter to subscribe to (repeatable; `+` and `#` wildcards).
    #[arg(short = 't', long, required = true, value_parser = parse_filter)]
    topic: Vec<TopicFilter>,
    /// Maximum QoS to receive at: 0, 1 or 2.
    #[arg(short = 'q', long, default_value = "0", value_parser = parse_qos)]
    qos: QoS,
    /// Exit after this many messages.
    #[arg(short = 'C', long, value_name = "N")]
    count: Option<u64>,
    /// Exit after this many seconds. With `-C`, running out of time before
    /// the count is reached is an error (exit 1).
    #[arg(short = 'W', long, value_name = "SECONDS")]
    timeout: Option<u64>,
    /// Print the topic before each payload.
    #[arg(short = 'v', long, conflicts_with = "json")]
    verbose: bool,
    /// Print one JSON object per message.
    #[arg(long)]
    json: bool,
    /// Don't receive our own messages back.
    #[arg(long)]
    no_local: bool,
    /// Keep the retain flag as published (otherwise only messages sent on
    /// subscribe carry it).
    #[arg(long)]
    retain_as_published: bool,
    /// Retained messages on subscribe: 0 always, 1 only for a new
    /// subscription, 2 never.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=2))]
    retain_handling: u8,
}

/// Runs `kestrel sub`.
pub fn run(args: SubArgs) -> ExitCode {
    conn::run_async("sub", subscribe_and_print(args))
}

async fn subscribe_and_print(args: SubArgs) -> anyhow::Result<()> {
    let (client, mut messages) = args.conn.connect().await?;
    let options = SubscriptionOptions {
        max_qos: args.qos,
        no_local: args.no_local,
        retain_as_published: args.retain_as_published,
        retain_handling: match args.retain_handling {
            0 => RetainHandling::SendOnSubscribe,
            1 => RetainHandling::SendIfNew,
            _ => RetainHandling::DoNotSend,
        },
    };
    let subscriptions = args
        .topic
        .iter()
        .map(|filter| Subscription {
            filter: filter.clone(),
            options,
        })
        .collect();
    let codes = client.subscribe(subscriptions).await?;
    for (filter, code) in args.topic.iter().zip(&codes) {
        if code.is_error() {
            let _ = client.disconnect().await;
            bail!("subscription to {} refused: {code:?}", filter.as_str());
        }
    }

    let deadline = args
        .timeout
        // A timeout too large for the clock is no timeout (no overflow panic).
        .and_then(|secs| {
            tokio::time::Instant::now().checked_add(std::time::Duration::from_secs(secs))
        });
    let mut received = 0u64;
    let mut stdout = std::io::stdout().lock();
    loop {
        if args.count.is_some_and(|count| received >= count) {
            break;
        }
        tokio::select! {
            message = messages.recv() => {
                let Some(message) = message else {
                    // The connection ended under us: say why.
                    return match client.closed().await {
                        Ok(()) => bail!("the broker closed the connection"),
                        Err(err) => Err(err).context("connection lost"),
                    };
                };
                received += 1;
                let line = format_message(&message, &args);
                // A closed pipe (`kestrel sub … | head -1`) is a normal way
                // to stop, not an error.
                if stdout.write_all(&line).and_then(|()| stdout.flush()).is_err() {
                    break;
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            () = sleep_until(deadline) => {
                if let Some(count) = args.count {
                    let _ = client.disconnect().await;
                    bail!("timed out after {received} of {count} messages");
                }
                break;
            }
        }
    }
    client.disconnect().await.context("disconnect")?;
    Ok(())
}

/// Sleeps until `deadline`, or forever without one.
async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// One output line, newline included.
fn format_message(message: &Message, args: &SubArgs) -> Vec<u8> {
    if args.json {
        let mut line = to_json(message).into_bytes();
        line.push(b'\n');
        return line;
    }
    let mut line = Vec::with_capacity(message.payload.len() + 64);
    if args.verbose {
        line.extend_from_slice(message.topic.as_str().as_bytes());
        line.push(b' ');
    }
    // The payload as is: it may not be text, and piping it must keep it.
    line.extend_from_slice(&message.payload);
    line.push(b'\n');
    line
}

/// The message as a JSON object (hand-written: a handful of fields doesn't
/// justify a JSON library in the binary).
fn to_json(message: &Message) -> String {
    let mut out = String::with_capacity(message.payload.len() + 96);
    out.push_str("{\"topic\":");
    push_json_string(&mut out, message.topic.as_str());
    let qos = match message.qos {
        QoS::AtMostOnce => 0,
        QoS::AtLeastOnce => 1,
        QoS::ExactlyOnce => 2,
    };
    let _ = write!(out, ",\"qos\":{qos},\"retain\":{}", message.retain);
    if let Ok(text) = std::str::from_utf8(&message.payload) {
        out.push_str(",\"payload\":");
        push_json_string(&mut out, text);
    } else {
        out.push_str(",\"payload_base64\":\"");
        push_base64(&mut out, &message.payload);
        out.push('"');
    }
    let props = &message.properties;
    if let Some(content_type) = &props.content_type {
        out.push_str(",\"content_type\":");
        push_json_string(&mut out, content_type);
    }
    if let Some(expiry) = props.message_expiry_interval {
        let _ = write!(out, ",\"message_expiry\":{expiry}");
    }
    if let Some(topic) = &props.response_topic {
        out.push_str(",\"response_topic\":");
        push_json_string(&mut out, topic.as_str());
    }
    if let Some(data) = &props.correlation_data {
        out.push_str(",\"correlation_data_base64\":\"");
        push_base64(&mut out, data);
        out.push('"');
    }
    if !props.user_properties.is_empty() {
        // An array of pairs, not an object: MQTT allows repeated keys.
        out.push_str(",\"user_properties\":[");
        for (i, (key, value)) in props.user_properties.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('[');
            push_json_string(&mut out, key);
            out.push(',');
            push_json_string(&mut out, value);
            out.push(']');
        }
        out.push(']');
    }
    out.push('}');
    out
}

/// Appends `s` as a JSON string literal (RFC 8259 §7).
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Other control characters must be escaped as \u00XX.
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends standard base64 (RFC 4648 §4, with padding).
fn push_base64(out: &mut String, bytes: &[u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        // Pack up to 3 bytes into 24 bits, then emit 4 six-bit digits.
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        let mut s = String::new();
        push_base64(&mut s, bytes);
        s
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foob"), "Zm9vYg==");
        assert_eq!(b64(b"fooba"), "Zm9vYmE=");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn json_strings_are_escaped() {
        let mut s = String::new();
        push_json_string(&mut s, "a\"b\\c\nd\u{1}é");
        assert_eq!(s, r#""a\"b\\c\nd\u0001é""#);
    }

    #[test]
    fn json_message() {
        let mut message = Message {
            topic: kestrel_client::TopicName::parse("a/b").unwrap(),
            payload: bytes::Bytes::from_static(b"hi"),
            qos: QoS::AtLeastOnce,
            retain: true,
            properties: kestrel_client::PublishProperties::default(),
        };
        message.properties.user_properties = vec![("k".into(), "v".into())];
        assert_eq!(
            to_json(&message),
            r#"{"topic":"a/b","qos":1,"retain":true,"payload":"hi","user_properties":[["k","v"]]}"#
        );
        message.payload = bytes::Bytes::from_static(&[0xff, 0x00]);
        message.properties.user_properties.clear();
        assert!(to_json(&message).contains(r#""payload_base64":"/wA=""#));
    }
}
