//! `kestrel pub`: connect, publish one or more messages, disconnect.
//!
//! ```text
//! kestrel pub -t sensors/temp -m 21.5 -q 1
//! kestrel pub -t sensors/temp -f reading.json --content-type application/json
//! echo '{"t":21}' | kestrel pub -t sensors/temp --stdin-line   # one message per line
//! kestrel pub -t cmd/reboot -m '' -r                           # clear a retained message
//! kestrel pub -t load -m x --repeat 100 --interval 10ms
//! ```
//!
//! QoS 1/2 messages are sent one at a time, each waiting for its PUBACK /
//! PUBCOMP: the command finishes only once the broker has every message, and
//! a refusal (reason code ≥ 0x80) is an error (exit 1).

use std::io::Read as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, bail};
use bytes::Bytes;
use clap::{ArgGroup, Args};
use kestrel_client::{AsyncClient, ClientError, OutgoingMessage, QoS, ReasonCode, TopicName};
use tokio::io::{AsyncBufReadExt as _, BufReader};

use super::conn::{self, ConnArgs, parse_duration, parse_key_value, parse_qos, parse_topic};

/// Publish messages.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("source").required(true).args(["message", "file", "stdin", "stdin_line"])))]
pub struct PubArgs {
    #[command(flatten)]
    conn: ConnArgs,
    /// Topic to publish to.
    #[arg(short = 't', long, value_parser = parse_topic)]
    topic: TopicName,
    /// The message payload.
    #[arg(short = 'm', long)]
    message: Option<String>,
    /// Send the contents of a file as the payload.
    #[arg(short = 'f', long, value_name = "PATH")]
    file: Option<PathBuf>,
    /// Read all of standard input as one message.
    #[arg(long)]
    stdin: bool,
    /// Read standard input line by line; each line is a message.
    #[arg(long, conflicts_with = "repeat")]
    stdin_line: bool,
    /// Quality of service: 0, 1 or 2.
    #[arg(short = 'q', long, default_value = "0", value_parser = parse_qos)]
    qos: QoS,
    /// Ask the broker to retain the message (an empty retained message
    /// clears the topic's retained message).
    #[arg(short = 'r', long)]
    retain: bool,
    /// Send the message this many times.
    #[arg(long, alias = "count", default_value_t = 1, value_name = "N")]
    repeat: u32,
    /// Pause between messages (`100ms`, `1s`).
    #[arg(long, default_value = "0ms", value_parser = parse_duration)]
    interval: Duration,
    /// User property `key=value` (repeatable).
    #[arg(short = 'D', long = "user-prop", value_name = "KEY=VALUE", value_parser = parse_key_value)]
    user_props: Vec<(String, String)>,
    /// Content Type property (e.g. `application/json`).
    #[arg(long)]
    content_type: Option<String>,
    /// Message Expiry Interval in seconds: the broker drops the message if
    /// it can't deliver it in time.
    #[arg(long, alias = "message-expiry", value_name = "SECONDS")]
    expiry: Option<u32>,
    /// Response Topic property, for request/response.
    #[arg(long, value_parser = parse_topic)]
    response_topic: Option<TopicName>,
    /// Correlation Data property, for request/response.
    #[arg(long)]
    correlation_data: Option<String>,
}

/// Runs `kestrel pub`.
pub fn run(args: PubArgs) -> ExitCode {
    conn::run_async("pub", publish_all(args))
}

async fn publish_all(args: PubArgs) -> anyhow::Result<()> {
    // Read a file or stdin before connecting: a missing file is not worth a
    // connection, and it fails fast.
    let fixed_payload = if let Some(message) = &args.message {
        Some(Bytes::from(message.clone()))
    } else if let Some(path) = &args.file {
        let bytes = std::fs::read(path)
            .with_context(|| format!("cannot read {}", path.display()))
            .map_err(|err| conn::usage(format!("{err:#}")))?;
        Some(Bytes::from(bytes))
    } else if args.stdin {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .context("cannot read standard input")?;
        Some(Bytes::from(bytes))
    } else {
        None
    };

    let (client, _messages) = args.conn.connect().await?;
    let outcome = tokio::select! {
        result = send(&client, &args, fixed_payload) => result,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    // Disconnect normally (reason 0x00) even after an error, so the broker
    // doesn't publish our Will; report the first error.
    let closed = client.disconnect().await;
    outcome?;
    match closed {
        // Every message was sent (and acked at QoS 1/2) before the broker
        // closed the connection: the job is done, just say so.
        Err(ClientError::ServerDisconnected(code)) => {
            eprintln!("kestrel pub: the broker closed the connection afterwards ({code:?})");
            Ok(())
        }
        other => other.context("disconnect"),
    }
}

async fn send(
    client: &AsyncClient,
    args: &PubArgs,
    fixed_payload: Option<Bytes>,
) -> anyhow::Result<()> {
    if let Some(payload) = fixed_payload {
        for i in 0..args.repeat {
            if i > 0 && !args.interval.is_zero() {
                tokio::time::sleep(args.interval).await;
            }
            publish_one(client, args, payload.clone()).await?;
        }
        return Ok(());
    }
    // --stdin-line: one message per line, without the line ending.
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut first = true;
    while let Some(line) = lines
        .next_line()
        .await
        .context("cannot read standard input")?
    {
        if !first && !args.interval.is_zero() {
            tokio::time::sleep(args.interval).await;
        }
        first = false;
        publish_one(client, args, Bytes::from(line)).await?;
    }
    Ok(())
}

async fn publish_one(client: &AsyncClient, args: &PubArgs, payload: Bytes) -> anyhow::Result<()> {
    let mut message = OutgoingMessage::new(args.topic.clone(), payload);
    message.qos = args.qos;
    message.retain = args.retain;
    let props = &mut message.properties;
    props.user_properties.clone_from(&args.user_props);
    props.content_type.clone_from(&args.content_type);
    props.message_expiry_interval = args.expiry;
    props.response_topic.clone_from(&args.response_topic);
    props.correlation_data = args.correlation_data.clone().map(Bytes::from);

    let reason = client.publish(message).await?;
    if reason.is_error() {
        bail!("the broker refused the message: {reason:?}");
    }
    if reason == ReasonCode::NoMatchingSubscribers {
        // Informational (0x10), not an error: nobody was listening.
        eprintln!("kestrel pub: no matching subscribers");
    }
    Ok(())
}
