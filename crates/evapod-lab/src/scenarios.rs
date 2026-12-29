//! What a visitor does. Every scenario prints one JSON line.

use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, StreamBody};
use hyper::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;

use crate::{
    blob,
    client::{Body, Sender, Target, empty},
    origin::micros,
};

pub async fn run(name: &str, target: Target, rest: &[&str]) -> anyhow::Result<Value> {
    match (name, rest) {
        ("download", [version, bytes, mode]) => {
            download(&target, version, bytes.parse()?, *mode == "check").await
        }
        ("upload", [version, bytes, mode]) => upload(&target, version, bytes.parse()?, mode).await,
        ("headers", [version]) => headers(&target, version).await,
        ("sse", [version, events, ms]) => sse(&target, version, events.parse()?, ms).await,
        ("websocket", [messages]) => websocket(&target, messages.parse()?).await,
        ("parallel", [version, count, ms]) => parallel(&target, version, count.parse()?, ms).await,
        ("latency", [mode, count]) => latency(&target, mode, count.parse()?).await,
        ("stuck", [version, count, seconds]) => {
            stuck(&target, version, count.parse()?, seconds.parse()?).await
        }
        ("stall", [count, seconds]) => stall(&target, count.parse()?, seconds.parse()?).await,
        ("streams", [method, connections, streams, seconds]) => {
            let (connections, streams) = (connections.parse()?, streams.parse()?);
            many_streams(&target, method, connections, streams, seconds.parse()?).await
        }
        ("outage", [seconds]) => outage(&target, seconds.parse()?).await,
        _ => bail!("unknown scenario or wrong arguments"),
    }
}

fn percentile(sorted: &[f64], percent: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * percent / 100.0).round() as usize]
}

/// Milliseconds with three decimals.
fn summary(mut samples: Vec<f64>) -> Value {
    samples.sort_by(f64::total_cmp);
    let at = |percent| (percentile(&samples, percent) * 1000.0).round() / 1000.0;
    json!({ "n": samples.len(), "p50": at(50.0), "p90": at(90.0), "p99": at(99.0), "max": at(100.0) })
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

async fn download(t: &Target, version: &str, bytes: u64, check: bool) -> anyhow::Result<Value> {
    let mut sender = t.connect(version).await?;
    let request = t
        .request(&sender, "GET", &format!("/blob/{bytes}"))
        .body(empty())?;
    let start = Instant::now();
    let mut response = sender.send(request).await?;
    ensure!(response.status() == StatusCode::OK, "{}", response.status());
    let mut hash = Sha256::new();
    let mut count = 0;
    while let Some(frame) = response.frame().await {
        if let Ok(data) = frame?.into_data() {
            count += data.len() as u64;
            if check {
                hash.update(&data);
            }
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    ensure!(count == bytes, "got {count} bytes of {bytes}");
    if check {
        ensure!(
            blob::hex(hash.finalize()) == blob::checksum(bytes),
            "the checksum differs"
        );
    }
    Ok(rate("download", version, bytes, seconds, check))
}

fn rate(name: &str, version: &str, bytes: u64, seconds: f64, checked: bool) -> Value {
    let rate = (bytes as f64 / 1e5 / seconds).round() / 10.0;
    json!({ "scenario": name, "version": version, "bytes": bytes, "seconds": seconds, "MB_per_s": rate, "checksum": if checked { "ok" } else { "not taken" } })
}

async fn upload(t: &Target, version: &str, bytes: u64, mode: &str) -> anyhow::Result<Value> {
    let mut sender = t.connect(version).await?;
    let request = t
        .request(&sender, "POST", &format!("/upload/{mode}"))
        .header("content-length", bytes)
        .body(Body::new(StreamBody::new(blob::body(bytes))))?;
    let start = Instant::now();
    let response = sender.send(request).await?;
    ensure!(response.status() == StatusCode::OK, "{}", response.status());
    let answer = response.into_body().collect().await?.to_bytes();
    let seconds = start.elapsed().as_secs_f64();
    let check = mode == "check";
    let digest = if check {
        blob::checksum(bytes)
    } else {
        String::new()
    };
    ensure!(
        answer == format!("{bytes} {digest}"),
        "the origin got {answer:?}"
    );
    Ok(rate("upload", version, bytes, seconds, check))
}

async fn headers(t: &Target, version: &str) -> anyhow::Result<Value> {
    let mut sender = t.connect(version).await?;
    let request = t
        .request(&sender, "GET", "/headers")
        .header("x-forwarded-for", "10.9.9.9")
        .header("x-forwarded-proto", "http")
        .header("cf-connecting-ip", "10.9.9.9")
        .header("x_real_ip", "10.9.9.9")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(empty())?;
    let answer = sender.send(request).await?.into_body().collect().await?;
    Ok(serde_json::from_slice(&answer.to_bytes())?)
}

/// Every event carries the time the origin wrote it. If something on the way collected events,
/// the first ones would arrive late.
async fn sse(t: &Target, version: &str, events: usize, pause: &str) -> anyhow::Result<Value> {
    let mut sender = t.connect(version).await?;
    let path = format!("/sse/{events}/{pause}");
    let request = t.request(&sender, "GET", &path).body(empty())?;
    let mut response = sender.send(request).await?;
    let mut late = Vec::new();
    let mut frames = 0;
    while let Some(frame) = response.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        let now = micros();
        frames += 1;
        for line in std::str::from_utf8(&data)?
            .lines()
            .filter(|line| !line.is_empty())
        {
            let sent: u64 = line.rsplit(' ').next().context("an empty event")?.parse()?;
            late.push(now.saturating_sub(sent) as f64 / 1000.0);
        }
    }
    ensure!(
        late.len() == events,
        "got {} events of {events}",
        late.len()
    );
    Ok(
        json!({ "scenario": "sse", "version": version, "events": events, "separate_arrivals": frames, "delay_ms": summary(late) }),
    )
}

async fn websocket(t: &Target, messages: usize) -> anyhow::Result<Value> {
    let io = t.open("http/1.1").await?;
    let url = format!("ws://{}/ws", t.host);
    let (mut socket, _) = tokio_tungstenite::client_async(url, io).await?;
    let first = socket.next().await.context("no greeting")??;
    ensure!(first.to_text()? == "welcome");
    let mut round_trips = Vec::new();
    for n in 0..messages {
        // Small texts and binaries of up to 1 MB in turn.
        let message = match n % 10 {
            9 => Message::binary(vec![n as u8; 1 << 20]),
            _ => Message::text(format!("message {n}")),
        };
        let start = Instant::now();
        socket.send(message.clone()).await?;
        let echo = socket.next().await.context("no echo")??;
        ensure!(echo == message, "the echo differs");
        if message.is_text() {
            round_trips.push(ms(start));
        }
    }
    socket.close(None).await?;
    Ok(
        json!({ "scenario": "websocket", "messages": messages, "text_round_trip_ms": summary(round_trips) }),
    )
}

/// Many slow requests at once: over HTTP/1.1 on a connection each, over HTTP/2 on one. If one
/// blocked another, the whole would take a multiple of the origin's delay. Quick requests in
/// between show whether others suffer.
async fn parallel(t: &Target, version: &str, count: usize, delay: &str) -> anyhow::Result<Value> {
    let path = format!("/slow/{delay}");
    let shared = t.connect("h2").await;
    let mut tasks = JoinSet::new();
    let start = Instant::now();
    for _ in 0..count {
        let (t, path) = (t.clone(), path.clone());
        let mut sender = match (version, &shared) {
            ("h2", Ok(crate::client::Sender::H2(sender))) => {
                Some(crate::client::Sender::H2(sender.clone()))
            }
            _ => None,
        };
        tasks.spawn(async move {
            let mut sender = match sender.take() {
                Some(sender) => sender,
                None => t.connect("h1").await?,
            };
            let request = t.request(&sender, "GET", &path).body(empty())?;
            let response = sender.send(request).await?;
            ensure!(response.status() == StatusCode::OK, "{}", response.status());
            response.into_body().collect().await?;
            anyhow::Ok(ms(start))
        });
    }
    tokio::time::sleep(Duration::from_millis(delay.parse::<u64>()? / 2)).await;
    let mut quick = Vec::new();
    for _ in 0..20 {
        let start = Instant::now();
        hello(t).await?;
        quick.push(ms(start));
    }
    let mut finished = Vec::new();
    while let Some(result) = tasks.join_next().await {
        finished.push(result??);
    }
    Ok(
        json!({ "scenario": "parallel", "version": version, "origin_delay_ms": delay, "finished_after_ms": summary(finished), "quick_new_connection_meanwhile_ms": summary(quick) }),
    )
}

async fn hello(t: &Target) -> anyhow::Result<()> {
    let mut sender = t.connect("h1").await?;
    let request = t.request(&sender, "GET", "/hello").body(empty())?;
    let response = sender.send(request).await?;
    ensure!(response.status() == StatusCode::OK, "{}", response.status());
    response.into_body().collect().await?;
    Ok(())
}

async fn latency(t: &Target, mode: &str, count: usize) -> anyhow::Result<Value> {
    let mut samples = Vec::with_capacity(count);
    let warm_up = count / 10;
    match mode {
        "keep" => {
            let mut sender = t.connect("h1").await?;
            for n in 0..count + warm_up {
                let request = t.request(&sender, "GET", "/hello").body(empty())?;
                let start = Instant::now();
                sender.send(request).await?.into_body().collect().await?;
                if n >= warm_up {
                    samples.push(ms(start));
                }
            }
        }
        "new" => {
            for n in 0..count + warm_up {
                let start = Instant::now();
                hello(t).await?;
                if n >= warm_up {
                    samples.push(ms(start));
                }
            }
        }
        other => bail!("unknown mode {other}"),
    }
    Ok(json!({ "scenario": "latency", "mode": mode, "ms": summary(samples) }))
}

/// Visitors who upload to an origin that reads nothing, and a normal one next to them.
async fn stuck(t: &Target, version: &str, count: usize, seconds: u64) -> anyhow::Result<Value> {
    let mut uploads = JoinSet::new();
    for _ in 0..count {
        let mut sender = t.connect(version).await?;
        let request = t
            .request(&sender, "POST", "/stuck")
            .body(Body::new(StreamBody::new(blob::body(1 << 30))))?;
        uploads.spawn(async move { sender.send(request).await.is_ok() });
    }
    let start = Instant::now();
    let mut normal = Vec::new();
    while start.elapsed() < Duration::from_secs(seconds) {
        let start = Instant::now();
        hello(t).await?;
        normal.push(ms(start));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut cut = 0;
    while uploads.try_join_next().is_some() {
        cut += 1;
    }
    Ok(
        json!({ "scenario": "stuck", "version": version, "uploads": count, "cut": cut, "seconds": seconds, "normal_visitor_ms": summary(normal) }),
    )
}

/// Visitors that ask for 1 GB and never read it, and one that behaves normally.
async fn stall(t: &Target, count: usize, seconds: u64) -> anyhow::Result<Value> {
    let mut held = Vec::new();
    for _ in 0..count {
        let mut sender = t.connect("h1").await?;
        let request = t
            .request(&sender, "GET", "/blob/1000000000")
            .body(empty())?;
        held.push((sender.send(request).await?, sender));
    }
    let start = Instant::now();
    let mut normal = Vec::new();
    while start.elapsed() < Duration::from_secs(seconds) {
        let start = Instant::now();
        hello(t).await?;
        normal.push(ms(start));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(
        json!({ "scenario": "stall", "stalled": count, "seconds": seconds, "normal_visitor_ms": summary(normal) }),
    )
}

/// HTTP/2 visitors with many requests at once. With GET they read none of the answers, with POST they
/// upload to an origin that reads nothing. The agent has a connection to the origin for each.
async fn many_streams(
    t: &Target,
    method: &str,
    connections: usize,
    streams: usize,
    seconds: u64,
) -> anyhow::Result<Value> {
    let mut requests = JoinSet::new();
    for _ in 0..connections {
        let sender = t.connect("h2").await?;
        for _ in 0..streams {
            let Sender::H2(sender) = &sender else {
                unreachable!("asked for h2")
            };
            let mut sender = Sender::H2(sender.clone());
            let (path, body) = match method {
                "GET" => ("/blob/1000000000", empty()),
                "POST" => ("/stuck", Body::new(StreamBody::new(blob::body(1 << 30)))),
                other => bail!("unknown method {other}"),
            };
            let request = t.request(&sender, method, path).body(body)?;
            requests.spawn(async move {
                let answer = sender.send(request).await;
                if answer.is_ok() {
                    std::future::pending::<()>().await;
                }
            });
        }
    }
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let mut refused = 0;
    while requests.try_join_next().is_some() {
        refused += 1;
    }
    let start = Instant::now();
    hello(t).await?;
    Ok(
        json!({ "scenario": "streams", "method": method, "connections": connections, "streams": streams, "without_an_answer": refused, "normal_visitor_ms": ms(start) }),
    )
}

/// Tries a new connection every 20 ms and reports the times between the last good answer before
/// and the first good answer after each gap, with the clock time so a script can line it up.
async fn outage(t: &Target, seconds: u64) -> anyhow::Result<Value> {
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut last_good = None;
    let mut failed_since = None;
    let mut gaps = Vec::new();
    let mut good = 0;
    while Instant::now() < end {
        let answer = tokio::time::timeout(Duration::from_millis(500), hello(t)).await;
        let now = micros() / 1000;
        if matches!(answer, Ok(Ok(()))) {
            good += 1;
            if let (Some(from), Some(before)) = (failed_since.take(), last_good) {
                gaps.push(json!({ "last_good_unix_ms": before, "first_failure_unix_ms": from, "good_again_unix_ms": now, "gap_ms": now - before }));
            }
            last_good = Some(now);
        } else if failed_since.is_none() {
            failed_since = Some(now);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(
        json!({ "scenario": "outage", "good": good, "still_down": failed_since.is_some(), "gaps": gaps }),
    )
}
