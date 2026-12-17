//! Signed MessagePack framing and NATS publish / follow loops.

use crate::state::{Authority, Change, Out, ReplicaCore, SourceCore, CHANGE_CAP};
use crate::Visit;
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const HEARTBEAT_SECS: u64 = 5;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireChange {
    Upsert(Visit),
    Remove { id: String },
}

impl From<Change> for WireChange {
    fn from(c: Change) -> Self {
        match c {
            Change::Upsert(v) => WireChange::Upsert(v),
            Change::Remove { id } => WireChange::Remove { id },
        }
    }
}

impl From<WireChange> for Change {
    fn from(c: WireChange) -> Self {
        match c {
            WireChange::Upsert(v) => Change::Upsert(v),
            WireChange::Remove { id } => Change::Remove { id },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    Event(WireChange),
    Beat(u64),
    Snapshot(Vec<Visit>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// Authenticated namespace (NATS prefix).
    pub namespace: String,
    pub boot: Uuid,
    pub revision: u64,
    pub body: Body,
}

pub fn sign(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut mac =
        HmacSha256::new_from_slice(key).expect("HMAC_SHA256 accepts arbitrary key length");
    mac.update(b"multiplayer-presence-v1\0");
    mac.update(payload);
    let mut out = payload.to_vec();
    out.extend_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn verify(key: &[u8], framed: &[u8]) -> Option<Vec<u8>> {
    const TAG: usize = 32;
    if framed.len() < TAG {
        return None;
    }
    let (payload, tag) = framed.split_at(framed.len() - TAG);
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(b"multiplayer-presence-v1\0");
    mac.update(payload);
    mac.verify_slice(tag).ok()?;
    Some(payload.to_vec())
}

pub fn encode(key: &[u8], frame: &Frame) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let payload = rmp_serde::to_vec_named(frame)?;
    Ok(sign(key, &payload))
}

pub fn decode(key: &[u8], framed: &[u8]) -> Option<Frame> {
    let payload = verify(key, framed)?;
    rmp_serde::from_slice(&payload).ok()
}

fn events_subject(prefix: &str) -> String {
    format!("{prefix}.events")
}

fn snapshot_subject(prefix: &str) -> String {
    format!("{prefix}.snapshot")
}

async fn connect_with_retry(url: &str) -> async_nats::Client {
    let addr = url.parse::<async_nats::ServerAddr>().ok();
    loop {
        let options = match addr.as_ref().and_then(|a| a.username().zip(a.password())) {
            Some((user, password)) => async_nats::ConnectOptions::with_user_and_password(
                user.to_owned(),
                password.to_owned(),
            ),
            None => async_nats::ConnectOptions::new(),
        };
        match options.connect(url).await {
            Ok(c) => return c,
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

/// Publisher: serial events, 5s heartbeats, snapshot request/reply. Retries forever.
pub async fn publish_with_rx(
    core: Arc<SourceCore>,
    mut changes: mpsc::Receiver<Out>,
    url: String,
    prefix: String,
    key: Vec<u8>,
) {
    loop {
        let client = connect_with_retry(&url).await;
        if run_publisher(&core, &mut changes, &client, &prefix, &key)
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

async fn run_publisher(
    core: &SourceCore,
    changes: &mut mpsc::Receiver<Out>,
    client: &async_nats::Client,
    prefix: &str,
    key: &[u8],
) -> Result<(), ()> {
    let mut snapshots = client
        .subscribe(snapshot_subject(prefix))
        .await
        .map_err(|_| ())?;
    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            msg = changes.recv() => {
                let Some(out) = msg else { return Err(()); };
                publish_out(core, client, prefix, key, out).await?;
            }
            _ = heartbeat.tick() => {
                maybe_flush_lag(core, client, prefix, key).await?;
                let (boot, revision, namespace) = {
                    let g = core.auth.lock().expect("authority");
                    (g.boot, g.revision, prefix.to_string())
                };
                let frame = Frame {
                    namespace,
                    boot,
                    revision,
                    body: Body::Beat(crate::state::unix_now()),
                };
                let bytes = encode(key, &frame).map_err(|_| ())?;
                client
                    .publish(events_subject(prefix), bytes.into())
                    .await
                    .map_err(|_| ())?;
            }
            req = snapshots.next() => {
                let Some(req) = req else { return Err(()); };
                let Some(reply)=req.reply else{continue};
                if !reply.as_str().starts_with("_INBOX."){continue}
                let correlation=format!("{prefix}/{}",reply.as_str());
                if verify(key,&req.payload).as_deref()!=Some(correlation.as_bytes()){continue}
                let frame = {
                    let g = core.auth.lock().expect("authority");
                    snapshot_frame(&correlation, &g)
                };
                let bytes = encode(key, &frame).map_err(|_| ())?;
                if bytes.len()<=client.server_info().max_payload{
                    client.publish(reply, bytes.into()).await.map_err(|_| ())?;
                }
            }
        }
    }
}

fn snapshot_frame(prefix: &str, g: &Authority) -> Frame {
    Frame {
        namespace: prefix.to_string(),
        boot: g.boot,
        revision: g.revision,
        body: Body::Snapshot(g.snapshot_visits()),
    }
}

async fn maybe_flush_lag(
    core: &SourceCore,
    client: &async_nats::Client,
    prefix: &str,
    key: &[u8],
) -> Result<(), ()> {
    let (lagged, boot, revision) = {
        let mut g = core.auth.lock().expect("authority");
        (g.take_lagged(), g.boot, g.revision)
    };
    if !lagged {
        return Ok(());
    }
    // Beat at the current revision forces receivers that missed changes to resync.
    let frame = Frame {
        namespace: prefix.to_string(),
        boot,
        revision,
        body: Body::Beat(crate::state::unix_now()),
    };
    let bytes = encode(key, &frame).map_err(|_| ())?;
    client
        .publish(events_subject(prefix), bytes.into())
        .await
        .map_err(|_| ())?;
    Ok(())
}

async fn publish_out(
    core: &SourceCore,
    client: &async_nats::Client,
    prefix: &str,
    key: &[u8],
    out: Out,
) -> Result<(), ()> {
    match out {
        Out::Change { revision, change } => {
            let boot = core.auth.lock().expect("authority").boot;
            let frame = Frame {
                namespace: prefix.to_string(),
                boot,
                revision,
                body: Body::Event(change.into()),
            };
            let bytes = encode(key, &frame).map_err(|_| ())?;
            client
                .publish(events_subject(prefix), bytes.into())
                .await
                .map_err(|_| ())?;
        }
        Out::Lagged { revision } => {
            let boot = core.auth.lock().expect("authority").boot;
            let frame = Frame {
                namespace: prefix.to_string(),
                boot,
                revision,
                body: Body::Beat(crate::state::unix_now()),
            };
            let bytes = encode(key, &frame).map_err(|_| ())?;
            client
                .publish(events_subject(prefix), bytes.into())
                .await
                .map_err(|_| ())?;
            let mut g = core.auth.lock().expect("authority");
            let _ = g.take_lagged();
        }
    }
    Ok(())
}

/// Follower: subscribe before snapshot; gap / restart / broker loss / 15s silence invalidate.
pub async fn follow_loop(core: Arc<ReplicaCore>, url: String, prefix: String, key: Vec<u8>) {
    loop {
        core.invalidate();
        core.expire_due();
        match run_follower(&core, &url, &prefix, &key).await {
            Ok(()) => {}
            Err(()) => {
                core.invalidate();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn run_follower(core: &ReplicaCore, url: &str, prefix: &str, key: &[u8]) -> Result<(), ()> {
    let (signal, mut disconnected) = tokio::sync::watch::channel(false);
    let client = async_nats::ConnectOptions::new()
        .event_callback(move |event| {
            if matches!(
                event,
                async_nats::Event::Disconnected
                    | async_nats::Event::Closed
                    | async_nats::Event::SlowConsumer(_)
            ) {
                signal.send_replace(true);
            }
            async {}
        })
        .connect(url)
        .await
        .map_err(|_| ())?;
    tokio::select! {
        biased;
        _ = disconnected.changed() => Err(()),
        result = stream(core, &client, prefix, key) => result,
    }
}

async fn stream(
    core: &ReplicaCore,
    client: &async_nats::Client,
    prefix: &str,
    key: &[u8],
) -> Result<(), ()> {
    let mut events = client
        .subscribe(events_subject(prefix))
        .await
        .map_err(|_| ())?;

    // Snapshot after subscribe so concurrent events are not missed.
    resync(core, client, prefix, key).await?;

    let mut expire = tokio::time::interval(Duration::from_secs(1));
    expire.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let timeout = Duration::from_secs(HEARTBEAT_TIMEOUT_SECS);
    let mut last = tokio::time::Instant::now();
    let mut last_beat = 0;

    loop {
        tokio::select! {
            msg = events.next() => {
                let Some(msg) = msg else {
                    return Err(());
                };
                let Some(frame) = decode(key, &msg.payload) else {
                    continue;
                };
                if frame.namespace != prefix {
                    continue;
                }
                // Only authenticated fresh process pulses renew the lease.
                if let Body::Beat(at) = &frame.body {
                    if *at > last_beat && at.abs_diff(crate::state::unix_now()) < HEARTBEAT_TIMEOUT_SECS {
                        last_beat = *at;
                        last = tokio::time::Instant::now();
                    }
                }
                match handle_event_frame(core, frame) {
                    Ok(()) => {}
                    Err(()) => {
                        core.invalidate();
                        resync(core, client, prefix, key).await?;
                        last = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(last + timeout) => {
                return Err(());
            }
            _ = expire.tick() => {
                core.expire_due();
            }
        }
    }
}

fn handle_event_frame(core: &ReplicaCore, frame: Frame) -> Result<(), ()> {
    match frame.body {
        Body::Event(change) => match core.apply_change(frame.boot, frame.revision, change.into()) {
            Ok(_) => Ok(()),
            Err(()) => Err(()),
        },
        Body::Beat(_) => core.on_beat(frame.boot, frame.revision),
        Body::Snapshot(_) => Err(()),
    }
}

async fn resync(
    core: &ReplicaCore,
    client: &async_nats::Client,
    prefix: &str,
    key: &[u8],
) -> Result<(), ()> {
    // Sign the unique reply subject in both directions. A recorded snapshot
    // cannot authorize another bootstrap or be injected as an ordinary event.
    let inbox = client.new_inbox();
    let correlation = format!("{prefix}/{inbox}");
    let mut rx = client.subscribe(inbox.clone()).await.map_err(|_| ())?;
    client
        .publish_with_reply(
            snapshot_subject(prefix),
            inbox,
            sign(key, correlation.as_bytes()).into(),
        )
        .await
        .map_err(|_| ())?;
    let resp = tokio::time::timeout(Duration::from_secs(3), rx.next())
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    let frame = decode(key, &resp.payload).ok_or(())?;
    if frame.namespace != correlation {
        return Err(());
    }
    let Body::Snapshot(visits) = frame.body else {
        return Err(());
    };
    if !core.apply_snapshot(frame.boot, frame.revision, visits) {
        return Err(());
    }
    Ok(())
}

/// Channel pair for a new Source publisher.
pub fn source_channel() -> (mpsc::Sender<Out>, mpsc::Receiver<Out>) {
    mpsc::channel(CHANGE_CAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame() -> Frame {
        Frame {
            namespace: "ns".into(),
            boot: Uuid::nil(),
            revision: 3,
            body: Body::Beat(crate::state::unix_now()),
        }
    }

    #[test]
    fn hmac_roundtrip_and_tamper() {
        let key = b"secret";
        let bytes = encode(key, &sample_frame()).unwrap();
        let got = decode(key, &bytes).unwrap();
        assert_eq!(got, sample_frame());

        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(decode(key, &bad).is_none());

        let mut body_tamper = bytes.clone();
        if let Some(b) = body_tamper.get_mut(0) {
            *b ^= 0x01;
        }
        assert!(decode(key, &body_tamper).is_none());
    }

    #[test]
    fn namespace_is_inside_authenticated_payload() {
        let key = b"k";
        let mut frame = sample_frame();
        let bytes = encode(key, &frame).unwrap();
        // Re-decoding yields the namespace; swapping namespace requires valid MAC.
        frame.namespace = "other".into();
        let other = encode(key, &frame).unwrap();
        assert_ne!(bytes, other);
        let decoded = decode(key, &bytes).unwrap();
        assert_eq!(decoded.namespace, "ns");
    }

    #[test]
    fn event_snapshot_correlation_fields() {
        let key = b"k";
        let boot = Uuid::new_v4();
        let event = Frame {
            namespace: "p".into(),
            boot,
            revision: 2,
            body: Body::Event(WireChange::Remove { id: "1".into() }),
        };
        let snap = Frame {
            namespace: "p".into(),
            boot,
            revision: 2,
            body: Body::Snapshot(vec![Visit {
                id: "1".into(),
                subject: "s".into(),
                instance: "i".into(),
                zone: "z".into(),
                until: 1,
            }]),
        };
        let e = decode(key, &encode(key, &event).unwrap()).unwrap();
        let s = decode(key, &encode(key, &snap).unwrap()).unwrap();
        assert_eq!(e.boot, s.boot);
        assert_eq!(e.revision, s.revision);
        assert_eq!(e.namespace, s.namespace);
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::{Replica, Source};

    #[tokio::test]
    #[ignore = "requires disposable NATS on loopback"]
    async fn restore_and_expire() {
        let url = std::env::var("PRESENCE_TEST_NATS").unwrap();
        assert!(url.starts_with("nats://127.0.0.1:"));
        let prefix = format!("test.{}", Uuid::new_v4().simple());
        let key = vec![9; 32];
        let replica = Replica::default();
        let source = Source::default();
        let mut visit = Visit {
            id: "v".into(),
            subject: "s".into(),
            instance: "i".into(),
            zone: "first".into(),
            until: crate::state::unix_now() + 120,
        };
        source.set(visit.clone());
        let publisher = tokio::spawn(source.clone().publish(
            url.clone(),
            prefix.clone(),
            key.clone(),
        ));
        let client = async_nats::connect(&url).await.unwrap();
        let mut snapshots = client.subscribe(snapshot_subject(&prefix)).await.unwrap();
        let mut changes = replica.subscribe("s");
        let follower = tokio::spawn(replica.clone().follow(
            url.clone(),
            prefix.clone(),
            key.clone(),
        ));
        async fn wait(r: &Replica, zone: &str, seconds: u64) {
            tokio::time::timeout(Duration::from_secs(seconds), async {
                while r
                    .visits("s")
                    .first()
                    .map(|v| v.zone.as_str())
                    .unwrap_or_default()
                    != zone
                {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap();
        }
        wait(&replica, "first", 6).await;
        changes.borrow_and_update();
        while tokio::time::timeout(Duration::from_millis(100), snapshots.next())
            .await
            .is_ok()
        {}
        visit.zone = "second".into();
        source.set(visit.clone());
        wait(&replica, "second", 3).await;
        assert!(changes.has_changed().unwrap());
        let boot = source.core.auth.lock().unwrap().boot;
        // Synthetic skipped revision must cause a correlated snapshot, never adoption.
        let gap = Frame {
            namespace: prefix.clone(),
            boot,
            revision: 4,
            body: Body::Event(WireChange::Remove { id: "v".into() }),
        };
        client
            .publish(events_subject(&prefix), encode(&key, &gap).unwrap().into())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(4), snapshots.next())
                .await
                .unwrap()
                .is_some()
        );
        wait(&replica, "second", 4).await;
        publisher.abort();
        let _ = publisher.await;
        let replacement = Source::default();
        visit.zone = "restart".into();
        replacement.set(visit.clone());
        let next = tokio::spawn(replacement.publish(url.clone(), prefix.clone(), key.clone()));
        wait(&replica, "restart", 8).await;
        next.abort();
        let _ = next.await;
        // Bad traffic cannot keep a dead publisher alive.
        let noise = tokio::spawn(async move {
            loop {
                client
                    .publish(events_subject(&prefix), "junk".into())
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        wait(&replica, "", 18).await;
        noise.abort();
        follower.abort();
    }
}
