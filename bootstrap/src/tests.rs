use super::*;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const SCOPE: &str = "region-west";
const GAME: &str = "arena";
const RELEASE: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ISSUER: &str = "issuer-a";
const RUN: &str = "run-1";

static CACHE_SEQ: AtomicU64 = AtomicU64::new(1);

struct Keys {
    pair: Ed25519KeyPair,
}

fn keys() -> Keys {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
    Keys { pair }
}

fn payload(revision: u64, expiry: u64, endpoints: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "scope": SCOPE,
        "game": GAME,
        "release": RELEASE,
        "revision": revision,
        "expiry": expiry,
        "endpoints": endpoints,
    }))
    .unwrap()
}

fn sign(keys: &Keys, payload: &[u8]) -> Vec<u8> {
    keys.pair.sign(payload).as_ref().to_vec()
}

fn verifier(keys: &Keys) -> RegionalVerifier {
    RegionalVerifier::new(keys.pair.public_key().as_ref(), SCOPE, GAME, RELEASE).unwrap()
}

fn cache_path() -> PathBuf {
    let n = CACHE_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("multiplayer-bootstrap-cache-{n}.bin"))
}

fn recovery() -> Recovery {
    Recovery::new(ISSUER, SCOPE, RUN).unwrap()
}

fn snap(generation: u64, revision: u64, expiry: u64) -> StreamSnapshot {
    StreamSnapshot {
        issuer: ISSUER.into(),
        scope: SCOPE.into(),
        run: RUN.into(),
        generation,
        revision,
        expiry,
    }
}

fn ev(generation: u64, revision: u64, expiry: u64, last_event: bool) -> StreamEvent {
    StreamEvent {
        issuer: ISSUER.into(),
        scope: SCOPE.into(),
        run: RUN.into(),
        generation,
        revision,
        expiry,
        last_event,
    }
}

#[test]
fn verifies_signed_list_and_rejects_payload_or_signature_tampering() {
    let keys = keys();
    let mut v = verifier(&keys);
    let body = payload(1, 100, &["https://play.example/r", "wss://play.example/s"]);
    let sig = sign(&keys, &body);
    let list = v.verify(&body, &sig, 10).unwrap();
    assert_eq!(list.revision, 1);
    assert_eq!(list.endpoints.len(), 2);

    let mut tampered = body.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 0x01;
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&tampered, &sig, 10), Err(Error::BadSignature));

    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0xff;
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&body, &bad_sig, 10), Err(Error::BadSignature));
}

#[test]
fn rejects_reserialized_payload_with_original_signature() {
    let keys = keys();
    let body = payload(1, 100, &["https://play.example/r"]);
    let sig = sign(&keys, &body);
    let pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&body).unwrap())
        .unwrap();
    assert_ne!(pretty, body);
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&pretty, &sig, 10), Err(Error::BadSignature));
}

#[test]
fn rejects_replay_and_rollback() {
    let keys = keys();
    let mut v = verifier(&keys);
    let body = payload(4, 100, &["https://play.example/r"]);
    let sig = sign(&keys, &body);
    v.verify(&body, &sig, 10).unwrap();
    assert_eq!(v.verify(&body, &sig, 10), Err(Error::Replay));

    let older = payload(3, 100, &["https://play.example/r"]);
    let older_sig = sign(&keys, &older);
    assert_eq!(v.verify(&older, &older_sig, 10), Err(Error::Rollback));

    let newer = payload(5, 120, &["wss://play.example/s"]);
    let newer_sig = sign(&keys, &newer);
    assert_eq!(v.verify(&newer, &newer_sig, 10).unwrap().revision, 5);
}

#[test]
fn rejects_scope_game_and_release_mismatch() {
    let keys = keys();
    let cases = [
        json!({"scope":"other","game":GAME,"release":RELEASE,"revision":1,"expiry":100,"endpoints":["https://play.example/r"]}),
        json!({"scope":SCOPE,"game":"other","release":RELEASE,"revision":1,"expiry":100,"endpoints":["https://play.example/r"]}),
        json!({"scope":SCOPE,"game":GAME,"release":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","revision":1,"expiry":100,"endpoints":["https://play.example/r"]}),
    ];
    let expected = [Error::ScopeMismatch, Error::GameMismatch, Error::ReleaseMismatch];
    for (value, err) in cases.into_iter().zip(expected) {
        let body = serde_json::to_vec(&value).unwrap();
        let sig = sign(&keys, &body);
        let mut v = verifier(&keys);
        assert_eq!(v.verify(&body, &sig, 10), Err(err));
    }
}

#[test]
fn rejects_non_https_wss_credentials_queries_and_fragments() {
    let keys = keys();
    let bad = [
        "http://play.example/r",
        "ws://play.example/s",
        "https://user:pass@play.example/r",
        "wss://play.example/s?token=1",
        "https://play.example/r#frag",
        "https:///missing-host",
        "HTTPS://play.example/r",
    ];
    for url in bad {
        let body = payload(1, 100, &[url]);
        let sig = sign(&keys, &body);
        let mut v = verifier(&keys);
        assert_eq!(v.verify(&body, &sig, 10), Err(Error::InvalidEndpoint), "{url}");
        assert_eq!(validate_endpoint(url), Err(Error::InvalidEndpoint));
    }
    assert!(validate_endpoint("https://play.example/r").is_ok());
    assert!(validate_endpoint("wss://play.example/s").is_ok());
    assert!(validate_endpoint("https://play.example").is_ok());
    assert!(validate_endpoint("wss://play.example").is_ok());
}

#[test]
fn rejects_malformed_hosts_ports_paths_and_reserved_encodings() {
    let bad = [
        "https://play.example:abc/r",
        "https://play.example:99999/r",
        "https://play.example:0/r",
        "https://play.example:/r",
        "https://[::1/r",
        "https://play..example/r",
        "https://-play.example/r",
        "https://play.example./r",
        "https://play.example/../r",
        "https://play.example/./r",
        "https://play.example/a/../../r",
        "https://play.example/%2e%2e/r",
        "https://play.example/%2E%2E/r",
        "https://play.example/%2fsecret",
        "https://play.example/r%3ftoken=1",
        "https://user%40play.example/r",
        "https://play.example/r%23frag",
        "https://play.example/r%5c..",
        "https://play.example/%00r",
        "wss://play.example:65536/s",
        "ftp://play.example/r",
    ];
    for url in bad {
        assert_eq!(validate_endpoint(url), Err(Error::InvalidEndpoint), "{url}");
        let keys = keys();
        let body = payload(1, 100, &[url]);
        let sig = sign(&keys, &body);
        let mut v = verifier(&keys);
        assert_eq!(v.verify(&body, &sig, 10), Err(Error::InvalidEndpoint), "{url}");
    }
    assert!(validate_endpoint("https://play.example:8443/r").is_ok());
    assert!(validate_endpoint("wss://[::1]/s").is_ok());
    assert!(validate_endpoint("https://127.0.0.1/r").is_ok());
    assert!(validate_endpoint("wss://[::1]:8443/s").is_ok());
}

#[test]
fn rejects_expired_list_against_supplied_timestamp() {
    let keys = keys();
    let body = payload(1, 50, &["https://play.example/r"]);
    let sig = sign(&keys, &body);
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&body, &sig, 50), Err(Error::Expired));
    let mut v = verifier(&keys);
    assert!(v.verify(&body, &sig, 49).is_ok());
}

#[test]
fn enforces_payload_and_list_bounds_before_accepting() {
    let keys = keys();
    let huge = vec![b'x'; MAX_PAYLOAD_BYTES + 1];
    let sig = vec![0u8; SIGNATURE_LEN];
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&huge, &sig, 10), Err(Error::PayloadTooLarge));

    let mut urls = Vec::new();
    for i in 0..(MAX_ENDPOINTS + 1) {
        urls.push(format!("https://play.example/r{i}"));
    }
    let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    let body = payload(1, 100, &refs);
    let signed = sign(&keys, &body);
    let mut v = verifier(&keys);
    assert_eq!(v.verify(&body, &signed, 10), Err(Error::ListTooLarge));
}

#[test]
fn disk_cache_revalidates_signature_expiry_identity_and_revision() {
    let keys = keys();
    let path = cache_path();
    let body = payload(2, 80, &["https://play.example/r", "wss://play.example/s"]);
    let sig = sign(&keys, &body);
    let v = verifier(&keys);
    v.store_cache(&path, &body, &sig).unwrap();

    let mut loader = verifier(&keys);
    let list = loader.load_cache(&path, 10).unwrap();
    assert_eq!(list.revision, 2);

    let mut expired = verifier(&keys);
    assert_eq!(expired.load_cache(&path, 80), Err(Error::Expired));

    let mut blob = std::fs::read(&path).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    std::fs::write(&path, &blob).unwrap();
    let mut tampered = verifier(&keys);
    assert_eq!(tampered.load_cache(&path, 10), Err(Error::BadSignature));

    v.store_cache(&path, &body, &sig).unwrap();
    let mut mismatch = RegionalVerifier::new(
        keys.pair.public_key().as_ref(),
        "other-scope",
        GAME,
        RELEASE,
    )
    .unwrap();
    assert_eq!(mismatch.load_cache(&path, 10), Err(Error::ScopeMismatch));

    let mut replay = verifier(&keys);
    replay.load_cache(&path, 10).unwrap();
    assert_eq!(replay.load_cache(&path, 10), Err(Error::Replay));

    let older = payload(1, 90, &["https://play.example/r"]);
    let older_sig = sign(&keys, &older);
    let older_path = cache_path();
    v.store_cache(&older_path, &older, &older_sig).unwrap();
    let mut rollback = verifier(&keys);
    rollback.verify(&body, &sig, 10).unwrap();
    assert_eq!(rollback.load_cache(&older_path, 10), Err(Error::Rollback));

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&older_path);
}

#[test]
fn cache_same_revision_restarts_with_fresh_verifier_and_rejects_live_replay() {
    let keys = keys();
    let path = cache_path();
    let body = payload(7, 100, &["https://play.example/r"]);
    let sig = sign(&keys, &body);
    let mut live = verifier(&keys);
    live.verify(&body, &sig, 10).unwrap();
    live.store_cache(&path, &body, &sig).unwrap();

    assert_eq!(live.load_cache(&path, 10), Err(Error::Replay));
    assert_eq!(live.verify(&body, &sig, 10), Err(Error::Replay));

    let mut restarted = verifier(&keys);
    let list = restarted.load_cache(&path, 10).unwrap();
    assert_eq!(list.revision, 7);
    assert_eq!(restarted.accepted_revision(), Some(7));
    assert_eq!(restarted.load_cache(&path, 10), Err(Error::Replay));

    let newer = payload(8, 120, &["wss://play.example/s"]);
    let newer_sig = sign(&keys, &newer);
    assert_eq!(restarted.verify(&newer, &newer_sig, 10).unwrap().revision, 8);
    assert_eq!(live.verify(&newer, &newer_sig, 10).unwrap().revision, 8);
    assert_eq!(live.verify(&newer, &newer_sig, 10), Err(Error::Replay));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn disk_cache_rejects_oversized_file_before_unbounded_read() {
    let keys = keys();
    let path = cache_path();
    std::fs::write(&path, vec![0u8; MAX_CACHE_BYTES + 1]).unwrap();
    let mut loader = verifier(&keys);
    assert_eq!(loader.load_cache(&path, 10), Err(Error::Cache));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn subscribe_before_snapshot_buffers_and_deduplicates_overlap() {
    let mut r = recovery();
    assert_eq!(r.snapshot(snap(1, 1, 100), 10), Err(Error::NotSubscribed));
    assert_eq!(r.event(ev(1, 2, 100, false), 10), Err(Error::NotSubscribed));
    r.subscribe().unwrap();
    assert_eq!(
        r.event(ev(1, 2, 100, false), 10).unwrap(),
        RecoveryAction::Buffered
    );
    assert_eq!(
        r.event(ev(1, 2, 100, false), 10).unwrap(),
        RecoveryAction::Duplicate
    );
    assert_eq!(
        r.event(ev(1, 3, 100, false), 10).unwrap(),
        RecoveryAction::Buffered
    );
    assert_eq!(r.overlap_len(), 2);
    assert_eq!(
        r.snapshot(snap(1, 1, 100), 10).unwrap(),
        RecoveryAction::Applied { revision: 3 }
    );
    assert_eq!(r.revision(), 3);
    assert_eq!(
        r.event(ev(1, 3, 100, false), 11).unwrap(),
        RecoveryAction::Duplicate
    );
    assert_eq!(
        r.event(ev(1, 4, 100, false), 11).unwrap(),
        RecoveryAction::Applied { revision: 4 }
    );
}

#[test]
fn sequence_gap_requests_one_resnapshot() {
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 100), 10).unwrap();
    assert_eq!(
        r.event(ev(1, 3, 100, false), 11).unwrap(),
        RecoveryAction::NeedSnapshot
    );
    r.subscribe().unwrap();
    assert_eq!(
        r.snapshot(snap(1, 3, 100), 12).unwrap(),
        RecoveryAction::Applied { revision: 3 }
    );
    assert_eq!(r.resnapshots_used(), 1);
    assert_eq!(r.revision(), 3);
}

#[test]
fn generation_restart_requires_resnapshot() {
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 100), 10).unwrap();
    r.event(ev(1, 2, 100, false), 11).unwrap();
    assert_eq!(
        r.event(ev(2, 1, 120, false), 12).unwrap(),
        RecoveryAction::NeedSnapshot
    );
    r.subscribe().unwrap();
    assert_eq!(
        r.snapshot(snap(2, 1, 120), 13).unwrap(),
        RecoveryAction::Applied { revision: 1 }
    );
    assert_eq!(r.generation(), Some(2));
    assert_eq!(
        r.event(ev(1, 3, 100, false), 14),
        Err(Error::StaleGeneration)
    );
}

#[test]
fn overlap_overflow_is_bounded_at_cap() {
    let mut r = recovery();
    r.subscribe().unwrap();
    for revision in 1..=OVERLAP_CAP as u64 {
        assert_eq!(
            r.event(ev(1, revision, 100, false), 10).unwrap(),
            RecoveryAction::Buffered
        );
    }
    assert_eq!(r.overlap_len(), OVERLAP_CAP);
    assert_eq!(
        r.event(ev(1, OVERLAP_CAP as u64 + 1, 100, false), 10).unwrap(),
        RecoveryAction::Closed(CloseReason::Overflow)
    );

    let mut live = recovery();
    live.subscribe().unwrap();
    live.snapshot(snap(1, 1, 100), 10).unwrap();
    live.event(ev(1, 4, 100, false), 11).unwrap();
    assert_eq!(live.overlap_len(), 1);
    for revision in 5..(5 + OVERLAP_CAP as u64) {
        let _ = live.event(ev(1, revision, 100, false), 11);
    }
    assert!(live.overlap_len() <= OVERLAP_CAP);
}

#[test]
fn last_event_expiry_closes_grant_without_timers() {
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 40), 10).unwrap();
    assert_eq!(r.deadline(), Some(40));
    assert_eq!(
        r.event(ev(1, 2, 50, true), 11).unwrap(),
        RecoveryAction::Applied { revision: 2 }
    );
    assert_eq!(r.deadline(), Some(50));
    assert_eq!(r.expire(49).unwrap(), RecoveryAction::Duplicate);
    assert_eq!(
        r.expire(50).unwrap(),
        RecoveryAction::Closed(CloseReason::LastEvent)
    );
    assert_eq!(r.phase_closed(), Some(CloseReason::LastEvent));
    assert_eq!(
        r.event(ev(1, 3, 60, false), 50).unwrap(),
        RecoveryAction::Closed(CloseReason::LastEvent)
    );
}

#[test]
fn lost_final_event_still_closes_at_grant_expiry() {
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 30), 10).unwrap();
    assert_eq!(
        r.expire(30).unwrap(),
        RecoveryAction::Closed(CloseReason::Expired)
    );
}

#[test]
fn single_resnapshot_enforcement() {
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 100), 10).unwrap();
    assert_eq!(
        r.event(ev(1, 3, 100, false), 11).unwrap(),
        RecoveryAction::NeedSnapshot
    );
    r.snapshot(snap(1, 3, 100), 12).unwrap();
    assert_eq!(r.resnapshots_used(), 1);
    assert_eq!(
        r.event(ev(1, 5, 100, false), 13).unwrap(),
        RecoveryAction::Closed(CloseReason::RecoveryExhausted)
    );
    assert_eq!(
        r.snapshot(snap(1, 5, 100), 14).unwrap(),
        RecoveryAction::Closed(CloseReason::RecoveryExhausted)
    );
}

#[test]
fn identity_fields_are_validated_on_events_and_snapshots() {
    let mut r = recovery();
    r.subscribe().unwrap();
    let mut bad = snap(1, 1, 100);
    bad.issuer = "other".into();
    assert_eq!(r.snapshot(bad, 10), Err(Error::IdentityMismatch));
    let mut bad_event = ev(1, 2, 100, false);
    bad_event.run = "other-run".into();
    assert_eq!(r.event(bad_event, 10), Err(Error::IdentityMismatch));
    let mut bad_scope = ev(1, 2, 100, false);
    bad_scope.scope = "other-scope".into();
    assert_eq!(r.event(bad_scope, 10), Err(Error::IdentityMismatch));
}

#[test]
fn recovery_is_event_driven_with_no_idle_polling() {
    let src = include_str!("lib.rs");
    for needle in [
        "thread::sleep",
        "std::thread",
        "std::time",
        "sleep(",
        "poll(",
        "interval(",
        "recv_timeout",
    ] {
        assert!(
            !src.contains(needle),
            "idle polling primitive present: {needle}"
        );
    }
    let mut r = recovery();
    r.subscribe().unwrap();
    r.snapshot(snap(1, 1, 100), 10).unwrap();
    let before = r.clone();
    assert_eq!(r.revision(), before.revision());
    assert_eq!(r.deadline(), before.deadline());
    assert_eq!(r.overlap_len(), 0);
    assert_eq!(r.phase_closed(), None);
}
