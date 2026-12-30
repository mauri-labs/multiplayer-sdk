//! Live cascade path comparison. Opaque `quality:*` signals stay off the
//! broker wire format and never enter the simulation. Capability is the
//! optional top-level `qualityV1` flag on an `rtc:` answer, never a
//! standalone signal.

use serde_json::Value;
use std::time::{Duration, Instant};

pub(super) const QUALITY_V1: &str = "qualityV1";
pub(super) const BUDGET: Duration = Duration::from_millis(1000);
pub(super) const SAMPLES: usize = 3;
const MISSING_PENALTY_MS: u32 = 100;
const RELAY_MARGIN_MS: u32 = 25;
const MIN_RELAY_SAMPLES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Path {
    Direct,
    Relay,
}

impl Path {
    fn code(self) -> char {
        match self {
            Self::Direct => 'd',
            Self::Relay => 'r',
        }
    }

    fn parse(code: &str) -> Option<Self> {
        match code {
            "d" => Some(Self::Direct),
            "r" => Some(Self::Relay),
            _ => None,
        }
    }

    fn slot(self) -> usize {
        match self {
            Self::Direct => 0,
            Self::Relay => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Request,
    Answer,
}

impl Kind {
    fn code(self) -> char {
        match self {
            Self::Request => 'q',
            Self::Answer => 'a',
        }
    }

    fn parse(code: &str) -> Option<Self> {
        match code {
            "q" => Some(Self::Request),
            "a" => Some(Self::Answer),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Probe {
    pub kind: Kind,
    pub path: Path,
    pub index: u8,
}

pub(super) fn is_quality_text(text: &str) -> bool {
    text.starts_with("quality:")
}

/// Arena `signal` frames start with field 1 / kind 8. Ordinary match packets
/// use other kinds, so the hot path can skip a full signal decode.
pub(super) fn signal_frame_prefix(bytes: &[u8]) -> bool {
    matches!(bytes, [0x08, 8, ..])
}

fn rtc_body(text: &str) -> Option<Value> {
    serde_json::from_str(text.strip_prefix("rtc:")?).ok()
}

fn is_rtc_answer(value: &Value) -> bool {
    value
        .get("description")
        .and_then(|description| description.get("type"))
        .and_then(Value::as_str)
        == Some("answer")
}

/// Attach top-level `qualityV1: true` beside `description` on an rtc answer.
pub(super) fn with_answer_quality_v1(text: &str) -> String {
    let Some(mut value) = rtc_body(text) else {
        return text.to_string();
    };
    if !is_rtc_answer(&value) {
        return text.to_string();
    }
    let Some(object) = value.as_object_mut() else {
        return text.to_string();
    };
    object.insert(QUALITY_V1.to_string(), Value::Bool(true));
    format!("rtc:{value}")
}

/// Hosts recognize the optional flag only on an `rtc:` answer.
pub(super) fn answer_has_quality_v1(text: &str) -> bool {
    let Some(value) = rtc_body(text) else {
        return false;
    };
    is_rtc_answer(&value) && value.get(QUALITY_V1) == Some(&Value::Bool(true))
}

pub(super) fn parse_probe(text: &str) -> Option<Probe> {
    let rest = text.strip_prefix("quality:")?;
    let mut parts = rest.split(':');
    let kind = Kind::parse(parts.next()?)?;
    let path = Path::parse(parts.next()?)?;
    let index = parts.next()?;
    if parts.next().is_some() || index.len() != 1 {
        return None;
    }
    let index = index.parse::<u8>().ok()?;
    if usize::from(index) >= SAMPLES {
        return None;
    }
    Some(Probe { kind, path, index })
}

pub(super) fn format_probe(kind: Kind, path: Path, index: u8) -> String {
    format!("quality:{}:{}:{index}", kind.code(), path.code())
}

/// Median uses the upper middle after sorting. Missing samples add 100 ms
/// each. No samples scores as infinity (`None`).
pub(super) fn score(samples: &[Option<u32>; SAMPLES]) -> Option<u32> {
    let mut values: Vec<u32> = samples.iter().copied().flatten().collect();
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let median = values[values.len() / 2];
    let spread = (values[values.len() - 1] - values[0]) / 2;
    let missing = (SAMPLES - values.len()) as u32;
    Some(
        median
            .saturating_add(spread)
            .saturating_add(missing.saturating_mul(MISSING_PENALTY_MS)),
    )
}

/// Prefer direct unless relay is permitted, has at least two samples, and
/// beats the direct score by more than 25 ms.
pub(super) fn prefer_direct(
    direct: &[Option<u32>; SAMPLES],
    relay: &[Option<u32>; SAMPLES],
    relay_allowed: bool,
) -> bool {
    if !relay_allowed {
        return true;
    }
    let relay_samples = relay.iter().flatten().count();
    if relay_samples < MIN_RELAY_SAMPLES {
        return true;
    }
    match (score(relay), score(direct)) {
        (Some(relay_score), Some(direct_score)) => {
            relay_score.saturating_add(RELAY_MARGIN_MS) >= direct_score
        }
        (Some(_), None) => false,
        _ => true,
    }
}

#[derive(Clone, Debug)]
pub(super) struct HostCompare {
    capable: bool,
    started: bool,
    decided: Option<bool>,
    sent: [[Option<Instant>; SAMPLES]; 2],
    rtt: [[Option<u32>; SAMPLES]; 2],
}

impl Default for HostCompare {
    fn default() -> Self {
        Self {
            capable: false,
            started: false,
            decided: None,
            sent: [[None; SAMPLES]; 2],
            rtt: [[None; SAMPLES]; 2],
        }
    }
}

impl HostCompare {
    pub(super) fn mark_capable(&mut self) {
        if self.decided.is_none() {
            self.capable = true;
        }
    }

    pub(super) fn capable(&self) -> bool {
        self.capable
    }

    pub(super) fn started(&self) -> bool {
        self.started
    }

    pub(super) fn decided(&self) -> Option<bool> {
        self.decided
    }

    pub(super) fn start(&mut self) {
        if !self.started && self.decided.is_none() {
            self.started = true;
        }
    }

    pub(super) fn mark_sent(&mut self, path: Path, index: u8, at: Instant) {
        if let Some(slot) = self.sent[path.slot()].get_mut(usize::from(index)) {
            if slot.is_none() {
                *slot = Some(at);
            }
        }
    }

    pub(super) fn on_answer(&mut self, path: Path, index: u8, now: Instant) -> bool {
        if !self.started || self.decided.is_some() {
            return false;
        }
        let index = usize::from(index);
        if index >= SAMPLES || self.rtt[path.slot()][index].is_some() {
            return false;
        }
        let Some(sent) = self.sent[path.slot()][index] else {
            return false;
        };
        let rtt = u32::try_from(now.saturating_duration_since(sent).as_millis()).unwrap_or(u32::MAX);
        self.rtt[path.slot()][index] = Some(rtt);
        true
    }

    pub(super) fn echoes(&self) -> usize {
        self.rtt.iter().flatten().flatten().count()
    }

    pub(super) fn complete(&self) -> bool {
        self.echoes() == SAMPLES * 2
    }

    pub(super) fn decide(&mut self, relay_allowed: bool) -> bool {
        if let Some(direct) = self.decided {
            return direct;
        }
        let direct = prefer_direct(&self.rtt[0], &self.rtt[1], relay_allowed);
        self.decided = Some(direct);
        direct
    }

    pub(super) fn abort(&mut self) {
        if self.decided.is_none() {
            self.decided = Some(false);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct GuestEcho {
    echoed: [[bool; SAMPLES]; 2],
}

impl GuestEcho {
    /// Echo a request once, and only when it arrived on the named path.
    pub(super) fn on_request(&mut self, probe: Probe, source: Path) -> Option<Probe> {
        if probe.kind != Kind::Request || probe.path != source {
            return None;
        }
        let index = usize::from(probe.index);
        if index >= SAMPLES || self.echoed[source.slot()][index] {
            return None;
        }
        self.echoed[source.slot()][index] = true;
        Some(Probe {
            kind: Kind::Answer,
            path: probe.path,
            index: probe.index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_strings_are_exact_and_reject_malformed_indexes() {
        assert_eq!(
            format_probe(Kind::Request, Path::Direct, 0),
            "quality:q:d:0"
        );
        assert_eq!(
            format_probe(Kind::Answer, Path::Relay, 2),
            "quality:a:r:2"
        );
        assert_eq!(
            parse_probe("quality:q:d:0"),
            Some(Probe {
                kind: Kind::Request,
                path: Path::Direct,
                index: 0
            })
        );
        assert_eq!(
            parse_probe("quality:a:r:1"),
            Some(Probe {
                kind: Kind::Answer,
                path: Path::Relay,
                index: 1
            })
        );
        assert!(parse_probe("quality:q:d:3").is_none());
        assert!(parse_probe("quality:q:d:00").is_none());
        assert!(parse_probe("quality:v1").is_none());
        assert!(is_quality_text("quality:v1"));
        assert!(is_quality_text("quality:q:d:0"));
        assert!(signal_frame_prefix(&[0x08, 8, 0xa2, 0x01, 0x01]));
        assert!(!signal_frame_prefix(&[0x08, 4, 0x38, 0x01]));
    }

    #[test]
    fn rtc_answer_carries_quality_v1_and_rejects_standalone_or_offer_flags() {
        let answer = r#"rtc:{"description":{"sdp":"v=0","type":"answer"}}"#;
        let marked = with_answer_quality_v1(answer);
        assert!(answer_has_quality_v1(&marked));
        assert!(!answer_has_quality_v1(answer));
        let parsed: Value = serde_json::from_str(marked.strip_prefix("rtc:").unwrap()).unwrap();
        assert_eq!(parsed["description"]["type"], "answer");
        assert_eq!(parsed["qualityV1"], true);

        let offer = r#"rtc:{"description":{"sdp":"v=0","type":"offer"}}"#;
        assert_eq!(with_answer_quality_v1(offer), offer);
        assert!(!answer_has_quality_v1(
            r#"rtc:{"description":{"sdp":"v=0","type":"offer"},"qualityV1":true}"#
        ));
        assert!(!answer_has_quality_v1(
            r#"rtc:{"candidate":null,"qualityV1":true}"#
        ));
        assert!(!answer_has_quality_v1("quality:v1"));
        assert!(!answer_has_quality_v1(
            r#"rtc:{"description":{"sdp":"v=0","type":"answer"},"qualityV1":"true"}"#
        ));
    }

    #[test]
    fn score_uses_upper_middle_median_and_half_range() {
        assert_eq!(score(&[Some(10), Some(20), Some(30)]), Some(30));
        assert_eq!(score(&[Some(10), Some(40), None]), Some(40 + 15 + 100));
        assert_eq!(score(&[Some(12), None, None]), Some(12 + 200));
        assert_eq!(score(&[None, None, None]), None);
    }

    #[test]
    fn loss_and_jitter_penalize_the_weaker_path() {
        let stable = [Some(20), Some(22), Some(21)];
        let jittery = [Some(10), Some(80), Some(12)];
        assert_eq!(score(&stable), Some(21 + 1));
        assert_eq!(score(&jittery), Some(12 + 35));
        assert!(prefer_direct(&stable, &jittery, true));

        let lost_direct = [Some(18), None, None];
        let relay = [Some(40), Some(42), Some(41)];
        assert_eq!(score(&lost_direct), Some(18 + 200));
        assert_eq!(score(&relay), Some(41 + 1));
        assert!(!prefer_direct(&lost_direct, &relay, true));
    }

    #[test]
    fn prefer_direct_unless_relay_is_clearly_better_and_never_if_prohibited() {
        let direct = [Some(80), Some(82), Some(81)];
        let close_relay = [Some(60), Some(61), Some(62)];
        let better_relay = [Some(20), Some(22), Some(21)];
        assert!(prefer_direct(&direct, &close_relay, true));
        assert!(!prefer_direct(&direct, &better_relay, true));
        assert!(prefer_direct(&direct, &better_relay, false));

        let one_relay = [Some(10), None, None];
        assert!(prefer_direct(&direct, &one_relay, true));
        assert!(!prefer_direct(&[None, None, None], &better_relay, true));
        assert!(prefer_direct(&[None, None, None], &[None, None, None], true));
    }

    #[test]
    fn guest_echoes_once_on_the_source_path() {
        let mut guest = GuestEcho::default();
        let request = parse_probe("quality:q:d:0").unwrap();
        assert!(guest.on_request(request, Path::Relay).is_none());
        let answer = guest.on_request(request, Path::Direct).unwrap();
        assert_eq!(format_probe(answer.kind, answer.path, answer.index), "quality:a:d:0");
        assert!(guest.on_request(request, Path::Direct).is_none());
        let relay = parse_probe("quality:q:r:2").unwrap();
        let echoed = guest.on_request(relay, Path::Relay).unwrap();
        assert_eq!(format_probe(echoed.kind, echoed.path, echoed.index), "quality:a:r:2");
    }

    #[test]
    fn live_handshake_echoes_paired_probes_and_decides_once() {
        let mut guest = GuestEcho::default();
        let mut host = HostCompare::default();
        host.mark_capable();
        host.start();
        let start = Instant::now();
        for index in 0..SAMPLES as u8 {
            for path in [Path::Direct, Path::Relay] {
                host.mark_sent(path, index, start);
                let request = parse_probe(&format_probe(Kind::Request, path, index)).unwrap();
                let wrong = if path == Path::Direct {
                    Path::Relay
                } else {
                    Path::Direct
                };
                assert!(guest.on_request(request, wrong).is_none());
                let answer = guest
                    .on_request(request, path)
                    .expect("guest echoes the source path once");
                assert_eq!(
                    format_probe(answer.kind, answer.path, answer.index),
                    format_probe(Kind::Answer, path, index)
                );
                assert!(host.on_answer(
                    answer.path,
                    answer.index,
                    start + Duration::from_millis(10 + u64::from(index)),
                ));
            }
        }
        assert!(host.complete());
        assert!(host.decide(true));
        assert_eq!(host.decided(), Some(true));
        assert!(!host.on_answer(Path::Direct, 0, start + Duration::from_millis(40)));
    }

    #[test]
    fn host_records_monotonic_rtt_once_and_falls_back_after_loss() {
        let mut host = HostCompare::default();
        host.mark_capable();
        host.start();
        let start = Instant::now();
        for path in [Path::Direct, Path::Relay] {
            for index in 0..3 {
                host.mark_sent(path, index, start);
            }
        }
        assert!(host.on_answer(Path::Direct, 0, start + Duration::from_millis(12)));
        assert!(!host.on_answer(Path::Direct, 0, start + Duration::from_millis(40)));
        assert!(host.on_answer(Path::Relay, 0, start + Duration::from_millis(8)));
        assert!(host.on_answer(Path::Relay, 1, start + Duration::from_millis(9)));
        assert!(!host.complete());
        assert!(!host.decide(true));
        assert_eq!(host.decided(), Some(false));
        assert!(!host.on_answer(Path::Direct, 1, start + Duration::from_millis(15)));
    }
}
