use bytes::Bytes;
use multiplayer_motion::{encode, Mask, Pose, MAX_ROSTER_SLOTS};
use std::future::Future;
use std::sync::OnceLock;

pub struct Frame<P> {
    pub revision: u64,
    /// Parent revision (encode baseline when a delta is present).
    previous: u64,
    /// Earliest revision whose poses match the encode baseline (`previous`).
    /// Idle frames extend this range so same-pose skips stay delta-safe.
    baseline_from: u64,
    /// Earliest revision that shares this frame's quantized poses / motion tick.
    poses_from: u64,
    roster_revision: u64,
    players: Vec<P>,
    poses: Vec<Pose>,
    motion_roster: u32,
    motion_tick: u32,
    delta: Bytes,
    /// Built only when `message` needs a resync roster.
    roster: OnceLock<Bytes>,
}

impl<P> Default for Frame<P> {
    fn default() -> Self {
        Self {
            revision: 0,
            previous: 0,
            baseline_from: 0,
            poses_from: 0,
            roster_revision: 0,
            players: vec![],
            poses: vec![],
            motion_roster: 0,
            motion_tick: 0,
            delta: Bytes::new(),
            roster: OnceLock::new(),
        }
    }
}

pub trait Replica: Sized {
    fn same_slot(&self, other: &Self) -> bool;
    fn position(&self) -> [f32; 3];
    fn roster(players: &[Self], roster: u32, tick: u32, poses: &[Pose]) -> Bytes;
    /// Wrap a packed motion delta for the transport outer message (e.g. Universe protobuf).
    fn motion(data: Bytes) -> Bytes;
}

/// Quantize world metres and radians to the motion codec grid (nearest cm and yaw byte).
/// Returns `None` when inputs are non-finite or cm coordinates are outside the packed i24 range.
pub fn quantize_position([x, z, yaw]: [f32; 3]) -> Option<Pose> {
    if !x.is_finite() || !z.is_finite() || !yaw.is_finite() {
        return None;
    }
    let x_cm = (x * 100.).round() as i32;
    let z_cm = (z * 100.).round() as i32;
    const I24_MIN: i32 = -(1 << 23);
    const I24_MAX: i32 = (1 << 23) - 1;
    if !(I24_MIN..=I24_MAX).contains(&x_cm) || !(I24_MIN..=I24_MAX).contains(&z_cm) {
        return None;
    }
    let yaw_u8 = (yaw / std::f32::consts::TAU * 256.)
        .round()
        .rem_euclid(256.) as i32 as u8;
    Some(Pose::new(x_cm, z_cm, yaw_u8))
}

impl<P: Replica> Frame<P> {
    pub fn next(&self, revision: u64, players: Vec<P>) -> Self {
        assert!(players.len() <= MAX_ROSTER_SLOTS);
        let same_roster = self.players.len() == players.len()
            && self
                .players
                .iter()
                .zip(&players)
                .all(|(a, b)| a.same_slot(b));

        // One pass: quantize poses and collect changed slots into a stack array.
        let mut poses = Vec::with_capacity(players.len());
        let mut changes = [(0u8, Pose::new(0, 0, 0)); MAX_ROSTER_SLOTS];
        let mut n_changes = 0usize;
        let collect = same_roster && self.revision != 0;

        for (i, p) in players.iter().enumerate() {
            let pose = quantize_position(p.position()).unwrap_or_else(|| {
                if same_roster && i < self.poses.len() {
                    self.poses[i]
                } else {
                    Pose::new(0, 0, 0)
                }
            });
            if collect && pose != self.poses[i] {
                changes[n_changes] = (i as u8, pose);
                n_changes += 1;
            }
            poses.push(pose);
        }

        let pose_unchanged = same_roster && n_changes == 0;

        let motion_roster = if same_roster {
            self.motion_roster
        } else if self.motion_roster == 0 {
            1
        } else {
            self.motion_roster.wrapping_add(1)
        };

        let motion_tick = if pose_unchanged {
            self.motion_tick
        } else if self.motion_tick == 0 {
            1
        } else {
            self.motion_tick.wrapping_add(1)
        };

        let mut roster_revision = if same_roster {
            self.roster_revision
        } else {
            revision
        };

        let poses_from = if pose_unchanged {
            self.poses_from
        } else {
            revision
        };

        let delta = if n_changes > 0 {
            Self::encode_motion_delta(
                motion_roster,
                self.motion_tick,
                motion_tick,
                &self.poses,
                &poses,
                &changes[..n_changes],
            )
            .unwrap_or_else(|| { roster_revision = revision; Bytes::new() })
        } else {
            Bytes::new()
        };

        Frame {
            revision,
            previous: self.revision,
            baseline_from: self.poses_from,
            poses_from,
            roster_revision,
            players,
            poses,
            motion_roster,
            motion_tick,
            delta,
            roster: OnceLock::new(),
        }
    }

    fn encode_motion_delta(
        roster: u32,
        base: u32,
        tick: u32,
        baseline: &[Pose],
        current: &[Pose],
        changes: &[(u8, Pose)],
    ) -> Option<Bytes> {
        let n = current.len();
        if changes.is_empty() || n == 0 || baseline.len() != n {
            return None;
        }
        // Mask has fixed stack storage for at most 255 slots.
        let mut mask = Mask::new(n);
        let mut buf = Vec::new();
        encode(&mut buf, &mut mask, roster, base, tick, n, baseline, changes).ok()?;
        Some(P::motion(Bytes::from(buf)))
    }

    pub fn message(&self, since: Option<u64>) -> Option<Bytes> {
        if since.is_some_and(|rev| rev >= self.revision) {
            return None;
        }
        if since.is_none_or(|rev| rev < self.roster_revision) {
            return self.resync_roster();
        }
        let since = since.unwrap();
        // Accept any revision in [baseline_from, previous]: idle same-pose frames share
        // the encode baseline. Outside that range the baseline is missing → resync.
        if since < self.baseline_from || since > self.previous {
            return self.resync_roster();
        }
        (!self.delta.is_empty()).then(|| self.delta.clone())
    }

    fn resync_roster(&self) -> Option<Bytes> {
        let bytes = self.roster.get_or_init(|| {
            P::roster(
                &self.players,
                self.motion_roster,
                self.motion_tick,
                &self.poses,
            )
        });
        (!bytes.is_empty()).then(|| bytes.clone())
    }
}

/// Select a recipient-specific roster before computing its frame. Keep a
/// separate baseline per visibility group so hidden entries never leak.
pub fn visible<T: Replica + Clone>(items: &[T], center: [f32; 2], radius: f32) -> Vec<T> {
    items
        .iter()
        .filter(|p| {
            let [x, z, _] = p.position();
            (x - center[0]).hypot(z - center[1]) <= radius
        })
        .cloned()
        .collect()
}

/// Publish only changed snapshots. Take the revision and ordered roster under
/// the same application lock. One publisher owns each visibility group.
pub async fn publish<P: Replica, F: Future<Output = (u64, Vec<P>)>>(
    frames: &tokio::sync::watch::Sender<std::sync::Arc<Frame<P>>>,
    period: std::time::Duration,
    revision: impl Fn() -> u64,
    snapshot: impl Fn() -> F,
) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let previous = frames.borrow().clone();
        if previous.revision == revision() {
            continue;
        }
        let (revision, players) = snapshot().await;
        frames.send_replace(previous.next(revision, players).into());
    }
}

/// One per recipient. Reset on travel or reconnect to require a fresh roster.
pub struct Delivery {
    minimum: u64,
    delivered: Option<u64>,
}

impl Delivery {
    pub fn from_revision(minimum: u64) -> Self {
        Self {
            minimum,
            delivered: None,
        }
    }

    /// Advance only after a successful write, including when cancelled mid-send.
    pub async fn send<P: Replica, F: Future<Output = bool>>(
        &mut self,
        frame: &Frame<P>,
        write: impl FnOnce(Bytes) -> F,
    ) -> bool {
        if frame.revision < self.minimum || self.delivered.is_some_and(|r| frame.revision <= r) {
            return true;
        }
        if let Some(bytes) = frame.message(self.delivered) {
            if !write(bytes).await {
                return false;
            }
        }
        self.delivered = Some(frame.revision);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multiplayer_motion::{decode, DecodeError};
    use std::cell::Cell;

    thread_local! {
        static ROSTER_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    struct Actor(u8, f32);
    impl Replica for Actor {
        fn same_slot(&self, other: &Self) -> bool {
            self.0 == other.0
        }
        fn position(&self) -> [f32; 3] {
            [self.1, 0., 0.]
        }
        fn roster(players: &[Self], motion_roster: u32, motion_tick: u32, poses: &[Pose]) -> Bytes {
            ROSTER_CALLS.with(|c| c.set(c.get() + 1));
            let mut v = Vec::from(*b"ROST");
            v.extend_from_slice(&motion_roster.to_le_bytes());
            v.extend_from_slice(&motion_tick.to_le_bytes());
            v.push(players.len() as u8);
            for (a, p) in players.iter().zip(poses) {
                v.push(a.0);
                v.extend_from_slice(&p.x.to_le_bytes());
                v.extend_from_slice(&p.z.to_le_bytes());
                v.push(p.yaw);
            }
            v.into()
        }
        fn motion(data: Bytes) -> Bytes {
            data
        }
    }

    fn is_roster(b: &[u8]) -> bool {
        b.starts_with(b"ROST")
    }

    fn roster_calls() -> u32 {
        ROSTER_CALLS.with(|c| c.get())
    }

    fn reset_roster_calls() {
        ROSTER_CALLS.with(|c| c.set(0));
    }

    #[tokio::test]
    async fn skips_stale_frames_and_retries_from_last_success() {
        let initial = Frame::default().next(1, vec![Actor(1, 0.), Actor(2, 0.)]);
        let first = initial.next(2, vec![Actor(1, 1.), Actor(2, 0.)]);
        let second = first.next(3, vec![Actor(1, 2.), Actor(2, 0.)]);
        let third = second.next(4, vec![Actor(1, 2.), Actor(2, 1.)]);
        let replaced = third.next(5, vec![Actor(3, 2.), Actor(2, 1.)]);
        let mut cursor = Delivery::from_revision(2);
        assert!(cursor.send(&initial, |_| async { panic!() }).await);
        assert!(
            cursor
                .send(&first, |b| async move { is_roster(&b) })
                .await
        );
        assert!(!cursor.send(&second, |_| async { false }).await);
        assert!(
            cursor
                .send(&third, |b| async move { is_roster(&b) })
                .await
        );
        assert!(
            cursor
                .send(&replaced, |b| async move { is_roster(&b) })
                .await
        );
    }

    #[test]
    fn wire_decode_delta_after_sequential_tick() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.), Actor(2, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 0.05), Actor(2, 0.)]);
        assert!(!f1.delta.is_empty());
        let wire = f1.delta.as_ref();
        let baseline = &f0.poses;
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        let tick = decode(
            wire,
            f1.motion_roster,
            f0.motion_tick,
            baseline.len(),
            baseline,
            &mut poses,
            &mut scratch,
        )
        .expect("motion wire decode");
        assert_eq!(tick, f1.motion_tick);
        assert_eq!(poses, f1.poses);
    }

    #[test]
    fn same_quantization_keeps_motion_tick_and_empty_delta() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.01)]);
        let tick0 = f0.motion_tick;
        let f1 = f0.next(2, vec![Actor(1, 0.01004)]);
        assert_eq!(f1.motion_tick, tick0);
        assert!(f1.delta.is_empty());
    }

    #[test]
    fn sequential_delivery_uses_cached_motion_delta() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.), Actor(2, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 0.02), Actor(2, 0.)]);
        let msg = f1.message(Some(f0.revision)).expect("delta");
        assert!(!is_roster(&msg));
        assert_eq!(msg, f1.delta);
    }

    #[test]
    fn skipped_baseline_sends_roster_not_delta() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 1.)]);
        let f2 = f1.next(3, vec![Actor(1, 2.)]);
        assert!(f2.message(Some(f0.revision)).is_some());
        let msg = f2.message(Some(f0.revision)).unwrap();
        assert!(is_roster(&msg));
    }

    #[test]
    fn same_pose_then_motion_keeps_delta_without_resync() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 0.)]); // idle / same quantization
        assert!(f1.delta.is_empty());
        assert!(f1.message(Some(f0.revision)).is_none());
        let f2 = f1.next(3, vec![Actor(1, 1.)]);
        assert!(!f2.delta.is_empty());
        let from_f0 = f2.message(Some(f0.revision)).expect("delta after idle");
        let from_f1 = f2.message(Some(f1.revision)).expect("delta from idle tip");
        assert!(!is_roster(&from_f0));
        assert!(!is_roster(&from_f1));
        assert_eq!(from_f0, f2.delta);
        assert_eq!(from_f1, f2.delta);

        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        let tick = decode(
            from_f0.as_ref(),
            f2.motion_roster,
            f0.motion_tick,
            f0.poses.len(),
            &f0.poses,
            &mut poses,
            &mut scratch,
        )
        .expect("apply on f0 baseline");
        assert_eq!(tick, f2.motion_tick);
        assert_eq!(poses, f2.poses);
    }

    #[test]
    fn multi_idle_then_motion_still_delta_safe() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.), Actor(2, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 0.), Actor(2, 0.)]);
        let f2 = f1.next(3, vec![Actor(1, 0.), Actor(2, 0.)]);
        let f3 = f2.next(4, vec![Actor(1, 0.05), Actor(2, 0.)]);
        let msg = f3.message(Some(f0.revision)).expect("delta");
        assert!(!is_roster(&msg));
        assert_eq!(msg, f3.delta);
    }

    #[test]
    fn roster_change_resets_slot_identity() {
        let f0 = Frame::default().next(1, vec![Actor(1, 1.)]);
        let r0 = f0.motion_roster;
        let f1 = f0.next(2, vec![Actor(3, 1.)]);
        assert_ne!(f1.motion_roster, r0);
        assert!(f1.delta.is_empty());
        assert!(is_roster(&f1.message(None).unwrap()));
    }

    #[test]
    fn late_join_gets_full_roster() {
        let f = Frame::default().next(10, vec![Actor(7, 3.)]);
        let msg = f.message(None).expect("roster for new cursor");
        assert!(is_roster(&msg));
    }

    #[test]
    fn idle_revision_is_unchanged_empty_message() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 0.)]);
        assert!(f1.delta.is_empty());
        assert!(f1.message(Some(f0.revision)).is_none());
    }

    #[test]
    fn message_returns_none_when_since_at_or_past_current() {
        let f = Frame::default().next(3, vec![Actor(1, 0.)]);
        assert!(f.message(Some(3)).is_none());
        assert!(f.message(Some(4)).is_none());
        assert!(f.message(Some(2)).is_some());
    }

    #[test]
    fn roster_computed_lazily_once_on_resync() {
        reset_roster_calls();
        let f0 = Frame::default().next(1, vec![Actor(1, 0.)]);
        assert_eq!(roster_calls(), 0);
        let f1 = f0.next(2, vec![Actor(1, 1.)]);
        assert_eq!(roster_calls(), 0);
        let _ = f1.message(Some(f0.revision)).expect("delta path");
        assert_eq!(roster_calls(), 0);
        let _ = f1.message(None).expect("roster");
        assert_eq!(roster_calls(), 1);
        let _ = f1.message(None).expect("cached roster");
        assert_eq!(roster_calls(), 1);
    }

    #[test]
    fn quantize_rejects_nan_and_out_of_range_cm() {
        assert!(quantize_position([f32::NAN, 0., 0.]).is_none());
        assert!(quantize_position([0., f32::INFINITY, 0.]).is_none());
        assert!(quantize_position([0., 0., f32::NEG_INFINITY]).is_none());
        assert!(quantize_position([(1 << 23) as f32 / 100., 0., 0.]).is_none());
        assert!(quantize_position([0., (-(1 << 23) - 1) as f32 / 100., 0.]).is_none());
        let p = quantize_position([1.234, 5.678, std::f32::consts::FRAC_PI_2]).unwrap();
        assert_eq!(p.x, 123);
        assert_eq!(p.z, 568);
        assert_eq!(p.yaw, 64);
    }

    #[test]
    fn malformed_motion_delta_fails_decode() {
        let f0 = Frame::default().next(1, vec![Actor(1, 0.)]);
        let f1 = f0.next(2, vec![Actor(1, 1.)]);
        let mut corrupt = f1.delta.to_vec();
        if !corrupt.is_empty() {
            corrupt.truncate(corrupt.len().saturating_sub(2));
            let mut poses = vec![Pose::new(9, 9, 9)];
            let mut scratch = Vec::new();
            assert!(matches!(
                decode(
                    &corrupt,
                    f1.motion_roster,
                    f0.motion_tick,
                    1,
                    &f0.poses,
                    &mut poses,
                    &mut scratch,
                ),
                Err(DecodeError::TooShort | DecodeError::Length)
            ));
        }
    }
}
