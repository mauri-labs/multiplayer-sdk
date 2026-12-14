//! Deterministic bounded overload controller.
//!
//! Levels stay in `0..=6`. Each step sample is classified as bad, healthy, or
//! middle. Bad: `step_us > 12_000` or `queue_percent >= 85`. Healthy:
//! `step_us < 9_000` and `queue_percent <= 50`. Middle resets both streaks.
//! Escalate one level after 30 consecutive bad samples. Recover one level after
//! 180 consecutive healthy samples. Bounds clamp at 0 and 6.
//!
//! Keep existing meetings together. Admissions are the last lever.
//! Hosts own worker placement and must keep contact islands intact.

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub distant_period_ms: u64,
    pub reduced_detail: bool,
    pub limit_activation: bool,
    pub offload_independent: bool,
    pub defer_background: bool,
    pub reconnect_only: bool,
}

const BAD_STREAK: u16 = 30;
const HEALTHY_STREAK: u16 = 180;
const DISTANT_PERIOD_MS: [u64; 7] = [500, 1000, 1000, 1000, 1000, 1000, 1000];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pressure {
    level: u8,
    bad: u16,
    healthy: u16,
}

impl Pressure {
    pub fn budget(&self) -> Budget {
        Budget {
            distant_period_ms: self.distant_period_ms(),
            reduced_detail: self.level >= 2,
            limit_activation: self.level >= 3,
            offload_independent: self.level >= 4,
            defer_background: self.level >= 5,
            reconnect_only: self.level >= 6,
        }
    }
    /// Classify one sample and return the level after applying streak rules.
    pub fn observe(&mut self, step_us: u64, queue_percent: u8) -> u8 {
        let bad = step_us > 12_000 || queue_percent >= 85;
        let healthy = step_us < 9_000 && queue_percent <= 50;
        if bad {
            self.healthy = 0;
            self.bad = self.bad.saturating_add(1);
            if self.bad >= BAD_STREAK {
                self.bad = 0;
                if self.level < 6 {
                    self.level += 1;
                }
            }
        } else if healthy {
            self.bad = 0;
            self.healthy = self.healthy.saturating_add(1);
            if self.healthy >= HEALTHY_STREAK {
                self.healthy = 0;
                if self.level > 0 {
                    self.level -= 1;
                }
            }
        } else {
            self.bad = 0;
            self.healthy = 0;
        }
        self.level
    }

    /// Reconnects are always admitted. New sessions are refused only at level 6.
    pub fn admit(&self, reconnect: bool) -> bool {
        reconnect || self.level < 6
    }

    /// Distant pose sample period for the current level, in milliseconds.
    pub fn distant_period_ms(&self) -> u64 {
        DISTANT_PERIOD_MS[self.level as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(p: &mut Pressure) -> u8 {
        p.observe(12_001, 0)
    }

    fn healthy(p: &mut Pressure) -> u8 {
        p.observe(8_999, 50)
    }

    fn middle(p: &mut Pressure) -> u8 {
        p.observe(10_000, 60)
    }

    #[test]
    fn default_is_clear() {
        let mut p = Pressure::default();
        assert_eq!(p.observe(0, 0), 0);
        assert_eq!(p.distant_period_ms(), 500);
        assert!(p.admit(false));
        assert!(p.admit(true));
    }

    #[test]
    fn escalate_every_thirty_bad_and_bound_at_six() {
        let mut p = Pressure::default();
        for _ in 0..29 {
            assert_eq!(bad(&mut p), 0);
        }
        assert_eq!(bad(&mut p), 1);
        assert_eq!(p.distant_period_ms(), 1000);
        for expect in 2..=6 {
            for _ in 0..29 {
                assert_eq!(bad(&mut p), expect - 1);
            }
            assert_eq!(bad(&mut p), expect);
        }
        for _ in 0..60 {
            assert_eq!(bad(&mut p), 6);
        }
        assert_eq!(p.distant_period_ms(), 1000);
        assert!(!p.admit(false));
        assert!(p.admit(true));
    }

    #[test]
    fn middle_resets_both_streaks() {
        let mut p = Pressure::default();
        for _ in 0..29 {
            bad(&mut p);
        }
        assert_eq!(middle(&mut p), 0);
        for _ in 0..29 {
            assert_eq!(bad(&mut p), 0);
        }
        assert_eq!(bad(&mut p), 1);

        for _ in 0..179 {
            healthy(&mut p);
        }
        assert_eq!(middle(&mut p), 1);
        for _ in 0..179 {
            assert_eq!(healthy(&mut p), 1);
        }
        assert_eq!(healthy(&mut p), 0);
    }

    #[test]
    fn recover_every_one_eighty_healthy_and_bound_at_zero() {
        let mut p = Pressure::default();
        for _ in 0..6 * 30 {
            bad(&mut p);
        }
        assert_eq!(p.distant_period_ms(), 1000);
        for expect in (0..6).rev() {
            for _ in 0..179 {
                assert_eq!(healthy(&mut p), expect + 1);
            }
            assert_eq!(healthy(&mut p), expect);
        }
        for _ in 0..200 {
            assert_eq!(healthy(&mut p), 0);
        }
        assert_eq!(p.distant_period_ms(), 500);
        assert!(p.admit(false));
    }

    #[test]
    fn thresholds_and_degradation_table() {
        let mut p = Pressure::default();
        assert_eq!(p.observe(12_000, 84), 0); // middle
        assert_eq!(p.observe(12_001, 0), 0); // bad via step
        p = Pressure::default();
        assert_eq!(p.observe(0, 85), 0); // bad via queue
        p = Pressure::default();
        assert_eq!(p.observe(8_999, 50), 0); // healthy
        assert_eq!(p.observe(9_000, 50), 0); // middle (step not < 9000)

        let expected = [500, 1000, 1000, 1000, 1000, 1000, 1000];
        let mut p = Pressure::default();
        for (level, period) in expected.into_iter().enumerate() {
            assert_eq!(p.distant_period_ms(), period);
            assert_eq!(p.admit(true), true);
            assert_eq!(p.admit(false), level < 6);
            if level < 6 {
                for _ in 0..30 {
                    bad(&mut p);
                }
            }
        }
    }
}
