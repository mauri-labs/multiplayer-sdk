use crate::{
    room_policy::{bounded_prediction_horizon, PredictionHorizon},
    room_sequencer::{HZ, TICK_PERIOD_MS},
};
use std::time::{Duration, Instant};

const WINDOW: usize = 16;
const CADENCE_TOLERANCE: Duration = Duration::from_millis(2);
// A confirmation stream reveals delay variation. Its clocks are not shared,
// so use a two-tick playout budget as the baseline for unknown one-way delay.
const BASELINE_DELAY_MS: u32 = 2 * TICK_PERIOD_MS;

#[derive(Default)]
pub(super) struct ConfirmationQuality {
    last: Option<Instant>,
    late_ms: [u32; WINDOW],
    next: usize,
}

impl ConfirmationQuality {
    pub(super) fn arrived(&mut self, time: Instant) -> PredictionHorizon {
        let period = Duration::from_nanos(1_000_000_000 / HZ);
        if let Some(last) = self.last.replace(time) {
            let late = time
                .saturating_duration_since(last)
                .saturating_sub(period + CADENCE_TOLERANCE);
            self.late_ms[self.next] = u32::try_from(late.as_millis()).unwrap_or(u32::MAX);
            self.next = (self.next + 1) % WINDOW;
        }
        self.horizon()
    }

    pub(super) fn horizon(&self) -> PredictionHorizon {
        // Ignore a single stall. Early confirmations in a burst are zero
        // samples, so repeated long arrival gaps raise the lead without
        // treating the burst itself as additional jitter.
        let (_, jitter_ms) = self.late_ms.iter().fold((0, 0), |(largest, second), &x| {
            (largest.max(x), second.max(largest.min(x)))
        });
        bounded_prediction_horizon(BASELINE_DELAY_MS, jitter_ms, TICK_PERIOD_MS)
            .expect("the ordered room tick period is nonzero")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room_policy::{MAX_FUTURE_TARGET_TICKS, MAX_HORIZON_TICKS};

    #[test]
    fn stable_cadence_keeps_the_baseline_and_ignores_one_burst() {
        let mut quality = ConfirmationQuality::default();
        let start = Instant::now();
        assert_eq!(quality.horizon().ticks, 2);
        for ms in [0, 17, 33, 50, 133, 133, 133, 133, 133, 150] {
            assert_eq!(quality.arrived(start + Duration::from_millis(ms)).ticks, 2);
        }
    }

    #[test]
    fn recurring_delays_increase_horizon_within_policy_and_smooth_recovery() {
        let mut quality = ConfirmationQuality::default();
        let start = Instant::now();
        for ms in [0, 55, 55, 110, 110] {
            quality.arrived(start + Duration::from_millis(ms));
        }
        assert_eq!(quality.horizon().ticks, 5);
        for ms in [600, 600, 1100, 1100] {
            quality.arrived(start + Duration::from_millis(ms));
        }
        assert_eq!(quality.horizon().ticks, MAX_HORIZON_TICKS);
        assert_eq!(quality.horizon().max_future_target, MAX_FUTURE_TARGET_TICKS);
        assert_eq!(
            quality.arrived(start + Duration::from_millis(1117)).ticks,
            MAX_HORIZON_TICKS
        );
        for i in 2..=17 {
            quality.arrived(start + Duration::from_millis(1100 + 17 * i));
        }
        assert_eq!(quality.horizon().ticks, 2);
    }
}
