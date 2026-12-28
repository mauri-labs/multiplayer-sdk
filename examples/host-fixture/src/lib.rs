//! Public deterministic host fixture. Human seats only; no bot.
#![cfg_attr(target_family = "wasm", no_std)]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use dg_match_sdk::{decode, encode, mechanics::Rng, Game, RulesResult, Value};
use serde::{Deserialize, Serialize};
use serde_json::json;

const MIN_PLAYERS: u32 = 2;
const MAX_PLAYERS: u32 = 32;
const PUBLIC_SEED: u64 = 42;
const LIMIT_SHORT: u32 = 5;
fn valid_limit(limit: u32) -> bool {
    limit == LIMIT_SHORT || (60..=216_000).contains(&limit)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Seat {
    x: u32,
    acc: u64,
    value: u32,
}

/// Deterministic match state for native tests and the Wasm rules component.
/// Restore checks compare saved checkpoint bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fixture {
    players: u32,
    seed: u64,
    limit: u32,
    tick: u32,
    clock_ms: u64,
    integ_us: u64,
    rng: Rng,
    seats: Vec<Seat>,
    finished: bool,
    score: u32,
}

impl Fixture {
    fn clock_u32(&self) -> u32 {
        u32::try_from(self.clock_ms).unwrap_or(u32::MAX)
    }

    fn seat_mut(&mut self, seat: u32) -> Option<&mut Seat> {
        self.seats.get_mut(seat as usize)
    }

    fn mix_tick(&mut self) {
        let draw = self.rng.below(1024);
        let integ = (self.integ_us & u64::from(u32::MAX)) as u32;
        for (index, seat) in self.seats.iter_mut().enumerate() {
            let acc = (seat.acc & u64::from(u32::MAX)) as u32;
            seat.value = seat
                .value
                .wrapping_add(draw)
                .wrapping_add(self.tick)
                .wrapping_add(seat.x)
                .wrapping_add(acc)
                .wrapping_add(integ)
                .wrapping_add(index as u32);
        }
    }

    fn finish_score(&self) -> u32 {
        let mut score = self.tick.wrapping_add(self.limit);
        score = score.wrapping_add((self.integ_us & u64::from(u32::MAX)) as u32);
        for seat in &self.seats {
            score = score.wrapping_add(seat.value).wrapping_add(seat.x);
            score = score.wrapping_add((seat.acc & u64::from(u32::MAX)) as u32);
        }
        score
    }

    fn valid_checkpoint(&self) -> bool {
        (MIN_PLAYERS..=MAX_PLAYERS).contains(&self.players)
            && self.seed == PUBLIC_SEED
            && valid_limit(self.limit)
            && self.seats.len() == self.players as usize
            && self.tick <= self.limit
            && self.finished == (self.tick >= self.limit)
    }
}

fn read_u32(value: &Value, key: &str) -> RulesResult<u32> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| String::from("invalid config"))
}

fn read_u64(value: &Value, key: &str) -> RulesResult<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| String::from("invalid config"))
}

impl Game for Fixture {
    fn start(config: Value) -> RulesResult<Self> {
        let players = read_u32(&config, "players")?;
        if !(MIN_PLAYERS..=MAX_PLAYERS).contains(&players) {
            return Err("players must be 2..=32".into());
        }
        let seed = read_u64(&config, "seed")?;
        if seed != PUBLIC_SEED {
            return Err("seed must be 42".into());
        }
        let nested = config
            .get("config")
            .ok_or_else(|| String::from("missing config"))?;
        let limit = read_u32(nested, "limit")?;
        if !valid_limit(limit) {
            return Err("config.limit must be 5 or 60..=216000".into());
        }

        let mut rng = Rng::new(seed);
        let mut seats = Vec::with_capacity(players as usize);
        for _ in 0..players {
            seats.push(Seat {
                x: 0,
                acc: 0,
                value: rng.below(1_000_000),
            });
        }

        Ok(Self {
            players,
            seed,
            limit,
            tick: 0,
            clock_ms: 0,
            integ_us: 0,
            rng,
            seats,
            finished: false,
            score: 0,
        })
    }

    fn advance(&mut self, now_ms: u64, dt_us: u32, events: &[Value]) -> RulesResult<Option<Value>> {
        if self.finished {
            return Ok(None);
        }

        self.tick = self.tick.saturating_add(1);
        self.clock_ms = now_ms;
        self.integ_us = self.integ_us.wrapping_add(u64::from(dt_us));

        // A reserved input exercises a turn deadline across takeover.
        let mut arm = false;
        for event in events {
            match event.get("type").and_then(Value::as_str) {
                Some("timer") => self.seats[0].x = 123,
                Some("presence") => {}
                Some("input") => {
                    let Some(seat) = event.get("seat").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Ok(seat) = u32::try_from(seat) else {
                        continue;
                    };
                    let Some(x) = event
                        .get("payload")
                        .and_then(|payload| payload.get("x"))
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                    else {
                        continue;
                    };
                    if let Some(slot) = self.seat_mut(seat) {
                        slot.x = x;
                        arm |= x == u32::MAX;
                    }
                }
                _ => {}
            }
        }

        for seat in &mut self.seats {
            let step = u64::from(seat.x).wrapping_mul(u64::from(dt_us));
            seat.acc = seat.acc.wrapping_add(step);
        }
        self.mix_tick();

        if self.tick >= self.limit {
            self.finished = true;
            self.score = self.finish_score();
            return Ok(Some(json!({ "score": self.score })));
        }
        if arm {
            return Ok(Some(dg_match_sdk::mechanics::schedule(
                false,
                Some(now_ms.saturating_add(10)),
            )));
        }
        Ok(None)
    }

    fn view(&self, seat: u32) -> RulesResult<Value> {
        let slot = self
            .seats
            .get(seat as usize)
            .ok_or_else(|| String::from("invalid seat"))?;
        Ok(json!({
            "tick": self.tick,
            "value": slot.value,
            "seat": seat,
            "clock": self.clock_u32(),
        }))
    }

    fn save(&self) -> RulesResult<Vec<u8>> {
        encode(self)
    }

    fn restore(data: &[u8]) -> RulesResult<Self> {
        let state: Self = decode(data)?;
        if !state.valid_checkpoint() {
            return Err("invalid checkpoint".into());
        }
        Ok(state)
    }
}

dg_match_sdk::export_rules!(Fixture);

#[cfg(test)]
mod tests {
    use super::*;

    fn start(players: u32, limit: u32) -> Fixture {
        Fixture::start(json!({
            "players": players,
            "seed": 42,
            "config": { "limit": limit }
        }))
        .expect("public fixture config")
    }

    fn input(seat: u32, x: u32) -> Value {
        json!({"type": "input", "seat": seat, "payload": {"x": x}})
    }

    fn presence(seat: u32, online: bool) -> Value {
        json!({"type": "presence", "seat": seat, "online": online})
    }

    fn assert_exact_view(view: &Value, tick: u32, seat: u32, clock: u32) {
        let object = view.as_object().expect("view object");
        assert_eq!(object.len(), 4);
        assert_eq!(view["tick"], json!(tick));
        assert_eq!(view["seat"], json!(seat));
        assert_eq!(view["clock"], json!(clock));
        assert!(view["value"].as_u64().is_some());
        assert!(object.contains_key("value"));
    }

    #[test]
    fn rejects_out_of_range_players_and_limits() {
        assert!(Fixture::start(json!({"players": 1, "seed": 42, "config": {"limit": 5}})).is_err());
        assert!(
            Fixture::start(json!({"players": 33, "seed": 42, "config": {"limit": 5}})).is_err()
        );
        assert!(Fixture::start(json!({"players": 2, "seed": 7, "config": {"limit": 5}})).is_err());
        assert!(Fixture::start(json!({"players": 2, "seed": 42, "config": {"limit": 6}})).is_err());
        assert!(start(2, 5).players == 2);
        assert!(start(32, 360).players == 32);
    }

    #[test]
    fn view_is_exact_per_seat_and_clock_follows_now_ms() {
        let mut game = start(2, 5);
        assert_exact_view(&game.view(0).unwrap(), 0, 0, 0);
        game.advance(1_250, 16_667, &[]).unwrap();
        let left = game.view(0).unwrap();
        let right = game.view(1).unwrap();
        assert_exact_view(&left, 1, 0, 1_250);
        assert_exact_view(&right, 1, 1, 1_250);
        assert_ne!(left["value"], right["value"]);
        assert!(game.view(2).is_err());
    }

    #[test]
    fn payload_x_edits_seat_and_presence_is_ignored() {
        let mut edited = start(2, 5);
        let mut ignored = start(2, 5);
        let mut baseline = start(2, 5);

        edited
            .advance(10, 1_000, &[input(0, 9), presence(1, true)])
            .unwrap();
        ignored
            .advance(10, 1_000, &[presence(0, true), presence(1, false)])
            .unwrap();
        baseline.advance(10, 1_000, &[]).unwrap();

        assert_ne!(
            edited.view(0).unwrap()["value"],
            baseline.view(0).unwrap()["value"]
        );
        assert_eq!(ignored.view(0).unwrap(), baseline.view(0).unwrap());
        assert_eq!(ignored.view(1).unwrap(), baseline.view(1).unwrap());
        assert_eq!(edited.seats[0].x, 9);
        assert_eq!(edited.seats[1].x, 0);
    }

    #[test]
    fn integer_dt_and_rng_keep_runs_deterministic() {
        let events = [input(1, 4)];
        let mut a = start(2, 5);
        let mut b = start(2, 5);
        for step in 1u32..=4 {
            let now = u64::from(step) * 20;
            assert!(a.advance(now, 16_667, &events).unwrap().is_none());
            assert!(b.advance(now, 16_667, &events).unwrap().is_none());
            assert_eq!(a.view(0).unwrap(), b.view(0).unwrap());
            assert_eq!(a.view(1).unwrap(), b.view(1).unwrap());
            assert_eq!(a.integ_us, u64::from(step) * 16_667);
        }
        assert_ne!(a.view(0).unwrap()["value"], a.view(1).unwrap()["value"]);
    }

    #[test]
    fn ends_after_limit_steps_with_score() {
        let mut game = start(2, 5);
        for step in 1u32..5 {
            assert!(game.advance(u64::from(step), 1_000, &[]).unwrap().is_none());
        }
        let result = game.advance(5, 1_000, &[]).unwrap().expect("terminal");
        assert_eq!(result.as_object().unwrap().len(), 1);
        assert!(result["score"].as_u64().is_some());
        assert!(game.advance(6, 1_000, &[]).unwrap().is_none());
        assert_exact_view(&game.view(0).unwrap(), 5, 0, 5);

        let mut long = start(2, 360);
        for step in 1u32..360 {
            assert!(long
                .advance(u64::from(step), 16_667, &[])
                .unwrap()
                .is_none());
        }
        let long_result = long.advance(360, 16_667, &[]).unwrap().expect("terminal");
        assert!(long_result["score"].as_u64().is_some());
        assert_eq!(long.tick, 360);
    }

    #[test]
    fn save_restore_replays_remaining_ticks() {
        let mut original = start(3, 5);
        original.advance(8, 2_000, &[input(2, 11)]).unwrap();
        original.advance(16, 2_000, &[]).unwrap();
        let bytes = original.save().unwrap();
        let mut restored = Fixture::restore(&bytes).unwrap();
        assert_eq!(bytes, restored.save().unwrap());

        original.advance(24, 2_000, &[input(0, 3)]).unwrap();
        restored.advance(24, 2_000, &[input(0, 3)]).unwrap();
        assert_eq!(original.view(0).unwrap(), restored.view(0).unwrap());
        assert_eq!(original.view(2).unwrap(), restored.view(2).unwrap());
        assert_eq!(original.save().unwrap(), restored.save().unwrap());

        assert!(Fixture::restore(b"not-a-checkpoint").is_err());
    }

    #[test]
    fn restore_rejects_invalid_public_checkpoint() {
        let mut game = start(2, 5);
        game.advance(8, 1_000, &[input(0, 2)]).unwrap();
        let valid = game.save().unwrap();
        assert_eq!(valid, Fixture::restore(&valid).unwrap().save().unwrap());

        game.seed = 7;
        assert!(Fixture::restore(&game.save().unwrap()).is_err());
        game.seed = PUBLIC_SEED;
        game.players = 1;
        assert!(Fixture::restore(&game.save().unwrap()).is_err());
        game.players = 2;
        game.limit = 6;
        assert!(Fixture::restore(&game.save().unwrap()).is_err());
    }
}
