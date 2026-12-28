//! Thin WebAssembly boundary over [`multiplayer_client::room_sequencer`].
//!
//! Sequencing, ready/start, ordered axes, the 60 Hz owner clock, and host
//! election stay in the shared Rust core. This crate converts JS numbers
//! strictly, maps [`SeqError`] to token-free codes, and leaves transport to
//! the caller. Idle rooms report no deadline so the browser can arm one shot.

use multiplayer_client::room_sequencer::{
    Checkpoint, Controls, InputCall, MatchSequencer, SeqError, StateStep, MAX_SEQ,
};
use wasm_bindgen::prelude::*;

const SAFE_INT: f64 = MAX_SEQ as f64;

fn seq_code(err: SeqError) -> &'static str {
    match err {
        SeqError::InvalidCount => "InvalidCount",
        SeqError::InvalidSeat => "InvalidSeat",
        SeqError::InvalidGeneration => "InvalidGeneration",
        SeqError::InvalidSeq => "InvalidSeq",
        SeqError::InvalidInput => "InvalidInput",
        SeqError::InvalidPacket => "InvalidPacket",
        SeqError::InvalidState => "InvalidState",
        SeqError::InvalidCheckpoint => "InvalidCheckpoint",
        SeqError::NotReady => "NotReady",
        SeqError::NotActive => "NotActive",
        SeqError::Finished => "Finished",
    }
}

fn js_err(code: &str) -> JsError {
    JsError::new(code)
}

fn map_seq(err: SeqError) -> JsError {
    js_err(seq_code(err))
}

fn finite_int(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0
}

fn u8_count(n: f64) -> Result<u8, JsError> {
    if !finite_int(n) || n < 0.0 || n > 255.0 {
        return Err(js_err("InvalidCount"));
    }
    Ok(n as u8)
}

fn u8_seat(n: f64) -> Result<u8, JsError> {
    if !finite_int(n) || n < 0.0 || n > 255.0 {
        return Err(js_err("InvalidSeat"));
    }
    Ok(n as u8)
}

fn safe_u64(n: f64, code: &str) -> Result<u64, JsError> {
    if !finite_int(n) || n < 0.0 || n > SAFE_INT {
        return Err(js_err(code));
    }
    Ok(n as u64)
}

fn i32_axis(n: f64) -> Result<i32, JsError> {
    if !finite_int(n) || n < i32::MIN as f64 || n > i32::MAX as f64 {
        return Err(js_err("InvalidInput"));
    }
    Ok(n as i32)
}

fn u32_axis(n: f64) -> Result<u32, JsError> {
    if !finite_int(n) || n < 0.0 || n > u32::MAX as f64 {
        return Err(js_err("InvalidInput"));
    }
    Ok(n as u32)
}

fn ns_from_js(n: f64) -> Result<u128, JsError> {
    Ok(safe_u64(n, "InvalidNumber")? as u128)
}

fn ns_to_js(ns: u128) -> Result<f64, JsError> {
    if ns > MAX_SEQ as u128 {
        return Err(js_err("InvalidNumber"));
    }
    Ok(ns as f64)
}

fn u64_to_js(n: u64) -> Result<f64, JsError> {
    if n > MAX_SEQ {
        return Err(js_err("InvalidNumber"));
    }
    Ok(n as f64)
}

fn axes_i32(axes: Vec<i32>, count: u8) -> Result<Vec<i32>, JsError> {
    if axes.len() != 4 * count as usize {
        return Err(js_err("InvalidState"));
    }
    Ok(axes)
}

fn controls(steer: f64, gas: f64, brake: f64, hand: f64) -> Result<Controls, JsError> {
    let c = Controls {
        steer: i32_axis(steer)?,
        gas: i32_axis(gas)?,
        brake: u32_axis(brake)?,
        hand: u32_axis(hand)?,
    };
    c.valid().then_some(c).ok_or_else(|| js_err("InvalidInput"))
}

/// Canonical ordered axes for one committed tick.
#[wasm_bindgen]
pub struct OrderedState {
    generation: u64,
    tick: u64,
    seq: u64,
    axes: Vec<i32>,
}

impl From<StateStep> for OrderedState {
    fn from(step: StateStep) -> Self {
        Self {
            generation: step.generation,
            tick: step.tick,
            seq: step.seq,
            axes: step.axes,
        }
    }
}

#[wasm_bindgen]
impl OrderedState {
    #[wasm_bindgen(getter)]
    pub fn generation(&self) -> Result<f64, JsError> {
        u64_to_js(self.generation)
    }

    #[wasm_bindgen(getter)]
    pub fn tick(&self) -> Result<f64, JsError> {
        u64_to_js(self.tick)
    }

    #[wasm_bindgen(getter)]
    pub fn seq(&self) -> Result<f64, JsError> {
        u64_to_js(self.seq)
    }

    #[wasm_bindgen(getter)]
    pub fn axes(&self) -> Vec<i32> {
        self.axes.clone()
    }
}

/// Catch-up batch from one owner deadline. At most four steps.
#[wasm_bindgen]
pub struct TickOutput {
    steps: Vec<OrderedState>,
}

#[wasm_bindgen]
impl TickOutput {
    #[wasm_bindgen(getter)]
    pub fn len(&self) -> u32 {
        self.steps.len() as u32
    }

    pub fn step(&self, index: f64) -> Result<OrderedState, JsError> {
        let i = safe_u64(index, "InvalidState")? as usize;
        self.steps
            .get(i)
            .map(|s| OrderedState {
                generation: s.generation,
                tick: s.tick,
                seq: s.seq,
                axes: s.axes.clone(),
            })
            .ok_or_else(|| js_err("InvalidState"))
    }
}

/// Browser handle for one 2–8 seat [`MatchSequencer`].
#[wasm_bindgen]
pub struct RoomSequencer {
    inner: MatchSequencer,
    issued_deadline: Option<u128>,
}

#[wasm_bindgen]
impl RoomSequencer {
    /// Start a match sequencer. Seat 0 owns generation 1 when `local`/`owner` are 0.
    #[wasm_bindgen(constructor)]
    pub fn start(count: f64, generation: f64, local: f64, owner: f64) -> Result<RoomSequencer, JsError> {
        let inner = MatchSequencer::with_local(
            u8_count(count)?,
            safe_u64(generation, "InvalidGeneration")?,
            u8_seat(local)?,
            u8_seat(owner)?,
        )
        .map_err(map_seq)?;
        Ok(Self {
            inner,
            issued_deadline: None,
        })
    }

    /// Mark `seat` ready. The owner clock stays idle until every seat is ready.
    pub fn ready(&mut self, seat: f64, generation: f64, now_ns: f64) -> Result<(), JsError> {
        self.inner
            .ready(
                u8_seat(seat)?,
                safe_u64(generation, "InvalidGeneration")?,
                ns_from_js(now_ns)?,
            )
            .map_err(map_seq)?;
        self.issued_deadline = None;
        Ok(())
    }

    /// Apply one committed local or forwarded input call.
    pub fn input(
        &mut self,
        generation: f64,
        seat: f64,
        seq: f64,
        steer: f64,
        gas: f64,
        brake: f64,
        hand: f64,
    ) -> Result<(), JsError> {
        self.inner
            .input(InputCall {
                generation: safe_u64(generation, "InvalidGeneration")?,
                seat: u8_seat(seat)?,
                seq: safe_u64(seq, "InvalidSeq")?,
                controls: controls(steer, gas, brake, hand)?,
            })
            .map_err(map_seq)
    }

    /// Guest: accept the next ordered authority state.
    pub fn accept_state(
        &mut self,
        generation: f64,
        tick: f64,
        seq: f64,
        axes: Vec<i32>,
    ) -> Result<(), JsError> {
        let count = self.inner.count();
        self.inner
            .accept_state(&StateStep {
                generation: safe_u64(generation, "InvalidGeneration")?,
                tick: safe_u64(tick, "InvalidState")?,
                seq: safe_u64(seq, "InvalidState")?,
                axes: axes_i32(axes, count)?,
            })
            .map_err(map_seq)
    }

    /// One-shot next 60 Hz deadline in caller nanoseconds. `undefined` while idle
    /// or after this deadline was already issued.
    pub fn next_deadline(&mut self) -> Result<Option<f64>, JsError> {
        let Some(ns) = self.inner.next_tick_deadline() else {
            self.issued_deadline = None;
            return Ok(None);
        };
        if self.issued_deadline == Some(ns) {
            return Ok(None);
        }
        self.issued_deadline = Some(ns);
        Ok(Some(ns_to_js(ns)?))
    }

    /// Owner: run due ticks and return canonical ordered state. Guests get none.
    pub fn tick(&mut self, now_ns: f64) -> Result<TickOutput, JsError> {
        let steps = self
            .inner
            .on_deadline(ns_from_js(now_ns)?)
            .map_err(map_seq)?;
        self.issued_deadline = None;
        Ok(TickOutput {
            steps: steps.into_iter().map(OrderedState::from).collect(),
        })
    }

    /// Host transition: elect `owner` at a newer generation from a checkpoint.
    pub fn elect(
        &mut self,
        owner: f64,
        generation: f64,
        checkpoint_generation: f64,
        checkpoint_owner: f64,
        checkpoint_tick: f64,
        axes: Vec<i32>,
        now_ns: f64,
    ) -> Result<(), JsError> {
        let checkpoint = Checkpoint {
            generation: safe_u64(checkpoint_generation, "InvalidCheckpoint")?,
            owner: u8_seat(checkpoint_owner).map_err(|_| js_err("InvalidCheckpoint"))?,
            tick: safe_u64(checkpoint_tick, "InvalidCheckpoint")?,
            axes,
        };
        self.inner
            .elect(
                u8_seat(owner)?,
                safe_u64(generation, "InvalidGeneration")?,
                &checkpoint,
                ns_from_js(now_ns)?,
            )
            .map_err(map_seq)?;
        self.issued_deadline = None;
        Ok(())
    }

    pub fn close(&mut self) {
        self.inner.stop();
        self.issued_deadline = None;
    }

    #[wasm_bindgen(getter)]
    pub fn count(&self) -> u8 {
        self.inner.count()
    }

    #[wasm_bindgen(getter)]
    pub fn generation(&self) -> Result<f64, JsError> {
        u64_to_js(self.inner.generation())
    }

    #[wasm_bindgen(getter)]
    pub fn local(&self) -> u8 {
        self.inner.local()
    }

    #[wasm_bindgen(getter)]
    pub fn owner(&self) -> u8 {
        self.inner.owner()
    }

    #[wasm_bindgen(getter)]
    pub fn current_tick(&self) -> Result<f64, JsError> {
        u64_to_js(self.inner.tick())
    }

    #[wasm_bindgen(getter)]
    pub fn started(&self) -> bool {
        self.inner.started()
    }

    #[wasm_bindgen(getter)]
    pub fn finished(&self) -> bool {
        self.inner.finished()
    }

    pub fn axes(&self) -> Vec<i32> {
        self.inner.axes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_integer_and_unsafe_numbers() {
        assert!(u8_count(2.5).is_err());
        assert!(u8_seat(-1.0).is_err());
        assert!(safe_u64(f64::NAN, "InvalidSeq").is_err());
        assert!(safe_u64(SAFE_INT + 1.0, "InvalidSeq").is_err());
        assert_eq!(safe_u64(4.0, "InvalidSeq").unwrap(), 4);
        assert!(ns_from_js(1.25).is_err());
        assert!(controls(10.0, 20.0, 0.0, 0.0).is_ok());
        assert!(controls(1001.0, 0.0, 0.0, 0.0).is_err());
        assert!(axes_i32(vec![0; 8], 2).is_ok());
        assert!(axes_i32(vec![0; 7], 2).is_err());
    }

    #[test]
    fn seq_errors_are_token_free_codes() {
        assert_eq!(seq_code(SeqError::InvalidCount), "InvalidCount");
        assert_eq!(seq_code(SeqError::Finished), "Finished");
        assert!(!seq_code(SeqError::NotReady).contains("ticket"));
    }

    fn at_tick(n: u64) -> f64 {
        ((n as u128).saturating_mul(1_000_000_000) / 60) as f64
    }

    #[test]
    fn wrapper_reuses_ready_input_tick_and_one_shot_deadline() {
        let mut room = RoomSequencer::start(2.0, 1.0, 0.0, 0.0).unwrap();
        assert!(room.next_deadline().unwrap().is_none());
        room.ready(0.0, 1.0, 0.0).unwrap();
        room.input(1.0, 0.0, 1.0, 10.0, 20.0, 0.0, 0.0).unwrap();
        room.ready(1.0, 1.0, 0.0).unwrap();
        let first = room.next_deadline().unwrap().unwrap();
        assert_eq!(first, at_tick(1));
        assert!(room.next_deadline().unwrap().is_none());
        let out = room.tick(at_tick(1)).unwrap();
        assert_eq!(out.len(), 1);
        let step = out.step(0.0).unwrap();
        assert_eq!(step.tick, 1);
        assert_eq!(&step.axes[..4], &[10, 20, 0, 0]);
        assert!(room.next_deadline().unwrap().is_some());
        room.close();
        assert!(room.next_deadline().unwrap().is_none());
        assert_eq!(
            room.ready(0.0, 1.0, 0.0).unwrap_err().to_string(),
            "Finished"
        );
    }
}
