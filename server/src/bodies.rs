//! Portable absolute snapshots. Tick is the simulation tick, sequence counts
//! publications to one recipient, and generation fences a replaced session.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BodyState {
    pub id: u32,
    pub owner: Option<u32>,
    pub contact: bool,
    pub supported: bool,
    pub sleeping: bool,
    pub position: [f32; 3],
    /// XYZW. Angular velocity uses world-space radians per second.
    pub rotation: [f32; 4],
    pub linear_velocity: [f32; 3],
    pub angular_velocity: [f32; 3],
}
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BodyFrame {
    pub generation: u32,
    pub sequence: u32,
    pub tick: u64,
    pub time_ms: u64,
    pub bodies: Vec<BodyState>,
}
impl BodyFrame {
    /// Validate before replacing the recipient's baseline. IDs are scoped to a space.
    pub fn validate(&self, generation: u32, limit: usize) -> Result<()> {
        ensure!(self.generation == generation, "stale connection");
        ensure!(
            self.tick < (1 << 53) && self.time_ms < (1 << 53),
            "unsafe timestamp"
        );
        ensure!(self.bodies.len() <= limit, "body budget");
        let mut ids = HashSet::with_capacity(self.bodies.len());
        for b in &self.bodies {
            ensure!(ids.insert(b.id), "duplicate body");
            ensure!(
                b.position
                    .iter()
                    .chain(&b.linear_velocity)
                    .chain(&b.angular_velocity)
                    .all(|v| v.is_finite()),
                "non-finite motion"
            );
            let length = b.rotation.iter().map(|v| v * v).sum::<f32>().sqrt();
            ensure!((length - 1.).abs() <= 0.001, "invalid orientation");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_wire_fixture() {
        let mut frame: BodyFrame =
            serde_json::from_str(include_str!("../../sdk/browser/body-frame.json")).unwrap();
        frame.validate(1, 1).unwrap();
        assert!(frame.validate(2, 1).is_err());
        assert!(frame.validate(1, 0).is_err());
        frame.bodies.push(frame.bodies[0].clone());
        assert!(frame.validate(1, 2).is_err());
        frame.bodies.pop();
        frame.bodies[0].rotation = [0.; 4];
        assert!(frame.validate(1, 1).is_err());
    }
}
