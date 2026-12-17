//! Portable absolute snapshots. Tick is the simulation tick, sequence counts
//! publications to one recipient, and generation fences a replaced session.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const FLAG_CONTACT: u8 = 1 << 0;
const FLAG_SUPPORTED: u8 = 1 << 1;
const FLAG_SLEEPING: u8 = 1 << 2;
const FLAG_OWNER: u8 = 1 << 3;
const FLAG_LINEAR: u8 = 1 << 4;
const FLAG_ANGULAR: u8 = 1 << 5;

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

/// Little-endian absolute body frame bytes for the shared wire layout.
#[derive(Debug, Clone)]
pub struct PackedBodyFrame(Vec<u8>);

impl Serialize for PackedBodyFrame {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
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

    /// Pack a validated absolute snapshot. Omitted velocity vectors mean zero.
    pub fn pack(&self, limit: usize) -> Result<PackedBodyFrame> {
        self.validate(self.generation, limit)?;
        let count: u16 = self
            .bodies
            .len()
            .try_into()
            .map_err(|_| anyhow::anyhow!("body budget"))?;
        let mut out = Vec::with_capacity(26 + self.bodies.len() * 61);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&self.time_ms.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for b in &self.bodies {
            let linear = b.linear_velocity != [0., 0., 0.];
            let angular = b.angular_velocity != [0., 0., 0.];
            let mut flags = 0u8;
            if b.contact {
                flags |= FLAG_CONTACT;
            }
            if b.supported {
                flags |= FLAG_SUPPORTED;
            }
            if b.sleeping {
                flags |= FLAG_SLEEPING;
            }
            if b.owner.is_some() {
                flags |= FLAG_OWNER;
            }
            if linear {
                flags |= FLAG_LINEAR;
            }
            if angular {
                flags |= FLAG_ANGULAR;
            }
            out.extend_from_slice(&b.id.to_le_bytes());
            out.push(flags);
            if let Some(owner) = b.owner {
                out.extend_from_slice(&owner.to_le_bytes());
            }
            for v in b.position {
                out.extend_from_slice(&v.to_le_bytes());
            }
            for v in b.rotation {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if linear {
                for v in b.linear_velocity {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            if angular {
                for v in b.angular_velocity {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
        Ok(PackedBodyFrame(out))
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

    #[test]
    fn packed_exact_bytes_shared_fixture() {
        let frame: BodyFrame =
            serde_json::from_str(include_str!("../../sdk/browser/body-frame.json")).unwrap();
        let packed = frame.pack(1).unwrap();
        let mut expect = Vec::new();
        expect.extend_from_slice(&1u32.to_le_bytes());
        expect.extend_from_slice(&1u32.to_le_bytes());
        expect.extend_from_slice(&60u64.to_le_bytes());
        expect.extend_from_slice(&1000u64.to_le_bytes());
        expect.extend_from_slice(&1u16.to_le_bytes());
        expect.extend_from_slice(&42u32.to_le_bytes());
        expect.push(FLAG_SUPPORTED | FLAG_LINEAR | FLAG_ANGULAR);
        for v in [1f32, 2., 3.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0f32, 0., 0., 1.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        for v in [1f32, 0., 0.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0f32, 1., 0.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(packed.0, expect);
    }

    #[test]
    fn packed_omits_zero_vectors_and_includes_owner() {
        let frame = BodyFrame {
            generation: 2,
            sequence: 3,
            tick: 4,
            time_ms: 5,
            bodies: vec![BodyState {
                id: 7,
                owner: Some(9),
                contact: true,
                supported: false,
                sleeping: true,
                position: [0., 1., 0.],
                rotation: [0., 0., 0., 1.],
                linear_velocity: [0., 0., 0.],
                angular_velocity: [0., 0., 0.],
            }],
        };
        let packed = frame.pack(1).unwrap();
        let mut expect = Vec::new();
        expect.extend_from_slice(&2u32.to_le_bytes());
        expect.extend_from_slice(&3u32.to_le_bytes());
        expect.extend_from_slice(&4u64.to_le_bytes());
        expect.extend_from_slice(&5u64.to_le_bytes());
        expect.extend_from_slice(&1u16.to_le_bytes());
        expect.extend_from_slice(&7u32.to_le_bytes());
        expect.push(FLAG_CONTACT | FLAG_SLEEPING | FLAG_OWNER);
        expect.extend_from_slice(&9u32.to_le_bytes());
        for v in [0f32, 1., 0.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0f32, 0., 0., 1.] {
            expect.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(packed.0, expect);
    }

    #[test]
    fn pack_uses_validate() {
        let mut frame: BodyFrame =
            serde_json::from_str(include_str!("../../sdk/browser/body-frame.json")).unwrap();
        assert!(frame.pack(0).is_err());
        frame.bodies[0].rotation = [0.; 4];
        assert!(frame.pack(1).is_err());
    }
}
