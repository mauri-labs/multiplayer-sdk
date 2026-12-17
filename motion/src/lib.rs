//! Standalone motion journal and packed pose codec (no server or browser deps).
#![no_std]
extern crate alloc;

pub mod journal;
pub mod pose;

pub use journal::{InvalidAck, Journal, MAX_TICK};
pub use pose::{decode, encode, DecodeError, EncodeError, Mask, Pose, MAX_ROSTER_SLOTS};
