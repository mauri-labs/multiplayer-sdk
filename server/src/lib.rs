//! Shared native multiplayer primitives. No dependency on a portal, database or renderer.
pub mod affinity;
pub mod latest;
#[cfg(feature="transport")]
pub mod endpoint_loop;
pub mod db_jobs;
pub mod metrics;
pub mod persistence;
pub mod replication;
pub mod runtime;
pub mod sessions;
pub mod timing;
pub mod presence;
pub mod cells;

pub mod commands;
pub mod rows;
pub mod authority;
pub mod distributed;
pub mod migration;
pub mod resident;
pub mod shared_save;
pub mod workers;
pub mod admission;
pub mod delivery;
mod dictionary;
pub mod spatial;
mod varint;
#[cfg(feature="remote")]
pub mod remote;
pub mod checkpoints;
pub mod read_batch;
pub mod catalog;
pub mod objects;

pub mod bodies;
pub mod pressure;
pub mod outbox;
pub mod history;
pub mod transfers;

#[cfg(feature="transport")]
pub mod transport;

#[cfg(feature="transport")]
pub mod match_stream;
