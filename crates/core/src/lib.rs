//! The parts of Snitchhiker that do no I/O: the rule model, the matching engine, the query language and path
//! generalisation. Shared by the daemon and the clients.

// What is parsed here comes from outside: an overflow or a panic would be someone else's to cause.
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects, clippy::panic))]

pub mod blocklist;
pub mod context;
pub mod destination;
pub mod engine;
pub mod envelope;
pub mod generalize;
pub mod lint;
pub mod opensnitch;
pub mod pattern;
pub mod proposal;
pub mod query;
pub mod rule;
pub mod spec;
pub mod suggest;
pub mod system;
