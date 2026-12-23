//! Netfilter over netlink: Snitchhiker's `nf_tables` table and its NFQUEUE queues, without libnftables or
//! `libnetfilter_queue` (both GPL, and libnftables reads every table's sets before changing any).

// What is parsed here comes from outside: an overflow or a panic would be someone else's to cause.
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects, clippy::panic))]

pub mod netlink;
pub mod nftables;
pub mod packet;
pub mod queue;
pub mod route;
pub mod sockdiag;
