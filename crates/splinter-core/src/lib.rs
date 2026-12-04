//! Platform-independent core of Splinter.
//!
//! This crate knows nothing about WinDivert or Windows. It takes raw IP
//! packets as byte slices and decides what to do with them (pass, drop, or
//! replace with a list of crafted packets). That keeps every trick testable
//! on any OS.

pub mod checksum;
pub mod dns;
pub mod engine;
pub mod fake;
pub mod filter;
pub mod http;
pub mod packet;
pub mod probe;
pub mod rng;
pub mod strategy;
pub mod tcpflow;
pub mod tls;
pub mod udp;

#[cfg(test)]
mod testutil;

pub use engine::{Direction, Engine, Stats, Verdict};
pub use strategy::{DnsRedirect, Strategy};
