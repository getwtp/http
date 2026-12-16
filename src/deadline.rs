//! Deadlines for one fetch: what each stage may wait for, and how much of the
//! whole budget is left to spend on it.
//!
//! A fetch is a sequence of blocking reads and writes against a relay that may
//! accept the connection and then stop forwarding, so every wait needs an end.
//! Each stage deadline is an idle one — it bounds the wait for the next thing to
//! happen, not the length of a stage — except `total`, which bounds the fetch
//! end to end.

use std::io;
use std::time::{Duration, Instant};

/// Longest wait each stage of a fetch may take.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// Reaching the relay: the TCP connect, the WebSocket upgrade and the WTP
    /// handshake.
    pub connect: Duration,
    /// The longest silence tolerated while the TLS handshake runs.
    pub tls: Duration,
    /// The longest silence tolerated once the request is on the wire.
    pub read: Duration,
    /// The whole fetch, redirects included.
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            tls: Duration::from_secs(15),
            read: Duration::from_secs(30),
            total: Duration::from_secs(300),
        }
    }
}

/// The end of the budget `Timeouts::total` allows.
#[derive(Debug, Clone, Copy)]
pub struct Deadline(Instant);

impl Deadline {
    pub fn after(limit: Duration) -> Self {
        Self(Instant::now() + limit)
    }

    /// What is left to spend, or `TimedOut` when the budget is gone.
    pub fn remaining(&self) -> io::Result<Duration> {
        let left = self.0.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(timed_out("the whole fetch ran out of time"))
        } else {
            Ok(left)
        }
    }
}

pub fn timed_out(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message.into())
}

/// A socket operation that hit its deadline: `WouldBlock` on most platforms,
/// `TimedOut` on some.
fn is_stall(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Turns the platform's stall error into the one a caller tests for, naming
/// what was being waited on and the deadline that expired. Every other error is
/// passed through untouched, because a refused connection is not a timeout.
pub fn stalled(e: io::Error, waiting_for: &str, limit: Duration) -> io::Error {
    if is_stall(&e) {
        timed_out(format!(
            "timed out after {} ms waiting for {waiting_for}",
            limit.as_millis()
        ))
    } else {
        e
    }
}
