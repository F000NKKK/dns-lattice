//! Runtime-neutral primitives shared by the pooled transports.
//!
//! These modules provide admission and deadline building blocks that do not
//! select or start any async runtime. The application still owns scheduling
//! through the application-provided `BackgroundExecutor`; these primitives
//! coordinate waiters directly through their task `Waker`s (no runtime channel
//! or notification crate is involved).
//!
//! - `semaphore` is a bounded, fair (FIFO) async permit pool that replaces
//!   `tokio::sync::Semaphore` for admission control.
//! - `timer` builds a deadline future from the executor's timer and races a
//!   user future against it.

pub mod semaphore;
pub mod timer;
