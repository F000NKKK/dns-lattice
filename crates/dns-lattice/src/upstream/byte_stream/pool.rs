//! Bounded idle stream reuse without background tasks or an executor.

use super::ByteStream;
use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

struct Idle {
    stream: Box<dyn ByteStream>,
    since: Instant,
}

pub(super) struct IdlePool {
    streams: Mutex<Vec<Idle>>,
    max_idle: usize,
    idle_timeout: Duration,
}

impl IdlePool {
    pub(super) fn disabled() -> Self {
        Self::new(0, Duration::ZERO)
    }
    pub(super) fn new(max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            streams: Mutex::new(Vec::new()),
            max_idle,
            idle_timeout,
        }
    }
    pub(super) fn take(&self) -> Option<Box<dyn ByteStream>> {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(idle) = streams.pop() {
            if idle.since.elapsed() < self.idle_timeout {
                return Some(idle.stream);
            }
        }
        None
    }
    pub(super) fn put(&self, stream: Box<dyn ByteStream>) {
        if self.idle_timeout.is_zero() {
            return;
        }
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        if streams.len() < self.max_idle {
            streams.push(Idle {
                stream,
                since: Instant::now(),
            });
        }
    }
}
