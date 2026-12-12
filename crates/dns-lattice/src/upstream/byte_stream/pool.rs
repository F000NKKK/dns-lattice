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
        loop {
            let idle = self
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop()?;
            if idle.since.elapsed() < self.idle_timeout {
                return Some(idle.stream);
            }
            // A provider-owned stream may execute arbitrary code in Drop.
            // Never destroy it while the pool lock is held.
            drop(idle);
        }
    }
    pub(super) fn put(&self, stream: Box<dyn ByteStream>) {
        if self.max_idle == 0 || self.idle_timeout.is_zero() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use dns_lattice_core::Result;
    use std::sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    };

    struct DropProbe {
        pool: Weak<IdlePool>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for DropProbe {
        fn drop(&mut self) {
            if let Some(pool) = self.pool.upgrade() {
                assert!(
                    pool.streams.try_lock().is_ok(),
                    "stream dropped under pool lock"
                );
            }
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl ByteStream for DropProbe {
        async fn write_all(&mut self, _: &[u8], _: Duration) -> Result<()> {
            unreachable!()
        }

        async fn read_exact(&mut self, _: &mut [u8], _: Duration) -> Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn expired_and_rejected_streams_drop_without_holding_pool_lock() {
        let pool = Arc::new(IdlePool::new(1, Duration::from_secs(30)));
        let drops = Arc::new(AtomicUsize::new(0));
        let probe = || {
            Box::new(DropProbe {
                pool: Arc::downgrade(&pool),
                drops: drops.clone(),
            })
        };
        pool.put(probe());
        pool.put(probe());
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // Expire the idle entry deterministically, without sleeping.
        pool.streams.lock().unwrap()[0].since = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        assert!(pool.take().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }
}
