//! Bounded idle stream reuse without background tasks or an executor.

use super::ByteStream;
use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

pub(super) struct Connection {
    pub(super) stream: Box<dyn ByteStream>,
    opened_at: Instant,
    pub(super) response_buffer: Vec<u8>,
}

impl Connection {
    pub(super) fn new(stream: Box<dyn ByteStream>) -> Self {
        Self {
            stream,
            opened_at: Instant::now(),
            response_buffer: Vec::new(),
        }
    }

    fn expired(&self, now: Instant, max_lifetime: Option<Duration>) -> bool {
        max_lifetime.is_some_and(|limit| now.saturating_duration_since(self.opened_at) >= limit)
    }
}

struct Idle {
    connection: Connection,
    since: Instant,
}

pub(super) struct IdlePool {
    streams: Mutex<Vec<Idle>>,
    max_idle: usize,
    idle_timeout: Duration,
    max_lifetime: Option<Duration>,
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
            max_lifetime: None,
        }
    }

    pub(super) fn with_idle_config(self, max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            max_lifetime: self.max_lifetime,
            ..Self::new(max_idle, idle_timeout)
        }
    }

    pub(super) fn with_max_lifetime(mut self, max_lifetime: Duration) -> Self {
        self.max_lifetime = Some(max_lifetime);
        self
    }

    fn enabled(&self) -> bool {
        self.max_idle > 0 && !self.idle_timeout.is_zero()
    }

    fn expired(&self, idle: &Idle, now: Instant) -> bool {
        now.saturating_duration_since(idle.since) >= self.idle_timeout
            || idle.connection.expired(now, self.max_lifetime)
    }

    pub(super) fn take(&self) -> Option<Connection> {
        if !self.enabled() {
            return None;
        }
        loop {
            let idle = self
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop()?;
            if !self.expired(&idle, Instant::now()) {
                return Some(idle.connection);
            }
            // A provider-owned stream may execute arbitrary code in Drop.
            // Never destroy it while the pool lock is held.
            drop(idle);
        }
    }

    /// Removes idle entries expired at the start of this maintenance pass.
    /// No stream destructor runs under the lock, and no background task is
    /// required. A single pass preserves the order of retained connections.
    pub(super) fn purge_expired(&self) -> usize {
        if !self.enabled() {
            return 0;
        }
        let now = Instant::now();
        let retired = {
            let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
            streams
                .extract_if(.., |idle| self.expired(idle, now))
                .collect::<Vec<_>>()
        };
        let removed = retired.len();
        drop(retired);
        removed
    }

    pub(super) fn put(&self, mut connection: Connection) {
        if !self.enabled() {
            return;
        }
        // Retain a small receive buffer per idle connection, not the largest
        // response ever received. Large allocations are freed before locking.
        const MAX_RETAINED_RESPONSE_CAPACITY: usize = 4096;
        connection.response_buffer.clear();
        if connection.response_buffer.capacity() > MAX_RETAINED_RESPONSE_CAPACITY {
            connection.response_buffer = Vec::new();
        }
        let retired = {
            let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            if connection.expired(now, self.max_lifetime) {
                return;
            }
            // A full pool must not reject a fresh connection merely because
            // an older, expired entry still occupies a slot.
            let retired = if streams.len() == self.max_idle {
                let Some(index) = streams.iter().position(|idle| self.expired(idle, now)) else {
                    return;
                };
                Some(streams.remove(index))
            } else {
                None
            };
            streams.push(Idle {
                connection,
                since: now,
            });
            retired
        };
        drop(retired);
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
    fn maintenance_purges_only_expired_connections_and_preserves_order() {
        let pool = Arc::new(IdlePool::new(4, Duration::from_secs(30)));
        let drops = Arc::new(AtomicUsize::new(0));
        for capacity in [128, 256, 512, 1024] {
            let mut connection = Connection::new(Box::new(DropProbe {
                pool: Arc::downgrade(&pool),
                drops: drops.clone(),
            }));
            connection.response_buffer = Vec::with_capacity(capacity);
            pool.put(connection);
        }
        {
            let mut streams = pool.streams.lock().unwrap();
            let expired = Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap();
            streams[0].since = expired;
            streams[2].since = expired;
        }
        assert_eq!(pool.purge_expired(), 2);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(pool.purge_expired(), 0);
        assert_eq!(pool.take().unwrap().response_buffer.capacity(), 1024);
        assert_eq!(pool.take().unwrap().response_buffer.capacity(), 256);
        assert!(pool.take().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn idle_response_storage_is_capped_independently_of_message_size() {
        let pool = Arc::new(IdlePool::new(1, Duration::from_secs(30)));
        let drops = Arc::new(AtomicUsize::new(0));
        let mut connection = Connection::new(Box::new(DropProbe {
            pool: Arc::downgrade(&pool),
            drops: drops.clone(),
        }));
        connection.response_buffer = vec![1; 65535];
        pool.put(connection);
        let mut connection = pool.take().unwrap();
        assert_eq!(connection.response_buffer.capacity(), 0);
        connection.response_buffer = vec![1; 1024];
        let allocation = connection.response_buffer.as_ptr();
        pool.put(connection);
        let connection = pool.take().unwrap();
        assert!(connection.response_buffer.is_empty());
        assert_eq!(connection.response_buffer.as_ptr(), allocation);
    }

    #[test]
    fn full_pool_replaces_expired_connection_without_growing() {
        let pool = Arc::new(IdlePool::new(1, Duration::from_secs(30)));
        let drops = Arc::new(AtomicUsize::new(0));
        let probe = || {
            Connection::new(Box::new(DropProbe {
                pool: Arc::downgrade(&pool),
                drops: drops.clone(),
            }))
        };

        pool.put(probe());
        pool.streams.lock().unwrap()[0].since = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        pool.put(probe());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(pool.streams.lock().unwrap().len(), 1);
        assert!(pool.take().is_some());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn connection_age_survives_reuse_and_expired_returns_are_discarded() {
        let pool = Arc::new(
            IdlePool::disabled()
                .with_max_lifetime(Duration::from_secs(30))
                .with_idle_config(1, Duration::from_secs(60)),
        );
        let drops = Arc::new(AtomicUsize::new(0));
        let connection = Connection::new(Box::new(DropProbe {
            pool: Arc::downgrade(&pool),
            drops: drops.clone(),
        }));
        let opened_at = connection.opened_at;
        pool.put(connection);
        let mut connection = pool.take().unwrap();
        assert_eq!(connection.opened_at, opened_at);
        connection.opened_at = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        pool.put(connection);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(pool.take().is_none());
    }

    #[test]
    fn expired_lifetime_is_detected_before_reuse_even_with_recent_idle_time() {
        let pool = Arc::new(
            IdlePool::new(1, Duration::from_secs(60)).with_max_lifetime(Duration::from_secs(30)),
        );
        let drops = Arc::new(AtomicUsize::new(0));
        pool.put(Connection::new(Box::new(DropProbe {
            pool: Arc::downgrade(&pool),
            drops: drops.clone(),
        })));
        pool.streams.lock().unwrap()[0].connection.opened_at = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        assert!(pool.take().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn zero_lifetime_disables_reuse_in_either_configuration_order() {
        let pools = [
            IdlePool::disabled()
                .with_max_lifetime(Duration::ZERO)
                .with_idle_config(1, Duration::from_secs(30)),
            IdlePool::disabled()
                .with_idle_config(1, Duration::from_secs(30))
                .with_max_lifetime(Duration::ZERO),
        ];
        for pool in pools {
            let pool = Arc::new(pool);
            let drops = Arc::new(AtomicUsize::new(0));
            pool.put(Connection::new(Box::new(DropProbe {
                pool: Arc::downgrade(&pool),
                drops: drops.clone(),
            })));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert!(pool.take().is_none());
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
        pool.put(Connection::new(probe()));
        pool.put(Connection::new(probe()));
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // Expire the idle entry deterministically, without sleeping.
        pool.streams.lock().unwrap()[0].since = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        assert!(pool.take().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }
}
