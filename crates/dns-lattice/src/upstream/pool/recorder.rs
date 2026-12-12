use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::observability::{ObservabilitySink, ObserveEvent, PoolCloseReason, PoolEvent};

type Check = Box<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
pub(crate) struct Recorder {
    events: Mutex<Vec<PoolEvent>>,
    panics: AtomicBool,
    check: Mutex<Option<Check>>,
    checked: Mutex<Vec<bool>>,
}

impl Recorder {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Recorder::default())
    }

    /// A recorder whose callback panics after recording.
    pub(crate) fn panicking() -> Arc<Self> {
        let recorder = Recorder::default();
        recorder.panics.store(true, Ordering::SeqCst);
        Arc::new(recorder)
    }

    /// Runs `check` inside every callback and keeps its results.
    pub(crate) fn check_with(&self, check: impl Fn() -> bool + Send + Sync + 'static) {
        *self.check.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(check));
    }

    pub(crate) fn events(&self) -> Vec<PoolEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn checked(&self) -> Vec<bool> {
        self.checked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn opened(&self) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, PoolEvent::ConnectionOpened { .. }))
            .count()
    }

    pub(crate) fn retried(&self) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, PoolEvent::QueryRetried { .. }))
            .count()
    }

    pub(crate) fn closed(&self) -> Vec<PoolCloseReason> {
        self.events()
            .iter()
            .filter_map(|e| match e {
                PoolEvent::ConnectionClosed { reason, .. } => Some(*reason),
                _ => None,
            })
            .collect()
    }
}

impl ObservabilitySink for Recorder {
    fn record(&self, _event: &ObserveEvent) {}

    fn record_upstream_pool(&self, event: &PoolEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
        if let Some(check) = self
            .check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let ok = check();
            self.checked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(ok);
        }
        assert!(!self.panics.load(Ordering::SeqCst), "sink panic");
    }
}
