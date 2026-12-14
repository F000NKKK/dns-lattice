//! Bound ordinary unit tests with the same native runtime as DNS composition.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use async_lattice::native::Runtime;

pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    drive(&mut Runtime::new().unwrap(), future)
}

pub(crate) fn drive<T>(runtime: &mut Runtime, future: impl Future<Output = T>) -> T {
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), future)
        .unwrap()
}
