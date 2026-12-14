//! Async DNS coordination on the shared Async Lattice primitives.
#![forbid(unsafe_code)]

pub mod flight;
pub mod multiplex;
mod pending_table;
pub mod wire;

#[cfg(test)]
mod test_runtime {
    use std::{
        future::Future,
        time::{Duration, Instant},
    };

    pub(super) fn run<T>(future: impl Future<Output = T>) -> T {
        let mut runtime = async_lattice::native::Runtime::new().unwrap();
        runtime
            .block_on_until(Instant::now() + Duration::from_secs(5), future)
            .unwrap()
    }
}
