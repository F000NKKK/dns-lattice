//! Non-privileged composition tests through the public Lattice facades.

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll, Waker},
    };

    use async_lattice::{
        executor::BackgroundExecutor,
        runtime::{completion::Completion, semaphore::Semaphore},
    };
    use net_lattice::backend::AsyncEventReceiver;
    use tunnel_lattice::{Capability, CapabilityProvider, Tunnel};
    use tunnel_lattice_async::PacketPool;

    struct NoDevice;

    impl CapabilityProvider for NoDevice {
        type Set = Capability;

        fn capabilities(&self) -> Capability {
            Capability::empty()
        }
    }

    #[test]
    fn providers_share_cap_potentia_identity_without_merging_domain_sets() {
        fn tunnel(provider: &dyn CapabilityProvider<Set = Capability>) -> bool {
            let shared: &dyn cap_potentia_core::CapabilityProvider<Set = Capability> = provider;
            shared.capabilities().is_empty()
        }
        fn net(
            provider: &dyn net_lattice::CapabilityProvider<Set = net_lattice::Capability>,
        ) -> &dyn cap_potentia_core::CapabilityProvider<Set = net_lattice::Capability> {
            provider
        }
        struct NoNet;
        impl net_lattice::CapabilityProvider for NoNet {
            type Set = net_lattice::Capability;

            fn capabilities(&self) -> Self::Set {
                Self::Set::empty()
            }
        }
        assert!(net(&NoNet).capabilities().is_empty());
        assert!(tunnel(&NoDevice));
    }

    // This assignment can compile only when the DNS re-export has the same
    // crate identity as the executor trait imported directly by the app.
    fn shared_executor(
        executor: &dyn dns_lattice::executor::BackgroundExecutor,
    ) -> &dyn BackgroundExecutor {
        executor
    }

    #[test]
    fn shared_native_runtime_drives_a_timer() {
        use async_lattice::runtime::timer::Clock;
        use std::time::{Duration, Instant};

        let mut runtime = async_lattice::native::Runtime::new().unwrap();
        let clock = runtime.handle();
        let wake = Instant::now() + Duration::from_millis(5);
        let fired = runtime
            .block_on_until(Instant::now() + Duration::from_secs(5), async {
                clock.sleep_until(wake).await;
                Instant::now()
            })
            .unwrap();
        assert!(fired >= wake);
    }

    #[test]
    fn one_application_composes_all_three_facades() {
        let _: fn(&dyn dns_lattice::executor::BackgroundExecutor) -> &dyn BackgroundExecutor =
            shared_executor;
        let semaphore: Arc<dns_lattice::executor::runtime::semaphore::Semaphore> =
            Semaphore::new(1);
        let permit = semaphore.try_acquire().unwrap();
        assert_eq!(semaphore.available_permits(), 0);

        assert!(Tunnel::new(NoDevice).capabilities().is_empty());

        let pool = PacketPool::new(2, 1500).unwrap();
        assert_eq!(pool.slots(), 2);
        assert_eq!(pool.available(), 2);
        assert_eq!(pool.buf_len(), 1500);

        let completion = Completion::new();
        let mut wait = completion.wait();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut wait).poll(&mut cx).is_pending());

        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        assert!(Pin::new(&mut receiver).poll_recv(&mut cx).is_pending());
        assert!(sender.send(42_u32, || 0));
        let Poll::Ready(Some(Ok(value))) = Pin::new(&mut receiver).poll_recv(&mut cx) else {
            panic!("event not delivered");
        };
        completion.complete(value).unwrap();
        assert_eq!(Pin::new(&mut wait).poll(&mut cx), Poll::Ready(&42));

        drop(sender);
        assert!(matches!(
            Pin::new(&mut receiver).poll_recv(&mut cx),
            Poll::Ready(None)
        ));
        drop(permit);
        assert_eq!(semaphore.available_permits(), 1);
    }
}

#[cfg(test)]
mod adapters;
