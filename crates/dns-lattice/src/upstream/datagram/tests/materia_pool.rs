use super::*;
use std::{
    alloc::Layout,
    future::Future,
    task::{Context, Waker},
};

fn pool() -> SlabPool {
    SlabPool::new(Layout::from_size_align(UDP_RECV_BUFFER_LEN, 64).unwrap(), 1).unwrap()
}

#[test]
fn pooled_udp_reuses_the_materia_slot_for_send_receive_retry_and_next_query() {
    let pool = pool();
    let lease = pool.try_borrow().unwrap();
    let address = lease.as_ref().as_ptr() as usize;
    drop(lease);

    let query = query();
    let mut rejected = query.clone();
    rejected.header.qr = true;
    rejected.header.rcode = Rcode::FormErr;
    let mut answer = query.clone();
    answer.header.qr = true;
    let socket = Arc::new(MockSocket::default());
    socket.received.lock().unwrap().extend([
        rejected.encode().unwrap(),
        answer.encode().unwrap(),
        answer.encode().unwrap(),
    ]);
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let backend = backend(Arc::clone(&socket), fallback)
        .with_edns_udp_payload_size(1232)
        .with_buffer_pool(pool.clone())
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            crate::test_runtime::run(backend.resolve(&query)).unwrap(),
            answer
        );
        assert_eq!(
            pool.try_borrow().unwrap().as_ref().as_ptr() as usize,
            address
        );
    }
    assert_eq!(*socket.send_buffers.lock().unwrap(), [address; 3]);
    assert_eq!(*socket.receive_buffers.lock().unwrap(), [address; 3]);
    assert_eq!(socket.connects.load(Ordering::SeqCst), 2);
}

#[test]
fn pool_exhaustion_never_opens_socket_and_cancellation_returns_slot() {
    let pool = pool();
    let socket = Arc::new(MockSocket::default());
    // An invalid response forces a cooperative yield while the lease is held.
    socket.received.lock().unwrap().push_back(vec![0]);
    let fallback = Arc::new(Fallback(AtomicUsize::new(0)));
    let backend = backend(Arc::clone(&socket), fallback)
        .with_buffer_pool(pool.clone())
        .unwrap();
    let request = query();
    let mut first = Box::pin(backend.resolve(&request));
    let mut context = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut context).is_pending());
    assert!(pool.try_borrow().is_err());
    let mut second = Box::pin(backend.resolve(&request));
    let result = second.as_mut().poll(&mut context);
    assert!(matches!(
        result,
        std::task::Poll::Ready(Err(Error::Transport(message)))
            if message.contains("pool exhausted")
    ));
    assert_eq!(socket.connects.load(Ordering::SeqCst), 1);
    drop(second);
    drop(first);
    assert!(pool.try_borrow().is_ok());

    let mut answer = request.clone();
    answer.header.qr = true;
    socket
        .received
        .lock()
        .unwrap()
        .push_back(answer.encode().unwrap());
    assert_eq!(
        crate::test_runtime::run(backend.resolve(&request)).unwrap(),
        answer
    );
    assert!(pool.try_borrow().is_ok());
}

#[test]
fn pool_lease_is_released_before_stream_fallback_and_after_io_error() {
    struct InspectPool(SlabPool);
    #[async_trait]
    impl UpstreamBackend for InspectPool {
        async fn resolve(&self, query: &Message) -> Result<Message> {
            assert!(self.0.try_borrow().is_ok());
            let mut answer = query.clone();
            answer.header.qr = true;
            Ok(answer)
        }
    }

    let pool = pool();
    let request = query();
    let mut truncated = request.clone();
    truncated.header.qr = true;
    truncated.header.truncated = true;
    let socket = Arc::new(MockSocket::default());
    socket
        .received
        .lock()
        .unwrap()
        .push_back(truncated.encode().unwrap());
    let backend = DatagramBackend::new(
        UdpBackendConfig {
            server: "127.0.0.1:53".parse().unwrap(),
            timeout: Duration::from_secs(2),
            bind_addr: None,
        },
        Arc::new(Provider(socket)),
        Arc::new(InspectPool(pool.clone())),
    )
    .with_buffer_pool(pool.clone())
    .unwrap();
    assert!(
        !crate::test_runtime::run(backend.resolve(&request))
            .unwrap()
            .header
            .truncated
    );
    assert!(pool.try_borrow().is_ok());
    // The mock has no subsequent response and returns Timeout.
    assert_eq!(
        crate::test_runtime::run(backend.resolve(&request)),
        Err(Error::Timeout)
    );
    assert!(pool.try_borrow().is_ok());
}

#[test]
fn rejects_empty_or_undersized_pool() {
    for (size, capacity) in [(UDP_RECV_BUFFER_LEN - 1, 1), (UDP_RECV_BUFFER_LEN, 0)] {
        let pool = SlabPool::new(Layout::from_size_align(size, 1).unwrap(), capacity).unwrap();
        let backend = backend(
            Arc::new(MockSocket::default()),
            Arc::new(Fallback(AtomicUsize::new(0))),
        );
        assert!(matches!(
            backend.with_buffer_pool(pool),
            Err(Error::Transport(_))
        ));
    }
}
