use super::*;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};

struct Mock {
    status: u16,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}
#[async_trait]
impl DohTransport for Mock {
    async fn exchange(&self, query: &[u8], timeout: Duration, max: usize) -> Result<DohResponse> {
        assert_eq!(Message::decode(query).unwrap().header.id, 0);
        assert!(!timeout.is_zero() && timeout <= Duration::from_secs(2));
        assert_eq!(max, 65535);
        Ok(DohResponse {
            status: self.status,
            content_type: self.content_type.map(str::to_owned),
            body: self.body.clone(),
        })
    }
}
fn query() -> Message {
    Message {
        header: Header {
            id: 42,
            qr: false,
            opcode: Opcode::Query,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authenticated_data: false,
            checking_disabled: false,
            rcode: Rcode::NoError,
        },
        questions: vec![Question {
            name: Name::from_ascii("example.com").unwrap(),
            qtype: RecordType::A,
            qclass: Class::In,
        }],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
    }
}
fn run(status: u16, content_type: Option<&'static str>, body: Vec<u8>) -> Result<Message> {
    let backend = HttpBackend::new(
        Arc::new(Mock {
            status,
            content_type,
            body,
        }),
        Duration::from_secs(2),
    );
    crate::test_runtime::run(backend.resolve(&query()))
}
#[test]
fn valid_answer_restores_request_id() {
    let mut answer = query();
    answer.header.qr = true;
    answer.header.id = 0;
    let result = run(
        200,
        Some("Application/DNS-Message; charset=binary"),
        answer.encode().unwrap(),
    )
    .unwrap();
    assert_eq!(result.header.id, 42);
    assert!(result.header.qr);
}
#[test]
fn rejects_http_failures_wrong_media_types_and_oversized_body() {
    for (status, content_type, body) in [
        (503, Some("application/dns-message"), vec![]),
        (200, None, vec![]),
        (200, Some("text/html"), vec![]),
        (200, Some("application/dns-message"), vec![0; 65536]),
    ] {
        assert!(matches!(
            run(status, content_type, body),
            Err(Error::Transport(_))
        ));
    }
}
#[test]
fn rejects_malformed_reflected_and_mismatched_dns_messages() {
    let mut wrong = query();
    assert!(matches!(
        run(200, Some("application/dns-message"), vec![1]),
        Err(Error::Transport(_))
    ));
    assert!(matches!(
        run(
            200,
            Some("application/dns-message"),
            wrong.encode().unwrap()
        ),
        Err(Error::Transport(_))
    ));
    wrong.header.qr = true;
    wrong.questions[0].name = Name::from_ascii("other.example").unwrap();
    assert!(matches!(
        run(
            200,
            Some("application/dns-message"),
            wrong.encode().unwrap()
        ),
        Err(Error::Transport(_))
    ));
}
#[test]
fn zero_timeout_does_not_call_transport() {
    let backend = HttpBackend::new(
        Arc::new(Mock {
            status: 200,
            content_type: None,
            body: vec![],
        }),
        Duration::ZERO,
    );
    assert!(matches!(
        crate::test_runtime::run(backend.resolve(&query())),
        Err(Error::Timeout)
    ));
}

#[test]
fn body_moves_first_chunk_and_rejects_overflow_without_mutation() {
    let first = vec![1, 2, 3];
    let address = first.as_ptr();
    let mut body = DohBody::new(4);
    body.append_owned(first).unwrap();
    assert_eq!(body.bytes.as_ptr(), address);
    assert!(body.append(&[4, 5]).is_err());
    assert_eq!(body.bytes, [1, 2, 3]);
    body.append(&[4]).unwrap();
    assert_eq!(body.into_bytes(), [1, 2, 3, 4]);

    let mut body = DohBody::new(usize::MAX);
    assert!(body.append_owned(vec![0; MAX_DNS_MESSAGE + 1]).is_err());
    assert!(body.into_bytes().is_empty());
}

#[test]
fn backend_uses_owned_exchange_when_transport_supports_it() {
    struct Owned;

    #[async_trait]
    impl DohTransport for Owned {
        async fn exchange(&self, _: &[u8], _: Duration, _: usize) -> Result<DohResponse> {
            panic!("borrowed exchange must not be used")
        }

        async fn exchange_owned(
            &self,
            query: Vec<u8>,
            _: Duration,
            max: usize,
        ) -> Result<DohResponse> {
            let mut answer = Message::decode(&query).unwrap();
            assert_eq!(answer.header.id, 0);
            answer.header.qr = true;
            let mut body = DohBody::new(max);
            body.append_owned(answer.encode().unwrap())?;
            Ok(DohResponse {
                status: 200,
                content_type: Some("application/dns-message".into()),
                body: body.into_bytes(),
            })
        }
    }

    let backend = HttpBackend::new(Arc::new(Owned), Duration::from_secs(2));
    assert_eq!(
        crate::test_runtime::run(backend.resolve(&query()))
            .unwrap()
            .header
            .id,
        42
    );
}

#[test]
fn outer_deadline_cancels_unresponsive_http_exchange() {
    use async_lattice::executor::{BackgroundTask, BoxTask};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TimerExecutor(async_lattice::native::RuntimeHandle);
    impl BackgroundExecutor for TimerExecutor {
        fn spawn(&self, _: BoxTask) -> Box<dyn BackgroundTask> {
            panic!("HTTP backend must not spawn background tasks")
        }

        fn sleep(&self, duration: Duration) -> BoxTask {
            BackgroundExecutor::sleep(&self.0, duration)
        }
    }

    struct Pending(Arc<AtomicBool>);
    struct DropProbe<'a>(&'a AtomicBool);

    impl Drop for DropProbe<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[async_trait]
    impl DohTransport for Pending {
        async fn exchange(&self, _: &[u8], _: Duration, _: usize) -> Result<DohResponse> {
            let _probe = DropProbe(&self.0);
            std::future::pending().await
        }
    }

    let mut runtime = async_lattice::native::Runtime::new().unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let backend = HttpBackend::new(
        Arc::new(Pending(Arc::clone(&cancelled))),
        Duration::from_millis(100),
    )
    .with_executor(Arc::new(TimerExecutor(runtime.handle())));
    assert!(matches!(
        crate::test_runtime::drive(&mut runtime, backend.resolve(&query())),
        Err(Error::Timeout)
    ));
    assert!(cancelled.load(Ordering::Acquire));
}

#[test]
fn overdue_http_transport_failure_is_reported_as_timeout_without_outer_timer() {
    use async_lattice::{native::RuntimeHandle, runtime::timer::Clock};

    struct Failed {
        clock: RuntimeHandle,
        late: bool,
    }

    #[async_trait]
    impl DohTransport for Failed {
        async fn exchange(&self, _: &[u8], remaining: Duration, _: usize) -> Result<DohResponse> {
            if self.late {
                self.clock
                    .sleep_until(Instant::now() + remaining + Duration::from_millis(25))
                    .await;
            }
            Err(Error::Tls("fixture handshake failure".into()))
        }
    }

    let mut runtime = async_lattice::native::Runtime::new().unwrap();
    // A timely error still retains its original category.
    let timely = HttpBackend::new(
        Arc::new(Failed {
            clock: runtime.handle(),
            late: false,
        }),
        Duration::from_secs(2),
    );
    let request = query();
    assert!(matches!(
        crate::test_runtime::drive(&mut runtime, timely.resolve(&request)),
        Err(Error::Tls(_))
    ));

    let late = HttpBackend::new(
        Arc::new(Failed {
            clock: runtime.handle(),
            late: true,
        }),
        Duration::from_millis(100),
    );
    let result = runtime
        .block_on_until(
            Instant::now() + Duration::from_secs(2),
            late.resolve(&request),
        )
        .unwrap();
    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
}
