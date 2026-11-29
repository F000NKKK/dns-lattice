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
        assert_eq!(timeout, Duration::from_secs(2));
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
    async_io::block_on(backend.resolve(&query()))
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
        async_io::block_on(backend.resolve(&query())),
        Err(Error::Timeout)
    ));
}
