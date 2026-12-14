use super::*;
use crate::upstream::UpstreamBackend;
use async_trait::async_trait;
use dns_lattice_core::Result;
use dns_lattice_model::{
    Class, Edns, Header, Name, Opcode, Question, RData, Rcode, RecordType, ResourceRecord,
    SplitDnsPolicy, UpstreamGroupId,
};

struct LargeAnswer;
#[async_trait]
impl UpstreamBackend for LargeAnswer {
    async fn resolve(&self, query: &Message) -> Result<Message> {
        let mut response = query.clone();
        response.header.qr = true;
        for i in 0..80u8 {
            response.answers.push(ResourceRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 60,
                rdata: RData::A([192, 0, 2, i].into()),
            });
        }
        Ok(response)
    }
}

fn handler() -> RequestHandler {
    let group = UpstreamGroupId::new("test");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    RequestHandler::new(Arc::new(
        Resolver::builder(policy)
            .backend(group, LargeAnswer)
            .build(),
    ))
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

#[test]
fn stream_preserves_full_answer_udp_truncates_and_invalid_data_is_dropped() {
    crate::test_runtime::run(async {
        let handler = handler();
        let data = query().encode().unwrap();
        let stream = handler.handle_stream_message(&data).await.unwrap();
        let stream = Message::decode(&stream).unwrap();
        assert_eq!(stream.answers.len(), 80);
        assert!(!stream.header.truncated);
        let udp = handler.handle_datagram(&data).await.unwrap();
        assert!(udp.len() <= 512);
        let udp = Message::decode(&udp).unwrap();
        assert!(udp.header.truncated);
        assert!(udp.answers.is_empty());
        assert_eq!(udp.header.id, 42);
        assert!(handler.handle_datagram(&[1, 2]).await.is_none());
        assert!(handler.handle_stream_message(&[1, 2]).await.is_none());
    });
}

#[test]
fn edns_version_error_is_local_and_preserves_udp_limit() {
    crate::test_runtime::run(async {
        let handler = handler().with_edns_udp_payload_size(800);
        let mut query = query();
        let mut edns = Edns::new(700);
        edns.set_version(1).set_dnssec_ok(true);
        query.set_edns(Some(edns));
        let bytes = handler
            .handle_datagram(&query.encode().unwrap())
            .await
            .unwrap();
        assert!(bytes.len() <= 700);
        let response = Message::decode(&bytes).unwrap();
        assert!(response.answers.is_empty());
        let edns = response.edns().unwrap().unwrap();
        assert_eq!(edns.extended_rcode(), 1);
        assert_eq!(edns.udp_payload_size(), 800);
        assert!(edns.dnssec_ok());
    });
}
