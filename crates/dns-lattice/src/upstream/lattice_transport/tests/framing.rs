use dns_lattice_model::{RData, ResourceRecord};

use super::*;

const MAX_DNS_PAYLOAD: usize = u16::MAX as usize;

#[test]
fn native_tcp_reads_the_full_maximum_dns_frame_and_the_following_response() {
    fn full_answer(mut response: Message) -> Message {
        let name = response.questions[0].name.clone();
        response.header.qr = true;
        response.answers = (0..2400)
            .map(|index| ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                class: Class::In,
                ttl: 60,
                rdata: RData::A(std::net::Ipv4Addr::from(index)),
            })
            .collect();
        const PRIVATE_TYPE: u16 = 65280;
        response.additionals.push(ResourceRecord {
            name,
            rtype: RecordType::Other(PRIVATE_TYPE),
            class: Class::In,
            ttl: 60,
            rdata: RData::Unknown {
                rtype: PRIVATE_TYPE,
                data: vec![],
            },
        });
        let remaining = MAX_DNS_PAYLOAD - response.encode().unwrap().len();
        let RData::Unknown { data, .. } = &mut response.additionals[0].rdata else {
            unreachable!();
        };
        *data = (0..remaining).map(|i| (i % 251) as u8).collect();
        response
    }

    crate::test_runtime::run_with(|handle| async move {
        let provider = NativeProvider::new(handle.reactor().clone());
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let timeout = Duration::from_secs(5);
        let backend = TransportTcpBackend::new(
            TcpBackendConfig {
                server: listener.local_addr().unwrap(),
                connect_timeout: timeout,
                read_timeout: timeout,
            },
            PoolConfig::new().max_connections(1).max_in_flight(2),
            provider,
            Arc::new(handle),
        )
        .unwrap();
        let large = query(17, "a.example");
        let small = query(18, "next.example");
        let (done, wait) = oneshot::channel();

        let server = async {
            let (mut reader, mut writer) = listener.accept().await.unwrap().split();
            let mut buffer = Vec::new();
            let first = read_message(&mut reader, &mut buffer).await;
            let second = read_message(&mut reader, &mut buffer).await;
            let (big, mut following) = if first.questions == large.questions {
                (first, second)
            } else {
                (second, first)
            };
            assert_eq!(big.questions, large.questions);
            assert_eq!(following.questions, small.questions);
            following.header.qr = true;

            let mut frames = encode_frame(&full_answer(big)).unwrap();
            assert_eq!(frames.len(), MAX_DNS_PAYLOAD + 2);
            assert_eq!(&frames[..2], &u16::MAX.to_be_bytes());
            frames.extend_from_slice(&encode_frame(&following).unwrap());
            // Put at least two application writes around the length prefix,
            // then send the last bytes of the large and small frames together.
            write_all(&mut writer, &frames[..1]).await.unwrap();
            write_all(&mut writer, &frames[1..MAX_DNS_PAYLOAD - 17])
                .await
                .unwrap();
            write_all(&mut writer, &frames[MAX_DNS_PAYLOAD - 17..])
                .await
                .unwrap();
            wait.await.unwrap();
        };
        let client = async {
            let (received_large, received_small) =
                async_lattice::join!(backend.resolve(&large), backend.resolve(&small));
            assert_eq!(received_large.unwrap(), full_answer(large.clone()));
            let mut expected = small.clone();
            expected.header.qr = true;
            assert_eq!(received_small.unwrap(), expected);
            let stats = backend.pool_stats();
            assert_eq!(stats.connections_opened(), 1);
            assert_eq!(stats.retries(), 0);
            assert_eq!(stats.in_flight(), 0);
            done.send(()).unwrap();
        };
        async_lattice::join!(server, client);
    });
}
