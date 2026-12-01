use super::*;
use crate::engine::Resolver;
use crate::server::RequestHandler;
use dns_lattice_model::{
    Class, Header, Message, Name, Opcode, Question, Rcode, RecordType, SplitDnsPolicy,
};
use std::{
    io::{Read, Write},
    net::{TcpStream, UdpSocket},
    sync::Arc,
    time::Duration,
};

fn handler() -> RequestHandler {
    RequestHandler::new(Arc::new(
        Resolver::builder(SplitDnsPolicy::builder().build()).build(),
    ))
}
fn query(id: u16) -> Vec<u8> {
    Message {
        header: Header {
            id,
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
    .encode()
    .unwrap()
}
fn run_server(
    tokio: bool,
    task: impl Future<Output = ()> + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if tokio {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(task);
        } else {
            async_io::block_on(task);
        }
    })
}
fn run_roundtrip(tokio: bool) {
    let udp = AsyncIoDatagramListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = udp.local_addr().unwrap();
    let thread = run_server(tokio, async move {
        handler().serve_datagram_once(&udp).await.unwrap();
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.send_to(&query(12), address).unwrap();
    let mut bytes = [0; 512];
    let (len, _) = client.recv_from(&mut bytes).unwrap();
    let response = Message::decode(&bytes[..len]).unwrap();
    assert_eq!(response.header.id, 12);
    assert_eq!(response.header.rcode, Rcode::ServFail);
    thread.join().unwrap();

    let tcp = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = tcp.local_addr().unwrap();
    let thread = run_server(tokio, async move {
        let (stream, _) = tcp.accept().await.unwrap();
        // Connection close ends the server loop as an I/O error.
        assert!(
            handler()
                .serve_stream(stream, Duration::from_secs(3))
                .await
                .is_err()
        );
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    for id in [13, 14] {
        let data = query(id);
        client
            .write_all(&(data.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&data).unwrap();
        let mut prefix = [0; 2];
        client.read_exact(&mut prefix).unwrap();
        let mut data = vec![0; u16::from_be_bytes(prefix) as usize];
        client.read_exact(&mut data).unwrap();
        let response = Message::decode(&data).unwrap();
        assert_eq!(response.header.id, id);
        assert_eq!(response.header.rcode, Rcode::ServFail);
    }
    drop(client);
    thread.join().unwrap();
}
#[test]
fn loopback_with_async_io_executor() {
    run_roundtrip(false);
}
#[test]
fn loopback_with_tokio_executor() {
    run_roundtrip(true);
}

struct TwoRequestBarrier {
    count: std::sync::atomic::AtomicUsize,
    event: event_listener::Event,
}
#[async_trait::async_trait]
impl crate::upstream::UpstreamBackend for TwoRequestBarrier {
    async fn resolve(&self, query: &Message) -> dns_lattice_core::Result<Message> {
        use std::sync::atomic::Ordering;
        let listener = self.event.listen();
        if self.count.fetch_add(1, Ordering::SeqCst) == 0 {
            listener.await;
        } else {
            self.event.notify(usize::MAX);
        }
        let mut response = query.clone();
        response.header.qr = true;
        Ok(response)
    }
}
fn concurrent_datagrams(tokio: bool) {
    use dns_lattice_model::UpstreamGroupId;
    use std::num::NonZeroUsize;
    let group = UpstreamGroupId::new("test");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    let resolver = Resolver::builder(policy)
        .backend(
            group,
            TwoRequestBarrier {
                count: std::sync::atomic::AtomicUsize::new(0),
                event: event_listener::Event::new(),
            },
        )
        .build();
    let handler = RequestHandler::new(Arc::new(resolver));
    let socket = AsyncIoDatagramListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    let shutdown = Arc::new(event_listener::Event::new());
    let shutdown_task = shutdown.clone();
    let thread = run_server(tokio, async move {
        handler
            .serve_datagrams_until(&socket, NonZeroUsize::new(2).unwrap(), async move {
                shutdown_task.listen().await;
            })
            .await
            .unwrap();
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    for (id, name) in [(21, "one.example"), (22, "two.example")] {
        let mut message = Message::decode(&query(id)).unwrap();
        message.questions[0].name = Name::from_ascii(name).unwrap();
        client.send_to(&message.encode().unwrap(), address).unwrap();
    }
    let mut ids = Vec::new();
    for _ in 0..2 {
        let mut bytes = [0; 512];
        let (len, _) = client.recv_from(&mut bytes).unwrap();
        ids.push(Message::decode(&bytes[..len]).unwrap().header.id);
    }
    ids.sort_unstable();
    assert_eq!(ids, [21, 22]);
    shutdown.notify(usize::MAX);
    thread.join().unwrap();
}
#[test]
fn concurrent_datagrams_with_async_io_executor() {
    concurrent_datagrams(false);
}
#[test]
fn concurrent_datagrams_with_tokio_executor() {
    concurrent_datagrams(true);
}

fn concurrent_streams(tokio: bool) {
    use dns_lattice_model::UpstreamGroupId;
    use std::num::NonZeroUsize;
    let group = UpstreamGroupId::new("test");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    let resolver = Resolver::builder(policy)
        .backend(
            group,
            TwoRequestBarrier {
                count: std::sync::atomic::AtomicUsize::new(0),
                event: event_listener::Event::new(),
            },
        )
        .build();
    let handler = RequestHandler::new(Arc::new(resolver));
    let listener = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = Arc::new(event_listener::Event::new());
    let shutdown_task = shutdown.clone();
    let thread = run_server(tokio, async move {
        handler
            .serve_streams_until(
                &listener,
                NonZeroUsize::new(2).unwrap(),
                Duration::from_secs(3),
                async move {
                    shutdown_task.listen().await;
                },
            )
            .await
            .unwrap();
    });
    let mut clients = Vec::new();
    for (id, name) in [(41, "one.example"), (42, "two.example")] {
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut message = Message::decode(&query(id)).unwrap();
        message.questions[0].name = Name::from_ascii(name).unwrap();
        let data = message.encode().unwrap();
        client
            .write_all(&(data.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&data).unwrap();
        clients.push(client);
    }
    let mut ids = Vec::new();
    for client in &mut clients {
        let mut prefix = [0; 2];
        client.read_exact(&mut prefix).unwrap();
        let mut data = vec![0; u16::from_be_bytes(prefix) as usize];
        client.read_exact(&mut data).unwrap();
        ids.push(Message::decode(&data).unwrap().header.id);
    }
    ids.sort_unstable();
    assert_eq!(ids, [41, 42]);
    shutdown.notify(usize::MAX);
    thread.join().unwrap();
}
#[test]
fn concurrent_streams_with_async_io_executor() {
    concurrent_streams(false);
}
#[test]
fn concurrent_streams_with_tokio_executor() {
    concurrent_streams(true);
}

#[test]
fn stream_limit_and_shutdown_cancel_pending_connection() {
    use dns_lattice_model::UpstreamGroupId;
    use std::{
        num::NonZeroUsize,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
    };
    let (started, observed) = mpsc::channel();
    let dropped = Arc::new(AtomicUsize::new(0));
    let group = UpstreamGroupId::new("test");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    let resolver = Resolver::builder(policy)
        .backend(
            group,
            PendingBackend {
                started,
                dropped: dropped.clone(),
            },
        )
        .build();
    let handler = RequestHandler::new(Arc::new(resolver));
    let listener = AsyncIoStreamListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = Arc::new(event_listener::Event::new());
    let shutdown_task = shutdown.clone();
    let thread = run_server(false, async move {
        handler
            .serve_streams_until(
                &listener,
                NonZeroUsize::new(1).unwrap(),
                Duration::from_secs(3),
                async move {
                    shutdown_task.listen().await;
                },
            )
            .await
            .unwrap();
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let data = query(31);
    client
        .write_all(&(data.len() as u16).to_be_bytes())
        .unwrap();
    client.write_all(&data).unwrap();
    observed.recv_timeout(Duration::from_secs(3)).unwrap();
    // The listener pauses accepting at the connection limit, so a second
    // connection stays in the accept backlog and never reaches the resolver.
    let mut second = TcpStream::connect(address).unwrap();
    let data = query(32);
    second
        .write_all(&(data.len() as u16).to_be_bytes())
        .unwrap();
    second.write_all(&data).unwrap();
    assert!(observed.recv_timeout(Duration::from_millis(100)).is_err());
    shutdown.notify(usize::MAX);
    thread.join().unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

struct PendingBackend {
    started: std::sync::mpsc::Sender<()>,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
}
struct DropCounter(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for DropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl crate::upstream::UpstreamBackend for PendingBackend {
    async fn resolve(&self, _: &Message) -> dns_lattice_core::Result<Message> {
        let _guard = DropCounter(self.dropped.clone());
        self.started.send(()).unwrap();
        std::future::pending().await
    }
}
#[test]
fn limit_and_shutdown_cancel_pending_query() {
    use dns_lattice_model::UpstreamGroupId;
    use std::{
        num::NonZeroUsize,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
    };
    let (started, observed) = mpsc::channel();
    let dropped = Arc::new(AtomicUsize::new(0));
    let group = UpstreamGroupId::new("test");
    let policy = SplitDnsPolicy::builder()
        .default_group(group.clone())
        .build();
    let resolver = Resolver::builder(policy)
        .backend(
            group,
            PendingBackend {
                started,
                dropped: dropped.clone(),
            },
        )
        .build();
    let handler = RequestHandler::new(Arc::new(resolver));
    let socket = AsyncIoDatagramListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    let shutdown = Arc::new(event_listener::Event::new());
    let shutdown_task = shutdown.clone();
    let thread = run_server(false, async move {
        handler
            .serve_datagrams_until(&socket, NonZeroUsize::new(1).unwrap(), async move {
                shutdown_task.listen().await;
            })
            .await
            .unwrap();
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(&query(31), address).unwrap();
    observed.recv_timeout(Duration::from_secs(3)).unwrap();
    client.send_to(&query(32), address).unwrap();
    assert!(observed.recv_timeout(Duration::from_millis(100)).is_err());
    shutdown.notify(usize::MAX);
    thread.join().unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}
