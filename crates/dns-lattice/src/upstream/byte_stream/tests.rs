use super::*;
use dns_lattice_model::{Class, Header, Name, Opcode, Question, Rcode, RecordType};
use std::sync::Mutex;

struct MockProvider {
    response: Vec<u8>,
    written: Arc<Mutex<Vec<u8>>>,
}
struct MockStream {
    response: Vec<u8>,
    offset: usize,
    written: Arc<Mutex<Vec<u8>>>,
}
#[async_trait]
impl StreamProvider for MockProvider {
    async fn connect(&self, _: SocketAddr, _: Duration) -> Result<Box<dyn ByteStream>> {
        Ok(Box::new(MockStream {
            response: self.response.clone(),
            offset: 0,
            written: self.written.clone(),
        }))
    }
}
#[async_trait]
impl ByteStream for MockStream {
    async fn write_all(&mut self, data: &[u8], _: Duration) -> Result<()> {
        self.written.lock().unwrap().extend_from_slice(data);
        Ok(())
    }
    async fn read_exact(&mut self, buffer: &mut [u8], _: Duration) -> Result<()> {
        let end = self.offset + buffer.len();
        let bytes = self
            .response
            .get(self.offset..end)
            .ok_or_else(|| Error::Transport("unexpected EOF".into()))?;
        buffer.copy_from_slice(bytes);
        self.offset = end;
        Ok(())
    }
}
fn query() -> Message {
    Message {
        header: Header {
            id: 19,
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
fn frame(message: &Message) -> Vec<u8> {
    let payload = message.encode().unwrap();
    let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    frame
}

#[test]
fn exchanges_framed_dns_and_rejects_mismatches_without_tokio() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let query = query();
    let mut response = query.clone();
    response.header.qr = true;
    let written = Arc::new(Mutex::new(Vec::new()));
    let config = TcpBackendConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
    };
    let backend = StreamBackend::new(
        config.clone(),
        Arc::new(MockProvider {
            response: frame(&response),
            written: written.clone(),
        }),
    );
    assert_eq!(
        async_io::block_on(backend.resolve(&query)).unwrap(),
        response
    );
    assert_eq!(*written.lock().unwrap(), frame(&query));
    response.header.id += 1;
    let backend = StreamBackend::new(
        config,
        Arc::new(MockProvider {
            response: frame(&response),
            written,
        }),
    );
    assert!(matches!(
        async_io::block_on(backend.resolve(&query)),
        Err(Error::Transport(_))
    ));
}

async fn bounded<T>(
    duration: Duration,
    operation: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T> {
    let mut operation = std::pin::pin!(operation);
    let mut timer = std::pin::pin!(async_io::Timer::after(duration));
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(value) = operation.as_mut().poll(cx) {
            return std::task::Poll::Ready(value.map_err(|err| Error::Transport(err.to_string())));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(Error::Timeout));
        }
        std::task::Poll::Pending
    })
    .await
}
struct AsyncIoStream(async_io::Async<std::net::TcpStream>);
#[async_trait]
impl ByteStream for AsyncIoStream {
    async fn write_all(&mut self, data: &[u8], timeout: Duration) -> Result<()> {
        use std::io::Write;
        bounded(timeout, async {
            let mut remaining = data;
            while !remaining.is_empty() {
                let written = self
                    .0
                    .write_with(|mut socket| socket.write(remaining))
                    .await?;
                if written == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                remaining = &remaining[written..];
            }
            Ok(())
        })
        .await
    }
    async fn read_exact(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<()> {
        use std::io::Read;
        bounded(timeout, async {
            let mut remaining = buffer;
            while !remaining.is_empty() {
                let count = self
                    .0
                    .read_with(|mut socket| socket.read(remaining))
                    .await?;
                if count == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                remaining = &mut remaining[count..];
            }
            Ok(())
        })
        .await
    }
}
struct AsyncIoProvider;
#[async_trait]
impl StreamProvider for AsyncIoProvider {
    async fn connect(&self, server: SocketAddr, timeout: Duration) -> Result<Box<dyn ByteStream>> {
        Ok(Box::new(AsyncIoStream(
            bounded(
                timeout,
                async_io::Async::<std::net::TcpStream>::connect(server),
            )
            .await?,
        )))
    }
}

#[test]
fn exchanges_real_tcp_via_async_io_without_tokio() {
    use std::io::{Read, Write};
    assert!(tokio::runtime::Handle::try_current().is_err());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut length = [0; 2];
        stream.read_exact(&mut length).unwrap();
        let mut payload = vec![0; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut payload).unwrap();
        let mut response = Message::decode(&payload).unwrap();
        response.header.qr = true;
        stream.write_all(&frame(&response)).unwrap();
    });
    let backend = StreamBackend::new(
        TcpBackendConfig {
            server: address,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
        },
        Arc::new(AsyncIoProvider),
    );
    let result = async_io::block_on(backend.resolve(&query())).unwrap();
    assert!(result.header.qr);
    worker.join().unwrap();
}
