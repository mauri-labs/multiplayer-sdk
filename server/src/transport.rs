//! One reliable bidirectional stream plus replaceable input datagrams.
//! A reliable frame advances the barrier. Datagrams cannot jump across it.
use anyhow::{Result, ensure};
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use wtransport::{Connection, Endpoint, Identity, ServerConfig};

pub enum Writer {
    Ws(SplitSink<WebSocket, Message>),
    Quic(Connection, wtransport::SendStream),
}
enum Source {
    Ws(SplitStream<WebSocket>),
    Quic(
        Connection,
        FramedRead<wtransport::RecvStream, LengthDelimitedCodec>,
    ),
}
pub struct Reader {
    source: Source,
    order: Order,
}
#[derive(Default)]
struct Order {
    last: u32,
    barrier: u32,
}
impl Order {
    fn accept(&mut self, n: u32, b: u32, reliable: bool) -> bool {
        if n <= self.last
            || (if reliable {
                b != n
            } else {
                self.barrier == 0 || b != self.barrier
            })
        {
            return false;
        }
        if reliable {
            self.barrier = n
        }
        self.last = n;
        true
    }
}
pub fn websocket(socket: WebSocket) -> (Writer, Reader) {
    let (tx, rx) = socket.split();
    (
        Writer::Ws(tx),
        Reader {
            source: Source::Ws(rx),
            order: Order::default(),
        },
    )
}
/// C2S: 8-byte sequence/barrier header + body <= 4088.
fn c2s_frame_len_ok(len: usize) -> bool {
    (9..=4096).contains(&len)
}

/// Direct MessagePack decode from borrowed frame body. No JSON intermediate.
fn decode_frame_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    let mut de = rmp_serde::Deserializer::new(std::io::Cursor::new(body));
    de.set_max_depth(48);
    let value = <T as serde::Deserialize>::deserialize(&mut de).ok()?;
    if de.position() != body.len() as u64 {
        return None;
    }
    Some(value)
}

impl Reader {
    pub async fn recv<T: serde::de::DeserializeOwned>(&mut self) -> Option<(u32, bool, T)> {
        loop {
            let (bytes, reliable) = match &mut self.source {
                Source::Ws(rx) => match rx.next().await?.ok()? {
                    Message::Binary(b) => (b, true),
                    Message::Ping(_) | Message::Pong(_) => continue,
                    _ => return None,
                },
                Source::Quic(c, rx) => tokio::select! {
                biased;
                m=rx.next()=>(m?.ok()?.freeze(),true),
                d=c.receive_datagram()=> (bytes::Bytes::copy_from_slice(&d.ok()?),false)
                },
            };
            if !c2s_frame_len_ok(bytes.len()) {
                return None;
            }
            let n = u32::from_be_bytes(bytes[..4].try_into().ok()?);
            let barrier = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
            if !self.order.accept(n, barrier, reliable) {
                if reliable {
                    return None;
                }
                continue;
            }
            let value = decode_frame_body(&bytes[8..])?;
            return Some((n, reliable, value));
        }
    }
}
impl Writer {
    /// Independent state only. The caller must also supply a reliable checkpoint.
    pub fn try_datagram_bytes(&self, bytes: impl Into<bytes::Bytes>) -> bool {
        let Self::Quic(c, _) = self else { return false };
        let Some(limit) = c.max_datagram_size() else {
            return false;
        };
        let bytes = bytes.into();
        bytes.len() <= limit && c.send_datagram(bytes).is_ok()
    }

    pub async fn send_bytes(&mut self, bytes: impl Into<bytes::Bytes>) -> Result<()> {
        let bytes = bytes.into();
        ensure!(bytes.len() <= 8 * 1024 * 1024);
        match self {
            Self::Ws(tx) => tx.send(Message::Binary(bytes)).await?,
            Self::Quic(_, tx) => {
                tx.write_u32(bytes.len() as u32).await?;
                tx.write_all(&bytes).await?;
            }
        }
        Ok(())
    }

    pub fn try_state<T: serde::Serialize + ?Sized>(&self, value: &T) -> bool {
        // WebSocket has no datagram path — skip serialize.
        if !matches!(self, Self::Quic(..)) {
            return false;
        }
        let Ok(bytes) = rmp_serde::to_vec_named(value) else {
            return false;
        };
        self.try_datagram_bytes(bytes)
    }

    pub async fn send<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        let bytes = rmp_serde::to_vec_named(value)?;
        self.send_bytes(bytes).await
    }
    pub async fn close(&mut self, code: u16, reason: &'static str) {
        if let Self::Ws(tx) = self {
            let _ = tx
                .send(Message::Close(Some(CloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
            return;
        }
        // QUIC connection errors are not browser session close codes.
        let data = rmp_serde::to_vec_named(&serde_json::json!({ "closeCode": code })).unwrap();
        let _ = self.send_bytes(data).await;
        let Self::Quic(c, tx) = self else {
            return;
        };
        let _ = tx.finish().await;
        c.close(0u32.into(), reason.as_bytes());
    }
}
pub async fn listen(
    bind: &str,
    cert: &str,
    key: &str,
    path: &'static str,
    allowed: fn(&str) -> bool,
    serve: impl Fn(Writer, Reader) -> tokio::task::JoinHandle<Option<()>>
    + Clone
    + Send
    + Sync
    + 'static,
) -> Result<()> {
    accept_sessions(
        bind,
        cert,
        key,
        0,
        move |url, origin| (url == path && allowed(origin)).then_some(()),
        move |(), c, tx, rx| {
            let framed = LengthDelimitedCodec::builder()
                .max_frame_length(4096)
                .new_read(rx);
            let task = serve(
                Writer::Quic(c.clone(), tx),
                Reader {
                    source: Source::Quic(c, framed),
                    order: Order::default(),
                },
            );
            async move {
                let _ = task.await;
            }
        },
    )
    .await
}

/// Validate the target before accepting a session. Bound pending handshakes,
/// including clients that connect but never open their first stream.
pub(crate) async fn accept_sessions<T, F>(
    bind: &str,
    cert: &str,
    key: &str,
    rcvbuf: usize,
    route: impl Fn(&str, &str) -> Option<T> + Send + Sync + Clone + 'static,
    serve: impl Fn(T, Connection, wtransport::SendStream, wtransport::RecvStream) -> F
    + Clone
    + Send
    + Sync
    + 'static,
) -> Result<()>
where
    T: Send + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let identity = Identity::load_pemfiles(cert, key).await?;
    let socket = std::net::UdpSocket::bind(bind.parse::<std::net::SocketAddr>()?)?;
    if rcvbuf != 0 {
        socket2::SockRef::from(&socket).set_recv_buffer_size(rcvbuf)?;
    }
    let config = ServerConfig::builder()
        .with_bind_socket(socket)
        .with_identity(identity)
        .build();
    let endpoint = Endpoint::server(config)?;
    tokio::spawn(async move {
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(256));
        loop {
            let Ok(slot) = permits.clone().acquire_owned().await else {
                break;
            };
            let incoming = endpoint.accept().await;
            let (route, serve) = (route.clone(), serve.clone());
            tokio::spawn(async move {
                let start = async {
                    let request = incoming.await.ok()?;
                    let Some(target) = request
                        .origin()
                        .and_then(|origin| route(request.path(), origin))
                    else {
                        request.forbidden().await;
                        return None;
                    };
                    let c = request.accept().await.ok()?;
                    let (tx, rx) = c.accept_bi().await.ok()?;
                    Some((target, c, tx, rx))
                };
                let Ok(Some((target, c, tx, rx))) =
                    tokio::time::timeout(Duration::from_secs(6), start).await
                else {
                    return;
                };
                drop(slot);
                serve(target, c, tx, rx).await;
            });
        }
    });
    Ok(())
}
#[test]
fn loss_duplicates_reordering_and_barriers() {
    let mut o = Order::default();
    assert!(!o.accept(2, 0, false));
    assert!(o.accept(1, 1, true));
    assert!(o.accept(4, 1, false));
    assert!(!o.accept(4, 1, false));
    assert!(!o.accept(3, 1, false));
    assert!(!o.accept(6, 5, false));
    assert!(o.accept(5, 5, true));
    assert!(!o.accept(7, 1, false));
    assert!(o.accept(8, 5, false));
}

#[test]
fn writer_serializes_borrowed_snapshots_within_wire_limit() {
    #[derive(serde::Serialize)]
    struct Snapshot<'a> {
        rev: u32,
        patch: &'a [[u32; 3]],
    }
    let patch = [[1, 1, 0], [2, 0, 3]];
    let snap = Snapshot {
        rev: 2,
        patch: &patch,
    };
    let bytes = rmp_serde::to_vec_named(&snap).unwrap();
    assert!(!bytes.is_empty());
    assert!(bytes.len() <= 8 * 1024 * 1024);
    // Same wire path as Writer::send_bytes / try_datagram_bytes: owned buffer, no reuse across await.
    let again = rmp_serde::to_vec_named(&snap).unwrap();
    assert_eq!(bytes, again);
    assert!(bytes.len() <= 8 * 1024 * 1024);
}

#[test]
fn typed_frame_body_good_bad_extra_and_oversized() {
    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct ActionFrame<F, A> {
        frame: F,
        actions: A,
    }

    let hello = rmp_serde::to_vec("hello").unwrap();
    assert_eq!(decode_frame_body::<String>(&hello).as_deref(), Some("hello"));

    let frame = ActionFrame {
        frame: 7u32,
        actions: "jump".to_string(),
    };
    let named = rmp_serde::to_vec_named(&frame).unwrap();
    assert_eq!(
        decode_frame_body::<ActionFrame<u32, String>>(&named),
        Some(frame)
    );

    // Wrong type: MessagePack string is not u32.
    assert!(decode_frame_body::<u32>(&hello).is_none());
    // Trailing junk after a complete value.
    let mut extra = hello.clone();
    extra.push(0xc0); // nil
    assert!(decode_frame_body::<String>(&extra).is_none());

    assert!(c2s_frame_len_ok(9));
    assert!(c2s_frame_len_ok(4096));
    assert!(!c2s_frame_len_ok(8));
    assert!(!c2s_frame_len_ok(4097));
    // Max body (4088) still fits the C2S frame budget with the 8-byte header.
    assert!(c2s_frame_len_ok(8 + 4088));
}
