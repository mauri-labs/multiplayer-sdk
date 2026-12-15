//! Ordered browser match transport. Codec choice is independent of the carrier.
//! A single reliable stream preserves input, delta and terminal ordering.
use anyhow::{Result, ensure};
use axum::extract::ws::{Message, WebSocket};
use futures_util::StreamExt;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use wtransport::{Connection, RecvStream, SendStream};

pub struct Channel {
    binary: bool,
    carrier: Carrier,
}
enum Carrier {
    Ws(WebSocket),
    Direct {
        connection: Connection,
        tx: SendStream,
        rx: FramedRead<RecvStream, LengthDelimitedCodec>,
    },
}

impl Channel {
    pub fn websocket(socket: WebSocket, binary: bool) -> Self {
        Self {
            binary,
            carrier: Carrier::Ws(socket),
        }
    }
    pub fn binary(&self) -> bool {
        self.binary
    }

    /// FramedRead retains partial frames if a select branch cancels recv.
    pub async fn recv(&mut self) -> Option<Result<Message>> {
        match &mut self.carrier {
            Carrier::Ws(ws) => ws.recv().await.map(|r| r.map_err(Into::into)),
            Carrier::Direct { rx, .. } => {
                let data = rx.next().await?.ok()?.freeze();
                let msg = if data.is_empty() {
                    Message::Pong(data)
                } else if self.binary {
                    Message::Binary(data)
                } else {
                    Message::Text(data.try_into().ok()?)
                };
                Some(Ok(msg))
            }
        }
    }
    pub async fn send(&mut self, msg: Message) -> Result<()> {
        match &mut self.carrier {
            Carrier::Ws(ws) => ws.send(msg).await?,
            Carrier::Direct { tx, connection, .. } => {
                let data = match &msg {
                    Message::Text(v) if !self.binary => v.as_bytes(),
                    Message::Binary(v) if self.binary => v.as_ref(),
                    Message::Ping(_) => {
                        tx.write_u32(0).await?;
                        return Ok(());
                    }
                    Message::Close(frame) => {
                        let code = frame.as_ref().map_or(1000, |f| f.code);
                        tx.write_u32(0x80000000 | u32::from(code)).await?;
                        tx.finish().await?;
                        connection.close(0u32.into(), b"closed");
                        return Ok(());
                    }
                    _ => anyhow::bail!("unexpected match frame"),
                };
                ensure!(!data.is_empty() && data.len() <= 8 * 1024 * 1024);
                tx.write_u32(data.len() as u32).await?;
                tx.write_all(data).await?;
            }
        }
        Ok(())
    }
}

/// The client offers text (1) or binary with text fallback (2). The server
/// confirms a codec before the client sends the ticket. The handler receives
/// the same channel API as a WebSocket, plus optional codec metadata.
pub async fn listen<T, M, Lookup, Run>(
    bind: &str,
    cert: &str,
    key: &str,
    route: impl Fn(&str, &str) -> Option<T> + Send + Sync + Clone + 'static,
    metadata: impl Fn(T) -> Lookup + Send + Sync + Clone + 'static,
    serve: impl Fn(T, Channel, Option<M>) -> Run + Send + Sync + Clone + 'static,
) -> Result<()>
where
    T: Copy + Sync + Send + 'static,
    M: Send + 'static,
    Lookup: std::future::Future<Output = Option<M>> + Send + 'static,
    Run: std::future::Future<Output = ()> + Send + 'static,
{
    super::transport::accept_sessions(
        bind,
        cert,
        key,
        route,
        move |target, connection, mut tx, mut rx| {
            let (metadata, serve) = (metadata.clone(), serve.clone());
            async move {
                let negotiate = async {
                    let mut offer = [0];
                    rx.read_exact(&mut offer).await.ok()?;
                    let schema = match offer[0] {
                        1 => None,
                        2 => metadata(target).await,
                        _ => return None,
                    };
                    tx.write_u8(if schema.is_some() { 2 } else { 1 })
                        .await
                        .ok()?;
                    Some(schema)
                };
                let Ok(Some(schema)) =
                    tokio::time::timeout(Duration::from_secs(4), negotiate).await
                else {
                    return;
                };
                let rx = LengthDelimitedCodec::builder()
                    .max_frame_length(16 * 1024)
                    .new_read(rx);
                let channel = Channel {
                    binary: schema.is_some(),
                    carrier: Carrier::Direct { connection, tx, rx },
                };
                serve(target, channel, schema).await;
            }
        },
    )
    .await
}
