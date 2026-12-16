//! Ordered browser match transport. Codec choice is independent of the carrier.
//! A single reliable stream preserves input, delta and terminal ordering.
//! Opt-in WebTransport datagrams carry replaceable latest inputs only.
use anyhow::{Result, ensure};
use axum::extract::ws::{Message, WebSocket};
use futures_util::StreamExt;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};
use wtransport::{Connection, RecvStream, SendStream};

pub struct Channel {
    binary: bool,
    latest: bool,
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

fn stream_message(binary: bool, data: bytes::Bytes) -> Option<Message> {
    if data.is_empty() {
        Some(Message::Pong(data))
    } else if binary {
        Some(Message::Binary(data))
    } else {
        Some(Message::Text(data.try_into().ok()?))
    }
}

/// Reply byte and whether latest-input datagrams are enabled.
fn negotiate_codec(
    offer: u8,
    schema: bool,
    permits_latest: bool,
    max_datagram: Option<usize>,
) -> Option<(u8, bool)> {
    match offer {
        1 => Some((1, false)),
        2 => Some((if schema { 2 } else { 1 }, false)),
        3 => {
            let latest = schema && permits_latest && max_datagram.is_some_and(|n| n >= 1000);
            Some((
                if latest {
                    3
                } else if schema {
                    2
                } else {
                    1
                },
                latest,
            ))
        }
        _ => None,
    }
}

fn accept_latest_datagram(len: usize) -> bool {
    (1..=1000).contains(&len)
}

impl Channel {
    pub fn websocket(socket: WebSocket, binary: bool) -> Self {
        Self {
            binary,
            latest: false,
            carrier: Carrier::Ws(socket),
        }
    }
    pub fn binary(&self) -> bool {
        self.binary
    }
    pub fn latest(&self) -> bool {
        self.latest
    }

    /// FramedRead retains partial frames if a select branch cancels recv.
    pub async fn recv(&mut self) -> Option<Result<Message>> {
        match &mut self.carrier {
            Carrier::Ws(ws) => ws.recv().await.map(|r| r.map_err(Into::into)),
            Carrier::Direct { rx, .. } => {
                let data = rx.next().await?.ok()?.freeze();
                Some(Ok(stream_message(self.binary, data)?))
            }
        }
    }

    /// Game inputs: when latest is negotiated, fair-select reliable frames and
    /// raw QUIC datagrams. The bool is true only for accepted datagrams.
    /// Auth and spectators should keep using [`Self::recv`].
    pub async fn recv_game(&mut self) -> Option<Result<(Message, bool)>> {
        match &mut self.carrier {
            Carrier::Ws(ws) => ws
                .recv()
                .await
                .map(|r| r.map(|m| (m, false)).map_err(Into::into)),
            Carrier::Direct { connection, rx, .. } if self.latest => {
                tokio::select! {
                    m = rx.next() => {
                        let data = m?.ok()?.freeze();
                        Some(Ok((stream_message(self.binary, data)?, false)))
                    }
                    d = connection.receive_datagram() => {
                        let data = bytes::Bytes::copy_from_slice(&d.ok()?);
                        if !accept_latest_datagram(data.len()) {
                            return None;
                        }
                        Some(Ok((Message::Binary(data), true)))
                    }
                }
            }
            Carrier::Direct { rx, .. } => {
                let data = rx.next().await?.ok()?.freeze();
                Some(Ok((stream_message(self.binary, data)?, false)))
            }
        }
    }

    /// Best-effort cumulative ack as a raw 4-byte big-endian datagram.
    pub fn ack_latest(&self, seq: u32) {
        if !self.latest {
            return;
        }
        if let Carrier::Direct { connection, .. } = &self.carrier {
            let _ = connection.send_datagram(seq.to_be_bytes());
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

/// The client offers text (1), binary with text fallback (2), or binary plus
/// latest-input datagrams (3). The server confirms a codec before the client
/// sends the ticket. The handler receives the same channel API as a WebSocket,
/// plus optional codec metadata.
pub async fn listen<T, M, Lookup, Run>(
    bind: &str,
    cert: &str,
    key: &str,
    rcvbuf: usize,
    route: impl Fn(&str, &str) -> Option<T> + Send + Sync + Clone + 'static,
    metadata: impl Fn(T) -> Lookup + Send + Sync + Clone + 'static,
    serve: impl Fn(T, Channel, Option<M>) -> Run + Send + Sync + Clone + 'static,
) -> Result<()>
where
    T: Copy + Sync + Send + 'static,
    M: Send + 'static,
    Lookup: std::future::Future<Output = Option<(M, bool)>> + Send + 'static,
    Run: std::future::Future<Output = ()> + Send + 'static,
{
    super::transport::accept_sessions(
        bind,
        cert,
        key,
        rcvbuf,
        route,
        move |target, connection, mut tx, mut rx| {
            let (metadata, serve) = (metadata.clone(), serve.clone());
            async move {
                let negotiate = async {
                    let mut offer = [0];
                    rx.read_exact(&mut offer).await.ok()?;
                    let (schema, permits_latest) = match offer[0] {
                        1 => (None, false),
                        2 | 3 => match metadata(target).await {
                            Some((m, permits)) => (Some(m), permits),
                            None => (None, false),
                        },
                        _ => return None,
                    };
                    let (reply, latest) = negotiate_codec(
                        offer[0],
                        schema.is_some(),
                        permits_latest,
                        connection.max_datagram_size(),
                    )?;
                    tx.write_u8(reply).await.ok()?;
                    Some((schema, latest))
                };
                let Ok(Some((schema, latest))) =
                    tokio::time::timeout(Duration::from_secs(4), negotiate).await
                else {
                    return;
                };
                let rx = LengthDelimitedCodec::builder()
                    .max_frame_length(16 * 1024)
                    .new_read(rx);
                let channel = Channel {
                    binary: schema.is_some(),
                    latest,
                    carrier: Carrier::Direct { connection, tx, rx },
                };
                serve(target, channel, schema).await;
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{accept_latest_datagram, negotiate_codec};

    #[test]
    fn offers_one_and_two_unchanged() {
        assert_eq!(negotiate_codec(1, false, false, None), Some((1, false)));
        assert_eq!(negotiate_codec(1, true, true, Some(1500)), Some((1, false)));
        assert_eq!(
            negotiate_codec(2, false, true, Some(1500)),
            Some((1, false))
        );
        assert_eq!(negotiate_codec(2, true, true, Some(1500)), Some((2, false)));
        assert_eq!(negotiate_codec(2, true, false, None), Some((2, false)));
    }

    #[test]
    fn offer_three_requires_schema_permit_and_datagram_budget() {
        assert_eq!(negotiate_codec(3, true, true, Some(1000)), Some((3, true)));
        assert_eq!(negotiate_codec(3, true, true, Some(1500)), Some((3, true)));
        assert_eq!(negotiate_codec(3, true, true, Some(999)), Some((2, false)));
        assert_eq!(negotiate_codec(3, true, true, None), Some((2, false)));
        assert_eq!(
            negotiate_codec(3, true, false, Some(1500)),
            Some((2, false))
        );
        assert_eq!(
            negotiate_codec(3, false, true, Some(1500)),
            Some((1, false))
        );
    }

    #[test]
    fn rejects_unknown_offers() {
        assert_eq!(negotiate_codec(0, true, true, Some(1500)), None);
        assert_eq!(negotiate_codec(4, true, true, Some(1500)), None);
    }

    #[test]
    fn latest_datagram_size_limits() {
        assert!(!accept_latest_datagram(0));
        assert!(accept_latest_datagram(1));
        assert!(accept_latest_datagram(1000));
        assert!(!accept_latest_datagram(1001));
    }
}
