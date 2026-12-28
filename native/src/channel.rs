use futures_util::{SinkExt, StreamExt};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::mpsc as readyq,
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    runtime::Builder,
    sync::{mpsc, watch},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const MAX_OUT: usize = 64 * 1024;
const MAX_IN: usize = 1024 * 1024;
const QUEUE: usize = 32;
const CONNECT: Duration = Duration::from_secs(3);
const WRITE: Duration = Duration::from_secs(2);
const DRAIN: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum Event {
    Binary(Vec<u8>),
    Closed,
}

enum Cmd {
    Binary(Vec<u8>),
}

pub struct Channel {
    tx: Option<mpsc::Sender<Cmd>>,
    stop: Option<watch::Sender<bool>>,
    join: Option<JoinHandle<()>>,
}

impl Channel {
    pub fn connect(
        addr: SocketAddr,
        path: &str,
        initial: Vec<u8>,
        mut on_event: impl FnMut(Event) + Send + 'static,
    ) -> Result<Channel, String> {
        admit(addr, path, &initial)?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let (stop, stop_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = readyq::sync_channel(1);
        let path = path.to_owned();
        let join = thread::Builder::new()
            .spawn(move || {
                let Ok(rt) = Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    let _ = ready_tx.send(Err("runtime".into()));
                    return;
                };
                rt.block_on(session(
                    addr,
                    path,
                    initial,
                    rx,
                    stop_rx,
                    ready_tx,
                    &mut on_event,
                ));
            })
            .map_err(|e| e.to_string())?;
        match ready_rx.recv_timeout(CONNECT + Duration::from_millis(250)) {
            Ok(Ok(())) => Ok(Self {
                tx: Some(tx),
                stop: Some(stop),
                join: Some(join),
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(_) => {
                let _ = stop.send(true);
                drop(stop);
                drop(tx);
                let _ = join.join();
                Err("connect timeout".into())
            }
        }
    }

    pub fn send(&self, bytes: Vec<u8>) -> Result<(), String> {
        if bytes.len() > MAX_OUT {
            return Err("frame too large".into());
        }
        self.tx
            .as_ref()
            .ok_or_else(|| "closed".to_string())?
            .try_send(Cmd::Binary(bytes))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => "queue full".into(),
                mpsc::error::TrySendError::Closed(_) => "closed".into(),
            })
    }

    pub fn close(&mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(true);
        }
        self.tx.take();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn admit(addr: SocketAddr, path: &str, initial: &[u8]) -> Result<(), String> {
    if !matches!(addr, SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST) {
        return Err("loopback only".into());
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid path".into());
    }
    if initial.len() > MAX_OUT {
        return Err("frame too large".into());
    }
    Ok(())
}

fn config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_IN);
    cfg.max_frame_size = Some(MAX_IN);
    cfg
}

async fn shutdown_requested(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let _ = stop.wait_for(|stopped| *stopped).await;
}

async fn session(
    addr: SocketAddr,
    path: String,
    initial: Vec<u8>,
    mut rx: mpsc::Receiver<Cmd>,
    mut stop: watch::Receiver<bool>,
    ready: readyq::SyncSender<Result<(), String>>,
    on_event: &mut (dyn FnMut(Event) + Send),
) {
    let mut ws = match timeout(CONNECT, handshake(addr, &path, initial)).await {
        Ok(Ok(ws)) => {
            let _ = ready.send(Ok(()));
            ws
        }
        Ok(Err(e)) => {
            let _ = ready.send(Err(e));
            return;
        }
        Err(_) => {
            let _ = ready.send(Err("connect timeout".into()));
            return;
        }
    };
    // Dropping the only sender terminates recv after queued frames. Keep
    // the same in-flight future alive on shutdown, including any partial
    // frame, but bound *all* remaining I/O by one deadline.
    {
        let pump = async {
            loop {
                tokio::select! {
                    cmd = rx.recv() => match cmd {
                        Some(Cmd::Binary(bytes)) => {
                            if write_bin(&mut ws, bytes).await.is_err() { return; }
                        }
                        None => break,
                    },
                    incoming = ws.next() => match incoming {
                        Some(Ok(Message::Binary(data))) if data.len() <= MAX_IN => {
                            on_event(Event::Binary(data.to_vec()));
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) => {
                            let _ = timeout(WRITE, ws.flush()).await;
                            return;
                        }
                        _ => return,
                    },
                }
            }
            if ws.close(None).await.is_ok() {
                while let Some(Ok(msg)) = ws.next().await {
                    if matches!(msg, Message::Close(_)) {
                        break;
                    }
                }
            }
        };
        tokio::pin!(pump);
        tokio::select! {
            _ = shutdown_requested(&mut stop) => { let _ = timeout(DRAIN, pump).await; }
            _ = &mut pump => {}
        }
    }
    on_event(Event::Closed);
}

async fn handshake(
    addr: SocketAddr,
    path: &str,
    initial: Vec<u8>,
) -> Result<WebSocketStream<TcpStream>, String> {
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let (mut ws, _) =
        client_async_with_config(format!("ws://{addr}{path}"), stream, Some(config()))
            .await
            .map_err(|e| e.to_string())?;
    write_bin(&mut ws, initial).await?;
    Ok(ws)
}

async fn write_bin(ws: &mut WebSocketStream<TcpStream>, bytes: Vec<u8>) -> Result<(), String> {
    timeout(WRITE, ws.send(Message::Binary(bytes.into())))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Instant as StdInstant};
    use tokio_tungstenite::tungstenite::{self, Message};

    #[test]
    fn rejects_non_loopback_and_bad_path() {
        assert!(Channel::connect("192.0.2.1:9".parse().unwrap(), "/", vec![], |_| {}).is_err());
        assert!(Channel::connect("127.0.0.1:9".parse().unwrap(), "nope", vec![], |_| {}).is_err());
        assert!(Channel::connect("[::1]:9".parse().unwrap(), "/", vec![], |_| {}).is_err());
    }

    #[test]
    fn loopback_exchange() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            match ws.read().unwrap() {
                Message::Binary(b) => assert_eq!(&b[..], &[1, 2, 3]),
                other => panic!("{other:?}"),
            }
            ws.send(Message::Binary(vec![9, 8].into())).unwrap();
            match ws.read().unwrap() {
                Message::Binary(b) => assert_eq!(&b[..], &[4, 5]),
                other => panic!("{other:?}"),
            }
            let _ = ws.close(None);
            loop {
                match ws.read() {
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
        });
        let (tx, rx) = mpsc::channel();
        let mut ch = Channel::connect(addr, "/qual", vec![1, 2, 3], move |ev| {
            let _ = tx.send(ev);
        })
        .unwrap();
        assert!(ch.send(vec![0; MAX_OUT + 1]).is_err());
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Event::Binary(b) => assert_eq!(b, vec![9, 8]),
            Event::Closed => panic!("closed"),
        }
        ch.send(vec![4, 5]).unwrap();
        ch.close();
        loop {
            match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
                Event::Closed => break,
                Event::Binary(_) => {}
            }
        }
        server.join().unwrap();
        assert!(ch.send(vec![1]).is_err());
    }

    #[test]
    fn local_close_delivers_queued_frames_in_order() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            match ws.read().unwrap() {
                Message::Binary(b) => assert_eq!(&b[..], &[1]),
                other => panic!("{other:?}"),
            }
            for expected in [vec![2], vec![3], vec![4]] {
                match ws.read().unwrap() {
                    Message::Binary(b) => assert_eq!(&b[..], expected.as_slice()),
                    other => panic!("{other:?}"),
                }
            }
            let _ = ws.close(None);
            loop {
                match ws.read() {
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
        });
        let (tx, rx) = mpsc::channel();
        let mut ch = Channel::connect(addr, "/fifo", vec![1], move |ev| {
            let _ = tx.send(ev);
        })
        .unwrap();
        ch.send(vec![2]).unwrap();
        ch.send(vec![3]).unwrap();
        ch.send(vec![4]).unwrap();
        ch.close();
        loop {
            match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
                Event::Closed => break,
                Event::Binary(_) => {}
            }
        }
        server.join().unwrap();
    }

    #[test]
    fn close_is_bounded_when_peer_stalls_with_full_queue() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            match ws.read().unwrap() {
                Message::Binary(_) => {}
                other => panic!("{other:?}"),
            }
            let _ = hold_rx.recv();
            drop(ws);
        });
        let (tx, rx) = mpsc::channel();
        let mut ch = Channel::connect(addr, "/stall", vec![1], move |ev| {
            let _ = tx.send(ev);
        })
        .unwrap();
        let payload = vec![7u8; MAX_OUT];
        let mut filled = false;
        for _ in 0..4096 {
            match ch.send(payload.clone()) {
                Ok(()) => {}
                Err(err) if err == "queue full" => {
                    filled = true;
                    break;
                }
                Err(err) => panic!("{err}"),
            }
        }
        assert!(filled, "send queue stayed below capacity");
        let started = StdInstant::now();
        ch.close();
        assert!(started.elapsed() <= DRAIN + Duration::from_secs(1));
        loop {
            match rx.recv_timeout(DRAIN + Duration::from_secs(1)).unwrap() {
                Event::Closed => break,
                Event::Binary(_) => {}
            }
        }
        let _ = hold_tx.send(());
        server.join().unwrap();
        assert!(ch.send(vec![1]).is_err());
    }
}
