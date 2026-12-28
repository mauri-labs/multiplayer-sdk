//! Local protocol conformance peer. All bytes are synthetic Protobuf v1
//! fixtures from the lab. Binds ephemeral loopback ports and accepts no games.
use axum::{
    Router,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
    routing::get,
};
use multiplayer_server::match_stream::{self, Channel};
use std::{sync::Arc, time::Duration};

async fn exchange(mut channel: Channel, frames: Arc<Vec<Vec<u8>>>, route: &str) {
    if !channel.binary() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        for (i, bytes) in frames.iter().enumerate() {
            if i == 0 || i == 3 {
                let Some(Ok(Message::Binary(actual))) = channel.recv().await else {
                    return;
                };
                if actual.as_ref() != bytes.as_slice() {
                    return;
                }
            } else if channel
                .send(Message::Binary(bytes.clone().into()))
                .await
                .is_err()
            {
                return;
            }
        }
        println!("completed {route}");
        // Keep QUIC alive until the client processes the terminal frame.
        let _ = channel.recv().await;
    })
    .await;
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    anyhow::ensure!(args.len() == 4, "Run with the distributed lab");
    let frames: Vec<Vec<u8>> = serde_json::from_slice(&std::fs::read(&args[3])?)?;
    anyhow::ensure!(frames.len() == 5 && frames.iter().all(|f| !f.is_empty() && f.len() <= 16384));
    let frames = Arc::new(frames);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = tcp.local_addr()?;
    let wt = frames.clone();
    let expected = format!("http://{addr}");
    let expected_wt = expected.clone();
    match_stream::listen(
        &addr.to_string(),
        &args[1],
        &args[2],
        0,
        move |path, origin| (path == "/wt/lab" && origin == expected_wt).then_some(()),
        |_| async { Some(((), false)) },
        move |_, ch, metadata| {
            let frames = wt.clone();
            async move {
                if metadata.is_some() {
                    exchange(ch, frames, "wt").await
                }
            }
        },
    )
    .await?;
    let router = Router::new()
        .route(
            "/",
            get(|| async { axum::response::Html("<!doctype html><title>Protocol lab</title>") }),
        )
        .route(
            "/match-v1.js",
            get(|| async {
                (
                    [("content-type", "text/javascript")],
                    include_str!("../../sdk/browser/match-v1.js"),
                )
            }),
        )
        .route(
            "/socket",
            get(move |ws: WebSocketUpgrade, headers: HeaderMap| async move {
                if headers.get("origin").and_then(|v| v.to_str().ok()) != Some(expected.as_str())
                    || headers
                        .get("sec-websocket-protocol")
                        .and_then(|v| v.to_str().ok())
                        != Some("arena.protobuf.v1")
                {
                    return Err(axum::http::StatusCode::FORBIDDEN);
                }
                Ok(ws
                    .protocols(["arena.protobuf.v1"])
                    .max_message_size(16384)
                    .on_upgrade(move |s| exchange(Channel::websocket(s, true), frames, "ws")))
            }),
        );
    println!("{}", addr.port());
    axum::serve(tcp, router).await?;
    Ok(())
}
