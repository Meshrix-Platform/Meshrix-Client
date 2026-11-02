//! Loopback transport reopen semantics — `reopen()` resolves only once the
//! replacement socket is installed, so the next `send` lands on the live
//! socket instead of the closed one (pre-fix, the reply fired at command
//! acknowledgement and `send` hit the marked-closed sink).

use futures_util::StreamExt;
use meshrix_entry_core::relay::session::TransportPort;
use meshrix_entry_core::relay::transport::{WsEvent, WssRelayTransport};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

async fn next_event(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WsEvent>) -> WsEvent {
    tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
        .await
        .expect("transport event within timeout")
        .expect("event channel open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_resolves_only_after_socket_install() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted_tx, mut accepted_rx) =
        tokio::sync::mpsc::unbounded_channel::<tokio_tungstenite::WebSocketStream<_>>();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if let Ok(ws) = accept_async(stream).await {
                let _ = accepted_tx.send(ws);
            }
        }
    });

    let url = format!("ws://{addr}");
    let (transport, mut events) = WssRelayTransport::spawn(&url, vec![], true, 1 << 20).unwrap();
    let sink = transport.sink();

    // First socket: open, read one frame, then drop it to force ClosedByPeer.
    let mut first = accepted_rx.recv().await.expect("first socket accepted");
    assert!(matches!(next_event(&mut events).await, WsEvent::Open));
    sink.send(&json!({"kind": "probe-1"}))
        .expect("send on first socket");
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), first.next())
        .await
        .expect("frame within timeout")
        .expect("first socket frame")
        .unwrap();
    assert!(matches!(frame, Message::Text(_)));
    drop(first);

    assert!(matches!(
        next_event(&mut events).await,
        WsEvent::Closed { .. }
    ));

    // The regression this pins: reopen() must not resolve until the second
    // socket's sink is installed — the very next send must succeed.
    transport
        .reopen()
        .await
        .expect("reopen resolves after install");
    sink.send(&json!({"kind": "probe-2"}))
        .expect("send immediately after reopen must land on the live socket");

    let mut second = accepted_rx.recv().await.expect("second socket accepted");
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), second.next())
        .await
        .expect("frame within timeout")
        .expect("second socket frame")
        .unwrap();
    let Message::Text(text) = frame else {
        panic!("expected a text frame on the reopened socket");
    };
    assert!(text.contains("probe-2"));

    transport.close();
}
