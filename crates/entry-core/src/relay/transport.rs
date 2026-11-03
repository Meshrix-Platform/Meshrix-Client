//! WebSocket transport for the private-relay wire — port of
//! `createWssRelayTransport`.
//!
//! The relay channel carries versioned JSON text messages; the transport owns
//! socket lifecycle (open, stale-socket isolation, reconnect) and surfaces
//! only decoded objects to the session driver. `wss:` is required for
//! non-loopback relays; plaintext `ws:` only for literal loopback behind an
//! explicit opt-in.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

use crate::error::{entry_error, EntryError, Result};
use crate::wire::common::is_plain_object;

use super::session::TransportPort;

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Total bytes a message-bearing queue may hold back: the message-count cap
/// is derived per channel as `QUEUE_BYTE_BUDGET / max_message_bytes` so the
/// worst-case backlog is bounded by bytes, not by count alone. Fixed product
/// limit — deliberately not operator-tunable; backpressure is the designed
/// response to a full queue.
pub(crate) const QUEUE_BYTE_BUDGET: usize = 32 * 1024 * 1024;

pub(crate) fn queue_capacity(max_message_bytes: usize) -> usize {
    (QUEUE_BYTE_BUDGET / max_message_bytes.max(1024)).clamp(4, 1024)
}

#[derive(Debug)]
pub enum WsEvent {
    /// The socket finished its handshake.
    Open,
    /// A decoded relay message object.
    Message(Value),
    /// The live socket closed or failed before an explicit transport close.
    Closed { code: u16, reason: String },
    /// A frame that was not a decodable relay message object.
    ProtocolError(EntryError),
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Send half surfaced to `PrivateRelaySession` as its `TransportPort`.
/// Internally swappable: `reopen()` installs the next socket's sender while
/// the session keeps the same handle.
#[derive(Clone)]
pub struct WsSink {
    inner: Arc<Mutex<Inner>>,
    open: Arc<AtomicBool>,
    /// Signalled when the installed outbound queue frees a slot and once on
    /// install/close — `writable` waiters re-check against the live tx.
    out_capacity: Arc<tokio::sync::Notify>,
}

struct Inner {
    tx: Option<mpsc::Sender<String>>,
}

impl WsSink {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner { tx: None })),
            open: Arc::new(AtomicBool::new(false)),
            out_capacity: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn install(&self, tx: mpsc::Sender<String>) {
        self.inner.lock().unwrap().tx = Some(tx);
        self.open.store(true, Ordering::SeqCst);
        self.out_capacity.notify_waiters();
    }

    fn mark_closed(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.inner.lock().unwrap().tx = None;
        self.out_capacity.notify_waiters();
    }

    /// Called by the write loop whenever a queued frame leaves — a freed
    /// slot is the only event `writable` waiters need to re-check.
    fn note_outbound_drained(&self) {
        self.out_capacity.notify_one();
    }

    /// Resolves `true` once the live outbound queue can accept another
    /// message, `false` when the sink is closed (no installed socket).
    /// Recoverable backpressure: callers hold the record and retry here
    /// instead of dropping it.
    pub async fn writable(&self) -> bool {
        loop {
            // Register the waiter *before* checking state — `notify_waiters`
            // stores no permit, so an install/close racing between the check
            // and the wait would park this waiter permanently.
            let notified = self.out_capacity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let inner = self.inner.lock().unwrap();
                match &inner.tx {
                    Some(tx) if tx.capacity() > 0 => return true,
                    None => return false,
                    _ => {}
                }
            }
            notified.await;
        }
    }

    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }
}

impl TransportPort for WsSink {
    fn send(&self, message: &Value) -> Result<()> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(entry_error(
                "entry_transport_closed",
                "The relay socket is not open; the message was not sent.",
            ));
        }
        let text = serde_json::to_string(message)?;
        let tx = self.inner.lock().unwrap().tx.clone();
        match tx {
            Some(tx) => tx.try_send(text).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => entry_error(
                    "entry_transport_backpressure",
                    "The relay outbound queue is full; the message was not sent.",
                )
                .with_effect("not_started"),
                mpsc::error::TrySendError::Closed(_) => entry_error(
                    "entry_transport_closed",
                    "The relay socket is not open; the message was not sent.",
                ),
            }),
            None => Err(entry_error(
                "entry_transport_closed",
                "The relay socket is not open; the message was not sent.",
            )),
        }
    }

    fn close(&self) {
        self.mark_closed();
    }
}

enum TransportCmd {
    Reopen(oneshot::Sender<Result<()>>),
    Terminate,
}

/// WSS relay transport — spawn once, then drive `events` and pass `sink()`
/// to the session driver as its TransportPort. `Open`/`Closed` events mirror
/// the TypeScript socket lifecycle, including failures before first open.
pub struct WssRelayTransport {
    sink: WsSink,
    cmd_tx: mpsc::UnboundedSender<TransportCmd>,
    terminated: Arc<AtomicBool>,
}

impl WssRelayTransport {
    /// Validate the URL and start the socket task. The first event the caller
    /// receives is either `Open` or `Closed` (a socket that dies during the
    /// handshake reports Closed, never silence).
    pub fn spawn(
        url: &str,
        headers: Vec<(String, String)>,
        allow_insecure_loopback: bool,
        max_message_bytes: usize,
    ) -> Result<(Self, mpsc::Receiver<WsEvent>)> {
        validate_url(url, allow_insecure_loopback)?;
        let max_message_bytes = max_message_bytes.max(1024);
        let (events_tx, events_rx) = mpsc::channel(queue_capacity(max_message_bytes));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let sink = WsSink::new();
        let terminated = Arc::new(AtomicBool::new(false));
        TransportActor {
            url: url.to_string(),
            headers,
            sink: sink.clone(),
            events_tx,
            cmd_rx,
            max_message_bytes,
            reopen_reply: None,
        }
        .spawn();
        Ok((
            Self {
                sink,
                cmd_tx,
                terminated,
            },
            events_rx,
        ))
    }

    pub fn sink(&self) -> WsSink {
        self.sink.clone()
    }

    /// Re-establish the socket after a drop; refused after close().
    pub async fn reopen(&self) -> Result<()> {
        if self.terminated.load(Ordering::SeqCst) {
            return Err(entry_error(
                "entry_transport_closed",
                "A closed transport cannot be reopened.",
            ));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(TransportCmd::Reopen(tx)).map_err(|_| {
            entry_error(
                "entry_transport_closed",
                "A closed transport cannot be reopened.",
            )
        })?;
        rx.await.map_err(|_| {
            entry_error(
                "entry_transport_closed",
                "A closed transport cannot be reopened.",
            )
        })?
    }

    pub fn close(&self) {
        if self.terminated.swap(true, Ordering::SeqCst) {
            return;
        }
        self.sink.mark_closed();
        let _ = self.cmd_tx.send(TransportCmd::Terminate);
    }
}

fn validate_url(url: &str, allow_insecure_loopback: bool) -> Result<()> {
    let parsed = url::Url::parse(url).map_err(|_| {
        entry_error(
            "entry_transport_url_invalid",
            "The relay URL must use wss://.",
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(entry_error(
            "entry_transport_url_invalid",
            "The relay URL must not carry credentials or fragments.",
        ));
    }
    match parsed.scheme() {
        "wss" => Ok(()),
        "ws" if allow_insecure_loopback => {
            let host = parsed.host_str().unwrap_or("").to_lowercase();
            if matches!(host.as_str(), "127.0.0.1" | "::1" | "[::1]" | "localhost") {
                Ok(())
            } else {
                Err(entry_error(
                    "entry_transport_insecure",
                    "Plaintext ws:// relays are only permitted for explicit loopback fixtures.",
                ))
            }
        }
        "ws" => Err(entry_error(
            "entry_transport_insecure",
            "Plaintext ws:// relays are only permitted for explicit loopback fixtures.",
        )),
        _ => Err(entry_error(
            "entry_transport_url_invalid",
            "The relay URL must use wss://.",
        )),
    }
}

struct TransportActor {
    url: String,
    headers: Vec<(String, String)>,
    sink: WsSink,
    events_tx: mpsc::Sender<WsEvent>,
    cmd_rx: mpsc::UnboundedReceiver<TransportCmd>,
    max_message_bytes: usize,
    /// `reopen()` resolves only once the replacement socket is installed —
    /// the reply sender rides the redial and is answered from `drive_socket`
    /// (Ok) or the next connect failure (Err).
    reopen_reply: Option<oneshot::Sender<Result<()>>>,
}

impl TransportActor {
    fn spawn(self) {
        tokio::spawn(async move { self.run().await });
    }

    async fn run(mut self) {
        tracing::debug!("relay transport actor started");
        loop {
            match self.connect_once().await {
                Ok(ws) => match self.drive_socket(ws).await {
                    SocketOutcome::ClosedByPeer => {
                        // A live socket dropped — the session driver owns the
                        // reconnect decision; wait for Reopen/Terminate.
                        self.sink.mark_closed();
                        match self.wait_cmd().await {
                            Some(TransportCmd::Reopen(reply)) => {
                                self.reopen_reply = Some(reply);
                            }
                            _ => break,
                        }
                    }
                    SocketOutcome::Reopen(reply) => {
                        self.reopen_reply = Some(reply);
                    }
                    SocketOutcome::Terminate => break,
                },
                Err(e) => {
                    tracing::warn!(code = %e.code, reason = %e.message, "relay transport connect failed");
                    // Answer a pending reopen before the lifecycle event:
                    // the reply unblocks the session driver, which resumes
                    // draining the bounded event queue this send waits on.
                    if let Some(reply) = self.reopen_reply.take() {
                        let _ = reply.send(Err(e.clone()));
                    }
                    let _ = self
                        .events_tx
                        .send(WsEvent::Closed {
                            code: 1006,
                            reason: e.message.clone(),
                        })
                        .await;
                    match self.wait_cmd().await {
                        Some(TransportCmd::Reopen(reply)) => {
                            self.reopen_reply = Some(reply);
                        }
                        _ => break,
                    }
                }
            }
        }
        self.sink.mark_closed();
    }

    async fn connect_once(&self) -> Result<WsStream> {
        // `http::Request::into_client_request` is a pass-through — the caller
        // owns every handshake header. `ClientRequestBuilder` generates the
        // required WS headers (key, upgrade, version, host) and merges the
        // custom ones.
        let uri: http::Uri = self.url.parse().map_err(|e| {
            entry_error(
                "entry_transport_url_invalid",
                format!("Relay URL rejected: {e}"),
            )
        })?;
        let mut builder = tokio_tungstenite::tungstenite::client::ClientRequestBuilder::new(uri);
        for (name, value) in &self.headers {
            builder = builder.with_header(name.clone(), value.clone());
        }
        let request: Request = builder.into_client_request().map_err(|e| {
            entry_error(
                "entry_transport_url_invalid",
                format!("Relay URL rejected: {e}"),
            )
        })?;
        let connector = if self.url.starts_with("wss:") {
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
                .with_no_client_auth();
            Some(Connector::Rustls(Arc::new(config)))
        } else {
            None
        };
        tracing::debug!(url = %self.url, "relay transport dialing");
        let (ws, _response) = connect_async_tls_with_config(request, None, false, connector)
            .await
            .map_err(|e| {
                entry_error(
                    "entry_transport_open_failed",
                    format!("The relay socket failed before it opened: {e}"),
                )
            })?;
        tracing::debug!("relay transport handshake complete");
        Ok(ws)
    }

    async fn drive_socket(&mut self, ws: WsStream) -> SocketOutcome {
        let (mut write, mut read) = ws.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(queue_capacity(self.max_message_bytes));
        self.sink.install(out_tx);
        if let Some(reply) = self.reopen_reply.take() {
            let _ = reply.send(Ok(()));
        }
        let _ = self.events_tx.send(WsEvent::Open).await;
        // Inbound events flow through a reserved permit: the socket is read
        // only while a queue slot is held, so backpressure still reaches the
        // relay through the TCP window — and a drained queue re-arms the
        // permit wait instead of leaving an idle socket unread.
        let mut event_permit: Option<mpsc::OwnedPermit<WsEvent>> = None;
        loop {
            tokio::select! {
                outgoing = out_rx.recv() => {
                    if let Some(text) = outgoing {
                        // The recv freed a queue slot before the socket
                        // write resolves — wake backpressure waiters.
                        self.sink.note_outbound_drained();
                        if write.send(WsMessage::Text(text.into())).await.is_err() {
                            return SocketOutcome::ClosedByPeer;
                        }
                    }
                }
                permit = self.events_tx.clone().reserve_owned(), if event_permit.is_none() => {
                    event_permit = permit.ok();
                }
                incoming = read.next(), if event_permit.is_some() => {
                    let mut emit = |event: WsEvent| {
                        if let Some(permit) = event_permit.take() {
                            permit.send(event);
                        }
                    };
                    match incoming {
                        Some(Ok(WsMessage::Text(text))) => {
                            match decode_relay_message(text.as_str(), self.max_message_bytes) {
                                Ok(value) => emit(WsEvent::Message(value)),
                                Err(e) => emit(WsEvent::ProtocolError(e)),
                            }
                        }
                        Some(Ok(WsMessage::Close(frame))) => {
                            let (code, reason) = frame
                                .map(|f| (u16::from(f.code), f.reason.to_string()))
                                .unwrap_or((1005, String::new()));
                            emit(WsEvent::Closed { code, reason });
                            return SocketOutcome::ClosedByPeer;
                        }
                        Some(Ok(_)) => {
                            emit(WsEvent::ProtocolError(entry_error(
                                "entry_transport_protocol",
                                "The relay sent a non-text message; the wire is JSON text only.",
                            )));
                        }
                        Some(Err(_)) => {
                            emit(WsEvent::Closed { code: 1006, reason: "socket error".into() });
                            return SocketOutcome::ClosedByPeer;
                        }
                        None => {
                            emit(WsEvent::Closed { code: 1006, reason: "socket closed".into() });
                            return SocketOutcome::ClosedByPeer;
                        }
                    }
                }
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(TransportCmd::Reopen(reply)) => return SocketOutcome::Reopen(reply),
                        Some(TransportCmd::Terminate) | None => return SocketOutcome::Terminate,
                    }
                }
            }
        }
    }

    async fn wait_cmd(&mut self) -> Option<TransportCmd> {
        self.cmd_rx.recv().await
    }
}

enum SocketOutcome {
    ClosedByPeer,
    Reopen(oneshot::Sender<Result<()>>),
    Terminate,
}

fn decode_relay_message(text: &str, max_bytes: usize) -> Result<Value> {
    if text.len() > max_bytes {
        return Err(entry_error(
            "entry_transport_oversize",
            "The relay message exceeds the wire byte budget.",
        ));
    }
    let value: Value = serde_json::from_str(text).map_err(|e| {
        entry_error(
            "entry_transport_protocol",
            "The relay message is not valid JSON.",
        )
        .caused_by(e)
    })?;
    if !is_plain_object(&value) {
        return Err(entry_error(
            "entry_transport_protocol",
            "The relay message is not a JSON object.",
        ));
    }
    Ok(value)
}
