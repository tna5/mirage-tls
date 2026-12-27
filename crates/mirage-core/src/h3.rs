//! HTTP/3 (RFC 9114) over QUIC.
//!
//! quiche provides the QUIC transport only. HTTP/3 framing lives here so that everything a
//! server can observe follows the profile: transport parameters, SETTINGS order, control
//! stream frames and pseudo-header order.
//!
//! One task per connection owns the socket and the QUIC state. Bodies apply backpressure:
//! a stream is only read (and its flow-control window re-opened) while its reader keeps up.

use crate::error::{Error, Result};
use crate::hpack::crumbs;
use crate::profile::{Http3Profile, Profile};
use crate::qpack;
use crate::tls::{self, TlsOptions};
use crate::ResponseHead;
use boring2::ssl::SslRef;
use bytes::{Buf, Bytes, BytesMut};
use foreign_types::ForeignTypeRef;
use rand::seq::SliceRandom;
use rand::Rng;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify};

const FRAME_DATA: u64 = 0x0;
const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;
const FRAME_GOAWAY: u64 = 0x7;
const FRAME_PRIORITY_UPDATE: u64 = 0xf0700;

const STREAM_CONTROL: u64 = 0x0;
const STREAM_QPACK_ENCODER: u64 = 0x2;
const STREAM_QPACK_DECODER: u64 = 0x3;

const H3_NO_ERROR: u64 = 0x100;
const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
const H3_REQUEST_REJECTED: u64 = 0x10b;
const H3_REQUEST_CANCELLED: u64 = 0x10c;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;

const MAX_DATAGRAM: usize = 65_535;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const READ_CHUNK: usize = 16 * 1024;
/// Body chunks buffered per stream before the reader applies backpressure.
const BODY_QUEUE: usize = 16;

/// Builds QUIC connections for one client (certificate store and TLS settings are shared).
pub struct H3Connector {
    config: Mutex<quiche::Config>,
    profile: Arc<Profile>,
    ech_grease: bool,
}

impl H3Connector {
    /// `None` when the profile has no HTTP/3 fingerprint.
    pub fn new(profile: Arc<Profile>, opts: &TlsOptions) -> Result<Option<H3Connector>> {
        let Some(h3) = &profile.http3 else { return Ok(None) };
        let ctx = tls::quic_context(&profile, h3, opts)?;
        let mut c = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ctx).map_err(quic_err)?;
        c.set_application_protos(&[b"h3"]).map_err(quic_err)?;
        // quiche enforces these limits; the encoded parameters are replaced in `connect`.
        c.set_max_idle_timeout(h3.param(0x1));
        c.set_max_recv_udp_payload_size(h3.param(0x3) as usize);
        c.set_initial_max_data(h3.param(0x4));
        c.set_initial_max_stream_data_bidi_local(h3.param(0x5));
        c.set_initial_max_stream_data_bidi_remote(h3.param(0x6));
        c.set_initial_max_stream_data_uni(h3.param(0x7));
        c.set_initial_max_streams_bidi(h3.param(0x8));
        c.set_initial_max_streams_uni(h3.param(0x9));
        c.set_max_send_udp_payload_size(h3.udp_payload_size);
        if h3.param(0x20) > 0 {
            c.enable_dgram(true, 16, 16);
        }
        c.enable_pacing(false);
        let ech_grease = profile.tls.ech_grease && opts.ech_grease;
        Ok(Some(H3Connector { config: Mutex::new(c), profile, ech_grease }))
    }

    /// Handshake with the first address that answers.
    pub async fn connect(&self, host: &str, addrs: &[SocketAddr], local: Option<IpAddr>) -> Result<H3Conn> {
        let mut last = Error::H3("no address to connect to".into());
        for &addr in addrs {
            match self.connect_one(host, addr, local).await {
                Ok(c) => return Ok(c),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn connect_one(&self, host: &str, peer: SocketAddr, local: Option<IpAddr>) -> Result<H3Conn> {
        let h3 = self.profile.http3.as_ref().expect("checked in new()");
        let any: IpAddr = if peer.is_ipv4() { [0, 0, 0, 0].into() } else { [0u16; 8].into() };
        let socket = UdpSocket::bind(SocketAddr::new(local.unwrap_or(any), 0)).await?;
        socket.connect(peer).await?;
        let local = socket.local_addr()?;

        let dcid: [u8; 8] = rand::random();
        let mut quic = quiche::connect_with_dcid(
            Some(host),
            &quiche::ConnectionId::from_ref(&[]),
            &quiche::ConnectionId::from_ref(&dcid),
            local,
            peer,
            &mut self.config.lock().unwrap(),
        )
        .map_err(quic_err)?;
        self.customize(quic.as_mut(), h3)?;

        let (tx, rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());
        let driver = Driver {
            socket,
            local,
            peer,
            quic,
            profile: h3.clone(),
            ready: Some(ready_tx),
            cmds: rx,
            cmds_open: true,
            wake: wake.clone(),
            closed: closed.clone(),
            started: false,
            control: 0,
            qpack_decoder: 0,
            uni_out: HashMap::new(),
            queued: VecDeque::new(),
            streams: BTreeMap::new(),
            peer_uni: HashMap::new(),
            qpack: qpack::Decoder::new(h3.setting(SETTINGS_QPACK_MAX_TABLE_CAPACITY) as usize),
            next_stream: 0,
            goaway: None,
            tls_error: None,
        };
        tokio::spawn(driver.run());
        ready_rx.await.map_err(|_| Error::H3("connection closed during the handshake".into()))??;
        Ok(H3Conn { tx, closed, wake, pseudo: crate::h2::pseudo_order(&h3.pseudo_header_order)?.into() })
    }

    /// Per-connection ClientHello settings that `quiche::Config` does not cover.
    fn customize(&self, ssl: &mut SslRef, h3: &Http3Profile) -> Result<()> {
        let params = encode_transport_params(h3);
        let ssl = ssl.as_ptr();
        // SAFETY: `ssl` is a live SSL whose handshake has not started; buffers are copied.
        unsafe {
            for proto in &h3.alps {
                if boring_sys2::SSL_add_application_settings(ssl, proto.as_ptr(), proto.len(), std::ptr::null(), 0) != 1 {
                    return Err(Error::Tls("cannot set ALPS".into()));
                }
            }
            boring_sys2::SSL_set_alps_use_new_codepoint(ssl, self.profile.tls.alps_new_codepoint as _);
            boring_sys2::SSL_set_enable_ech_grease(ssl, self.ech_grease as _);
            if boring_sys2::SSL_set_quic_transport_params(ssl, params.as_ptr(), params.len()) != 1 {
                return Err(Error::Tls("cannot set QUIC transport parameters".into()));
            }
        }
        Ok(())
    }
}

fn quic_err(e: quiche::Error) -> Error {
    match e {
        quiche::Error::TlsFail => Error::Tls("QUIC handshake failed".into()),
        e => Error::H3(e.to_string()),
    }
}

/// QUIC variable-length integer (RFC 9000, section 16).
fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Decode a varint: (value, length).
fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let len = 1usize << (b.first()? >> 6);
    let bytes = b.get(..len)?;
    let v = bytes[1..].iter().fold((bytes[0] & 0x3f) as u64, |v, &x| v << 8 | x as u64);
    Some((v, len))
}

fn put_frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
    put_varint(out, ty);
    put_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// Transport parameters of the profile, plus the per-connection ones, in random order
/// (Chrome shuffles them).
fn encode_transport_params(h3: &Http3Profile) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut params: Vec<(u64, Vec<u8>)> = Vec::new();
    for &(id, v) in &h3.transport_params {
        let mut b = Vec::new();
        put_varint(&mut b, v);
        params.push((id, b));
    }
    params.push((0x0f, Vec::new())); // initial_source_connection_id (empty)
    if let Some(tag) = &h3.google_connection_options {
        params.push((0x3128, tag.as_bytes().to_vec()));
    }
    if h3.version_information {
        // Chosen version, then the available ones with a reserved version among them.
        let v1 = 1u32.to_be_bytes();
        let grease = (rng.random::<u32>() & 0xf0f0_f0f0 | 0x0a0a_0a0a).to_be_bytes();
        let pair = if rng.random() { [v1, grease] } else { [grease, v1] };
        params.push((0x11, [v1, pair[0], pair[1]].concat()));
    }
    if h3.grease {
        let mut v = vec![0u8; rng.random_range(0..16)];
        rng.fill(&mut v[..]);
        params.push((27 + 31 * rng.random_range(0..(1u64 << 56)), v));
    }
    params.shuffle(&mut rng);
    let mut out = Vec::new();
    for (id, v) in params {
        put_frame(&mut out, id, &v);
    }
    out
}

/// Control stream prologue: stream type, SETTINGS and a reserved frame.
fn control_prologue(h3: &Http3Profile) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut settings = Vec::new();
    for &(id, v) in &h3.settings {
        put_varint(&mut settings, id);
        put_varint(&mut settings, v);
    }
    if h3.grease {
        put_varint(&mut settings, 0x21 + 0x1f * rng.random::<u32>() as u64);
        put_varint(&mut settings, rng.random::<u32>() as u64);
    }
    let mut out = Vec::new();
    put_varint(&mut out, STREAM_CONTROL);
    put_frame(&mut out, FRAME_SETTINGS, &settings);
    if h3.grease {
        let payload = [0u8; 3];
        put_frame(&mut out, 0x21 + 0x1f * rng.random::<u32>() as u64, &payload[..rng.random_range(0..=3)]);
    }
    out
}

type RespTx = oneshot::Sender<Result<(ResponseHead, H3Body)>>;

struct Cmd {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `priority` header, repeated in a PRIORITY_UPDATE frame.
    priority: Option<String>,
    body: Bytes,
    resp: RespTx,
}

#[derive(Clone)]
pub struct H3Conn {
    tx: mpsc::UnboundedSender<Cmd>,
    closed: Arc<AtomicBool>,
    wake: Arc<Notify>,
    pseudo: Arc<[u8]>,
}

/// Wakes the connection task when a request future is dropped, so that it is cancelled.
struct WakeOnDrop<'a>(&'a Notify);

impl Drop for WakeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl H3Conn {
    /// True once the connection cannot take new requests.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub async fn request(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        body: Bytes,
    ) -> Result<(ResponseHead, H3Body)> {
        let mut list = Vec::with_capacity(headers.len() + 4);
        for &p in self.pseudo.iter() {
            let (k, v) = match p {
                b'm' => (":method", method),
                b'a' => (":authority", authority),
                b's' => (":scheme", "https"),
                _ => (":path", path),
            };
            list.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        let mut priority = None;
        for (k, v) in headers {
            let k = k.to_ascii_lowercase();
            match k.as_str() {
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "host" => continue,
                "te" if !v.eq_ignore_ascii_case("trailers") => continue,
                "cookie" => {
                    list.extend(crumbs(v.as_bytes()).into_iter().map(|c| (b"cookie".to_vec(), c.to_vec())));
                    continue;
                }
                "priority" => priority = Some(v.clone()),
                _ => {}
            }
            list.push((k.into_bytes(), v.as_bytes().to_vec()));
        }
        let (resp, rx) = oneshot::channel();
        self.tx
            .send(Cmd { headers: list, priority, body, resp })
            .map_err(|_| Error::Refused("connection closed".into()))?;
        let _wake = WakeOnDrop(&self.wake);
        rx.await.map_err(|_| Error::H3("connection closed".into()))?
    }
}

/// `Ok(None)` marks a complete body; a closed channel without it is a truncated one.
type BodyItem = Result<Option<Bytes>>;

pub struct H3Body {
    rx: mpsc::Receiver<BodyItem>,
    wake: Arc<Notify>,
    done: bool,
}

impl H3Body {
    pub async fn chunk(&mut self) -> Result<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        let item = self.rx.recv().await.unwrap_or_else(|| Err(Error::H3("connection closed".into())));
        self.done = !matches!(item, Ok(Some(_)));
        self.wake.notify_one();
        item
    }
}

impl Drop for H3Body {
    fn drop(&mut self) {
        self.rx.close();
        self.wake.notify_one();
    }
}

struct Stream {
    /// Bytes still to send; the stream is finished after them.
    out: Bytes,
    fin_sent: bool,
    /// Received bytes not parsed yet.
    buf: BytesMut,
    /// Remaining bytes of the current frame: (is DATA, length).
    frame: Option<(bool, u64)>,
    resp: Option<RespTx>,
    body_rx: Option<mpsc::Receiver<BodyItem>>,
    body_tx: mpsc::Sender<BodyItem>,
    items: VecDeque<BodyItem>,
    fin_received: bool,
    /// End of body (or failure) queued in `items`.
    ended: bool,
}

impl Stream {
    fn fail(&mut self, e: Error) {
        if self.ended {
            return;
        }
        self.ended = true;
        match self.resp.take() {
            Some(r) => {
                let _ = r.send(Err(e));
            }
            None => self.items.push_back(Err(e)),
        }
    }

    fn cancelled(&self) -> bool {
        match &self.resp {
            Some(r) => r.is_closed(),
            None => self.body_tx.is_closed(),
        }
    }

    /// Move queued items to the reader; returns true when nothing is left.
    fn flush_items(&mut self) -> bool {
        while let Some(item) = self.items.pop_front() {
            match self.body_tx.try_send(item) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(item)) => {
                    self.items.push_front(item);
                    return false;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return true,
            }
        }
        true
    }
}

#[derive(Default)]
struct PeerUni {
    ty: Option<u64>,
    buf: BytesMut,
}

struct Driver {
    socket: UdpSocket,
    local: SocketAddr,
    peer: SocketAddr,
    quic: quiche::Connection,
    profile: Http3Profile,
    ready: Option<oneshot::Sender<Result<()>>>,
    cmds: mpsc::UnboundedReceiver<Cmd>,
    cmds_open: bool,
    wake: Arc<Notify>,
    closed: Arc<AtomicBool>,
    started: bool,
    control: u64,
    qpack_decoder: u64,
    uni_out: HashMap<u64, BytesMut>,
    queued: VecDeque<Cmd>,
    streams: BTreeMap<u64, Stream>,
    peer_uni: HashMap<u64, PeerUni>,
    qpack: qpack::Decoder,
    next_stream: u64,
    goaway: Option<u64>,
    tls_error: Option<String>,
}

impl Driver {
    async fn run(mut self) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let res = self.drive(&mut buf).await;
        self.closed.store(true, Ordering::Relaxed);
        let reason = match res {
            Err(e) => e.to_string(),
            Ok(()) => "connection closed".into(),
        };
        if let Some(r) = self.ready.take() {
            let _ = r.send(Err(self.handshake_error(&reason)));
        }
        for s in self.streams.values_mut() {
            s.fail(Error::H3(reason.clone()));
            s.flush_items();
        }
        self.cmds.close();
        while let Ok(c) = self.cmds.try_recv() {
            self.queued.push_back(c);
        }
        for c in self.queued.drain(..) {
            let _ = c.resp.send(Err(Error::Refused(reason.clone())));
        }
    }

    fn handshake_error(&mut self, reason: &str) -> Error {
        let ssl: &mut SslRef = self.quic.as_mut();
        // Without a peer certificate the verification never ran.
        if let (Some(_), Err(v)) = (ssl.peer_certificate(), ssl.verify_result()) {
            return Error::Tls(format!("QUIC handshake failed (certificate: {v})"));
        }
        if let Some(e) = self.tls_error.take() {
            return Error::Tls(format!("QUIC handshake failed: {e}"));
        }
        Error::H3(format!("handshake with {} failed: {reason}", self.peer))
    }

    async fn drive(&mut self, buf: &mut [u8]) -> Result<()> {
        loop {
            if self.quic.is_established() {
                if !self.started {
                    self.start();
                }
                if let Err(e) = self.process() {
                    let _ = self.quic.close(true, H3_GENERAL_PROTOCOL_ERROR, b"");
                    self.flush(buf).await?;
                    return Err(e);
                }
                if !self.cmds_open && self.streams.is_empty() && self.queued.is_empty() {
                    let _ = self.quic.close(true, H3_NO_ERROR, b"");
                }
            }
            self.flush(buf).await?;
            if self.quic.is_closed() || self.quic.is_draining() {
                return match (self.quic.peer_error(), self.quic.local_error()) {
                    (Some(e), _) if e.error_code != H3_NO_ERROR || !e.is_app => {
                        let reason = String::from_utf8_lossy(&e.reason);
                        Err(Error::H3(format!("closed by peer (0x{:x}) {reason}", e.error_code)))
                    }
                    (None, Some(e)) if e.error_code != H3_NO_ERROR => {
                        Err(Error::H3(format!("connection error 0x{:x}", e.error_code)))
                    }
                    _ if self.quic.is_timed_out() => Err(Error::H3("connection timed out".into())),
                    _ => Ok(()),
                };
            }

            let timer = self.quic.timeout();
            tokio::select! {
                r = self.socket.recv(buf) => {
                    self.on_datagram(&mut buf[..r?].to_vec());
                    // Take what is already queued before answering.
                    while let Ok(n) = self.socket.try_recv(buf) {
                        self.on_datagram(&mut buf[..n].to_vec());
                    }
                }
                _ = tokio::time::sleep(timer.unwrap_or(Duration::from_secs(3600))), if timer.is_some() => {
                    self.quic.on_timeout();
                }
                c = self.cmds.recv(), if self.cmds_open => match c {
                    Some(c) => self.queued.push_back(c),
                    // Every handle is gone. Unfinished handshakes are pointless then.
                    None => {
                        self.cmds_open = false;
                        if !self.quic.is_established() {
                            return Ok(());
                        }
                    }
                },
                _ = self.wake.notified() => {}
            }
        }
    }

    fn on_datagram(&mut self, data: &mut [u8]) {
        let info = quiche::RecvInfo { from: self.peer, to: self.local };
        // Errors are recorded in the connection state (invalid packets are ignored); the TLS
        // details only are in BoringSSL's queue.
        if let Err(quiche::Error::TlsFail) = self.quic.recv(data, info) {
            self.tls_error = Some(boring2::error::ErrorStack::get().to_string());
        }
    }

    async fn flush(&mut self, buf: &mut [u8]) -> Result<()> {
        loop {
            match self.quic.send(buf) {
                Ok((n, _)) => {
                    self.socket.send(&buf[..n]).await?;
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => return Err(quic_err(e)),
            }
        }
    }

    /// Open the control and QPACK streams, in Chrome's order (2, 6, 10).
    fn start(&mut self) {
        self.started = true;
        self.control = 2;
        self.qpack_decoder = 6;
        self.uni_out.insert(self.control, control_prologue(&self.profile)[..].into());
        self.uni_out.insert(self.qpack_decoder, [STREAM_QPACK_DECODER as u8][..].into());
        self.uni_out.insert(10, [STREAM_QPACK_ENCODER as u8][..].into());
        if let Some(r) = self.ready.take() {
            let _ = r.send(Ok(()));
        }
    }

    fn process(&mut self) -> Result<()> {
        let readable: Vec<u64> = self.quic.readable().collect();
        for id in readable.iter().copied().filter(|id| id % 4 == 3) {
            self.read_uni(id)?;
        }
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        for id in ids {
            self.read_response(id)?;
        }
        while self.quic.dgram_recv(&mut [0u8; 2048]).is_ok() {}
        self.start_requests();
        let ack = self.qpack.take_output();
        if !ack.is_empty() {
            self.uni_out.entry(self.qpack_decoder).or_default().extend_from_slice(&ack);
        }
        self.write();
        Ok(())
    }

    fn start_requests(&mut self) {
        while !self.queued.is_empty() && self.quic.peer_streams_left_bidi() > 0 {
            let cmd = self.queued.pop_front().unwrap();
            if cmd.resp.is_closed() {
                continue;
            }
            if self.goaway.is_some() {
                let _ = cmd.resp.send(Err(Error::Refused("GOAWAY received".into())));
                continue;
            }
            let id = self.next_stream;
            self.next_stream += 4;
            if let Some(p) = cmd.priority.filter(|_| self.profile.priority_update) {
                let mut payload = Vec::new();
                put_varint(&mut payload, id);
                payload.extend_from_slice(p.as_bytes());
                let mut frame = Vec::new();
                put_frame(&mut frame, FRAME_PRIORITY_UPDATE, &payload);
                self.uni_out.entry(self.control).or_default().extend_from_slice(&frame);
            }
            let mut out = Vec::new();
            put_frame(&mut out, FRAME_HEADERS, &qpack::encode(&cmd.headers));
            if !cmd.body.is_empty() {
                put_frame(&mut out, FRAME_DATA, &cmd.body);
            }
            let (body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
            self.streams.insert(id, Stream {
                out: out.into(),
                fin_sent: false,
                buf: BytesMut::new(),
                frame: None,
                resp: Some(cmd.resp),
                body_rx: Some(body_rx),
                body_tx,
                items: VecDeque::new(),
                fin_received: false,
                ended: false,
            });
            // Opens the stream, which updates the number of streams left.
            self.write();
        }
    }

    fn write(&mut self) {
        let mut ids: Vec<u64> = self.uni_out.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let b = self.uni_out.get_mut(&id).unwrap();
            if !b.is_empty() {
                if let Ok(n) = self.quic.stream_send(id, b, false) {
                    b.advance(n);
                }
            }
        }
        for (&id, s) in self.streams.iter_mut().filter(|(_, s)| !s.fin_sent) {
            match self.quic.stream_send(id, &s.out, true) {
                Ok(n) => {
                    s.out.advance(n);
                    s.fin_sent = s.out.is_empty();
                }
                Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                // The server stopped reading: the response is still valid.
                Err(_) => s.fin_sent = true,
            }
        }
    }

    fn read_uni(&mut self, id: u64) -> Result<()> {
        let mut chunk = [0u8; READ_CHUNK];
        while let Ok((n, _)) = self.quic.stream_recv(id, &mut chunk) {
            let s = self.peer_uni.entry(id).or_default();
            s.buf.extend_from_slice(&chunk[..n]);
            if s.ty.is_none() {
                let Some((ty, len)) = get_varint(&s.buf) else { continue };
                s.buf.advance(len);
                s.ty = Some(ty);
            }
            match s.ty {
                Some(STREAM_QPACK_ENCODER) => {
                    let data = s.buf.split();
                    self.qpack.on_encoder_data(&data).map_err(|e| Error::H3(format!("qpack: {}", e.0)))?;
                }
                Some(STREAM_CONTROL) => {
                    while let Some((ty, payload)) = take_frame(&mut s.buf)? {
                        if ty == FRAME_GOAWAY {
                            let last = get_varint(&payload).ok_or_else(|| Error::H3("invalid GOAWAY".into()))?.0;
                            self.goaway = Some(last);
                            self.closed.store(true, Ordering::Relaxed);
                            for (_, s) in self.streams.range_mut(last..) {
                                s.fail(Error::Refused("GOAWAY received".into()));
                            }
                        }
                    }
                }
                // Push, decoder acknowledgements (we never insert) and reserved streams.
                _ => s.buf.clear(),
            }
        }
        Ok(())
    }

    fn read_response(&mut self, id: u64) -> Result<()> {
        let s = self.streams.get_mut(&id).unwrap();
        loop {
            if s.cancelled() || s.ended && s.flush_items() {
                if !s.fin_received {
                    let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, H3_REQUEST_CANCELLED);
                    self.qpack.cancel_stream(id);
                }
                if !s.fin_sent {
                    let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Write, H3_REQUEST_CANCELLED);
                }
                self.streams.remove(&id);
                return Ok(());
            }
            if !s.flush_items() || s.ended {
                return Ok(()); // the reader is behind
            }
            let progressed = parse_response(id, s, &mut self.qpack, &self.wake)?;
            if progressed {
                continue;
            }
            if s.fin_received {
                if s.resp.is_none() && s.buf.is_empty() && s.frame.is_none() {
                    s.items.push_back(Ok(None));
                    s.ended = true;
                } else if self.quic.is_closed() || !is_blocked(s) {
                    s.fail(Error::H3("stream closed before the end of the response".into()));
                } else {
                    return Ok(()); // waiting for QPACK inserts
                }
                continue;
            }
            let mut chunk = [0u8; READ_CHUNK];
            match self.quic.stream_recv(id, &mut chunk) {
                Ok((n, fin)) => {
                    s.buf.extend_from_slice(&chunk[..n]);
                    s.fin_received = fin;
                }
                Err(quiche::Error::StreamReset(code)) => {
                    s.fin_received = true;
                    s.fail(if code == H3_REQUEST_REJECTED {
                        Error::Refused("stream rejected".into())
                    } else {
                        Error::H3(format!("stream reset by server (0x{code:x})"))
                    });
                }
                Err(_) => return Ok(()),
            }
        }
    }
}

/// A complete HEADERS frame is waiting for dynamic table entries.
fn is_blocked(s: &Stream) -> bool {
    let Some((ty, a)) = get_varint(&s.buf) else { return false };
    let Some((len, b)) = get_varint(&s.buf[a..]) else { return false };
    s.frame.is_none() && ty == FRAME_HEADERS && s.buf.len() as u64 >= (a + b) as u64 + len
}

/// Take a whole frame out of `buf` (control stream).
fn take_frame(buf: &mut BytesMut) -> Result<Option<(u64, Bytes)>> {
    let Some((ty, a)) = get_varint(buf) else { return Ok(None) };
    let Some((len, b)) = get_varint(&buf[a..]) else { return Ok(None) };
    if len > MAX_HEADER_BYTES as u64 {
        return Err(Error::H3("frame too large".into()));
    }
    if buf.len() < a + b + len as usize {
        return Ok(None);
    }
    buf.advance(a + b);
    Ok(Some((ty, buf.split_to(len as usize).freeze())))
}

/// Parse what is buffered on a request stream. Returns true if something was consumed.
fn parse_response(id: u64, s: &mut Stream, qpack: &mut qpack::Decoder, wake: &Arc<Notify>) -> Result<bool> {
    if let Some((is_data, left)) = s.frame {
        if left > 0 && s.buf.is_empty() {
            return Ok(false);
        }
        let n = left.min(s.buf.len() as u64);
        let part = s.buf.split_to(n as usize).freeze();
        s.frame = (left > n).then_some((is_data, left - n));
        if is_data && !part.is_empty() {
            s.items.push_back(Ok(Some(part)));
        }
        return Ok(true);
    }
    let Some((ty, a)) = get_varint(&s.buf) else { return Ok(false) };
    let Some((len, b)) = get_varint(&s.buf[a..]) else { return Ok(false) };
    if ty != FRAME_HEADERS {
        if ty == FRAME_DATA && s.resp.is_some() {
            return Err(Error::H3("DATA before HEADERS".into()));
        }
        s.buf.advance(a + b);
        s.frame = Some((ty == FRAME_DATA, len));
        return Ok(true);
    }
    if len > MAX_HEADER_BYTES as u64 {
        return Err(Error::H3("response headers too large".into()));
    }
    let end = a + b + len as usize;
    if s.buf.len() < end {
        return Ok(false);
    }
    let fields = qpack.decode(id, &s.buf[a + b..end]).map_err(|e| Error::H3(format!("qpack: {}", e.0)))?;
    let Some(fields) = fields else { return Ok(false) };
    s.buf.advance(end);

    let mut status = 0;
    let mut headers = Vec::with_capacity(fields.len());
    for (k, v) in fields {
        let v = String::from_utf8_lossy(&v).into_owned();
        if k == b":status" {
            status = v.parse().unwrap_or(0);
        } else if !k.starts_with(b":") {
            headers.push((String::from_utf8_lossy(&k).into_owned(), v));
        }
    }
    // Interim responses and trailers are not reported.
    if s.resp.is_some() && !(100..200).contains(&status) {
        if status == 0 {
            return Err(Error::H3("response without :status".into()));
        }
        let reason = http::StatusCode::from_u16(status).ok().and_then(|c| c.canonical_reason()).unwrap_or("");
        let head = ResponseHead { status, reason: reason.into(), version: "HTTP/3".into(), headers };
        let body = H3Body { rx: s.body_rx.take().unwrap(), wake: wake.clone(), done: false };
        let _ = s.resp.take().unwrap().send(Ok((head, body)));
    }
    Ok(true)
}

/// `h3` alternative on the same host in an `Alt-Svc` value: Some(None) clears it,
/// Some(Some((port, max age))) sets it, None means "nothing usable".
pub fn parse_alt_svc(value: &str) -> Option<Option<(u16, Duration)>> {
    if value.trim().eq_ignore_ascii_case("clear") {
        return Some(None);
    }
    value.split(',').find_map(|alt| {
        let mut parts = alt.split(';').map(str::trim);
        let port = parts.next()?.strip_prefix("h3=")?.trim_matches('"').strip_prefix(':')?.parse().ok()?;
        let ma = parts.find_map(|p| p.strip_prefix("ma=")).and_then(|v| v.trim_matches('"').parse().ok());
        Some(Some((port, Duration::from_secs(ma.unwrap_or(86_400)))))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        // RFC 9000, Appendix A.1.
        for (v, hex) in [
            (37, vec![0x25]),
            (15_293, vec![0x7b, 0xbd]),
            (494_878_333, vec![0x9d, 0x7f, 0x3e, 0x7d]),
            (151_288_809_941_952_652, vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
        ] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(out, hex);
            assert_eq!(get_varint(&out), Some((v, hex.len())));
        }
        assert_eq!(get_varint(&[0x7b]), None);
    }

    #[test]
    fn alt_svc() {
        let day = Duration::from_secs(86_400);
        assert_eq!(parse_alt_svc(r#"h3=":443"; ma=2592000,h3-29=":443"; ma=60"#), Some(Some((443, day * 30))));
        assert_eq!(parse_alt_svc(r#"h2=":443", h3=":8443""#), Some(Some((8443, day))));
        assert_eq!(parse_alt_svc("clear"), Some(None));
        assert_eq!(parse_alt_svc(r#"h3="other.example:443""#), None);
        assert_eq!(parse_alt_svc(r#"h3-29=":443""#), None);
    }

    #[test]
    fn chrome_wire_image() {
        let h3 = Profile::get("chrome_159").unwrap().http3.unwrap();
        assert!(Profile::get("edge").unwrap().http3.is_some());
        assert!(Profile::get("firefox").unwrap().http3.is_none());
        let control = control_prologue(&h3);
        // Control stream, SETTINGS frame, then 1:65536 6:262144 7:100 51:1 in this order.
        assert_eq!(control[..2], [0x00, 0x04]);
        assert_eq!(control[3..19], [1, 0x80, 1, 0, 0, 6, 0x80, 4, 0, 0, 7, 0x40, 100, 0x33, 1, control[18]]);

        let raw = encode_transport_params(&h3);
        let mut buf = BytesMut::from(&raw[..]);
        let mut ids = Vec::new();
        while let Some((id, _)) = take_frame(&mut buf).unwrap() {
            ids.push(if id % 31 == 27 && id > 0x4000 { u64::MAX } else { id });
        }
        ids.sort_unstable();
        assert_eq!(ids, [1, 3, 4, 5, 6, 7, 8, 9, 0x0f, 0x11, 0x20, 0x3128, u64::MAX]);
    }

    /// Self-signed certificate for `localhost`: (certificate, key) as PEM.
    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        use boring2::{asn1::Asn1Time, bn::BigNum, ec, hash::MessageDigest, nid::Nid, pkey::PKey, x509};
        let group = ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(ec::EcKey::generate(&group).unwrap()).unwrap();
        let mut name = x509::X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "localhost").unwrap();
        let name = name.build();
        let mut b = x509::X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap()).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
        let san = {
            let ctx = b.x509v3_context(None, None);
            x509::extension::SubjectAlternativeName::new().dns("localhost").build(&ctx).unwrap()
        };
        b.append_extension(san).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        (b.build().to_pem().unwrap(), key.private_key_to_pem_pkcs8().unwrap())
    }

    /// One-connection HTTP/3 server on quiche's own HTTP/3 layer. `/echo` returns the request
    /// body, `/big` 3 MiB, `/headers` the request headers; `/slow` never answers.
    async fn server(cert: &[u8], key: &[u8]) -> SocketAddr {
        use quiche::h3::{self, NameValue};
        use std::sync::atomic::AtomicU32;
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir();
        let id = format!("mirage-h3-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        let (cert_path, key_path) = (dir.join(format!("{id}.crt")), dir.join(format!("{id}.key")));
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        c.load_cert_chain_from_pem_file(cert_path.to_str().unwrap()).unwrap();
        c.load_priv_key_from_pem_file(key_path.to_str().unwrap()).unwrap();
        let _ = (std::fs::remove_file(cert_path), std::fs::remove_file(key_path));
        c.set_application_protos(&[b"h3"]).unwrap();
        c.set_max_idle_timeout(5000);
        c.set_initial_max_data(200_000);
        c.set_initial_max_stream_data_bidi_local(100_000);
        c.set_initial_max_stream_data_bidi_remote(100_000);
        c.set_initial_max_stream_data_uni(100_000);
        c.set_initial_max_streams_bidi(3);
        c.set_initial_max_streams_uni(10);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            let (mut n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let scid = quiche::ConnectionId::from_ref(&[7; 8]);
            let mut q = quiche::accept(&scid, None, addr, peer, &mut c).unwrap();
            let mut http: Option<h3::Connection> = None;
            let mut paths: HashMap<u64, (String, Vec<u8>)> = HashMap::new();
            let mut slow: Vec<u64> = Vec::new();
            let mut out: HashMap<u64, (Option<[h3::Header; 2]>, Vec<u8>, usize)> = HashMap::new();
            loop {
                if n > 0 {
                    let _ = q.recv(&mut buf[..n], quiche::RecvInfo { from: peer, to: addr });
                }
                if q.is_established() && http.is_none() {
                    http = Some(h3::Connection::with_transport(&mut q, &h3::Config::new().unwrap()).unwrap());
                }
                if let Some(http) = &mut http {
                    while let Ok((id, ev)) = http.poll(&mut q) {
                        match ev {
                            h3::Event::Headers { list, .. } => {
                                let get = |h: &h3::Header| String::from_utf8_lossy(h.value()).into_owned();
                                let path = list.iter().find(|h| h.name() == b":path").map(get).unwrap();
                                let dump: Vec<String> = list
                                    .iter()
                                    .map(|h| format!("{}={}", String::from_utf8_lossy(h.name()), get(h)))
                                    .collect();
                                let body = if path == "/headers" { dump.join("\n").into_bytes() } else { vec![] };
                                paths.insert(id, (path, body));
                            }
                            h3::Event::Data => {
                                let mut b = [0u8; 4096];
                                while let Ok(n) = http.recv_body(&mut q, id, &mut b) {
                                    paths.get_mut(&id).unwrap().1.extend_from_slice(&b[..n]);
                                }
                            }
                            h3::Event::Finished => {
                                let Some((path, mut body)) = paths.remove(&id) else { continue };
                                if path == "/slow" {
                                    slow.push(id);
                                    continue;
                                }
                                if path == "/big" {
                                    body = (0..3 << 20).map(|i: u32| (i % 251) as u8).collect();
                                }
                                let head = [h3::Header::new(b":status", b"200"), h3::Header::new(b"x-path", path.as_bytes())];
                                out.insert(id, (Some(head), body, 0));
                            }
                            _ => {}
                        }
                    }
                    out.retain(|&id, (head, body, sent)| {
                        if let Some(h) = head {
                            match http.send_response(&mut q, id, h, body.is_empty()) {
                                Ok(()) => *head = None,
                                Err(h3::Error::StreamBlocked) => return true,
                                Err(_) => return false,
                            }
                        }
                        while *sent < body.len() {
                            match http.send_body(&mut q, id, &body[*sent..], true) {
                                Ok(n) => *sent += n,
                                Err(h3::Error::Done) => return true,
                                Err(_) => return false,
                            }
                        }
                        false
                    });
                }
                // Close the abandoned requests, like any server does on STOP_SENDING.
                slow.retain(|&id| match q.stream_capacity(id) {
                    Err(quiche::Error::StreamStopped(e)) => {
                        let _ = q.stream_shutdown(id, quiche::Shutdown::Write, e);
                        false
                    }
                    r => r.is_ok(),
                });
                while let Ok((n, info)) = q.send(&mut buf) {
                    let _ = socket.send_to(&buf[..n], info.to).await;
                }
                if q.is_closed() {
                    return;
                }
                let wait = q.timeout().unwrap_or(Duration::from_secs(5));
                n = match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
                    Ok(r) => r.unwrap().0,
                    Err(_) => {
                        q.on_timeout();
                        0
                    }
                };
            }
        });
        addr
    }

    async fn connect(addr: SocketAddr, ca: Option<Vec<u8>>) -> Result<H3Conn> {
        let opts = TlsOptions { ca_pem: ca, ..Default::default() };
        let profile = Arc::new(Profile::get("chrome_159").unwrap());
        H3Connector::new(profile, &opts)?.unwrap().connect("localhost", &[addr], None).await
    }

    async fn read(mut b: H3Body) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(c) = b.chunk().await.unwrap() {
            out.extend_from_slice(&c);
        }
        out
    }

    async fn get(c: &H3Conn, path: &str) -> (ResponseHead, H3Body) {
        c.request("GET", "localhost", path, &[], Bytes::new()).await.unwrap()
    }

    #[tokio::test]
    async fn requests_and_bodies() {
        let (cert, key) = self_signed();
        let c = connect(server(&cert, &key).await, Some(cert)).await.unwrap();

        let headers = [("X-A", "1"), ("cookie", "a=1; b=2"), ("Connection", "close"), ("priority", "u=0, i")]
            .map(|(k, v)| (k.to_string(), v.to_string()));
        let (head, body) = c.request("GET", "localhost", "/headers", &headers, Bytes::new()).await.unwrap();
        assert_eq!((head.status, head.version.as_str()), (200, "HTTP/3"));
        assert_eq!(head.headers, [("x-path".to_string(), "/headers".to_string())]);
        assert_eq!(
            String::from_utf8(read(body).await).unwrap(),
            ":method=GET\n:authority=localhost\n:scheme=https\n:path=/headers\nx-a=1\ncookie=a=1\ncookie=b=2\npriority=u=0, i"
        );

        // Larger than every flow-control window, in both directions.
        let data: Bytes = (0..700_000u32).map(|i| i as u8).collect::<Vec<_>>().into();
        let (_, body) = c.request("POST", "localhost", "/echo", &[], data.clone()).await.unwrap();
        assert!(read(body).await == data);

        // More concurrent requests than the server allows streams (3): the rest is queued.
        let all = (0..8).map(|_| {
            let c = c.clone();
            tokio::spawn(async move { read(get(&c, "/big").await.1).await.len() })
        });
        for t in all.collect::<Vec<_>>() {
            assert_eq!(t.await.unwrap(), 3 << 20);
        }
    }

    #[tokio::test]
    async fn dropping_a_request_or_body_frees_the_stream() {
        let (cert, key) = self_signed();
        let c = connect(server(&cert, &key).await, Some(cert)).await.unwrap();
        for _ in 0..4 {
            let (_, mut body) = get(&c, "/big").await;
            body.chunk().await.unwrap().unwrap();
        }
        for _ in 0..4 {
            let slow = c.request("GET", "localhost", "/slow", &[], Bytes::new());
            assert!(tokio::time::timeout(Duration::from_millis(30), slow).await.is_err());
        }
        let done = async { read(get(&c, "/headers").await.1).await };
        assert!(!tokio::time::timeout(Duration::from_secs(5), done).await.unwrap().is_empty());
        assert!(!c.is_closed());
    }

    #[tokio::test]
    async fn rejects_untrusted_certificates() {
        let (cert, key) = self_signed();
        let e = connect(server(&cert, &key).await, None).await.err().unwrap();
        assert!(matches!(e, Error::Tls(_)), "{e}");
    }
}
