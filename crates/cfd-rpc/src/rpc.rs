//! Cap'n Proto RPC level-1 framing plus the Cloudflare tunnel schemas.
//!
//! Wire layouts mirror `rpc.capnp`, `tunnelrpc.capnp` and
//! `quic_metadata_protocol.capnp` from the official repository.

use crate::capnp::{self, Builder, Message, StructPtr, StructR};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub const REGISTRATION_SERVER_ID: u64 = 0xf71695ec7fe85497;
pub const CONFIGURATION_MANAGER_ID: u64 = 0xb48edfbdaa25db04;
pub const SESSION_MANAGER_ID: u64 = 0x839445a59fb01686;

// Message union discriminants (rpc.capnp `Message`).
const M_UNIMPLEMENTED: u16 = 0;
const M_CALL: u16 = 2;
const M_RETURN: u16 = 3;
const M_FINISH: u16 = 4;
const M_RELEASE: u16 = 6;
const M_BOOTSTRAP: u16 = 8;

// ------------------------------------------------------------ data types

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAuth {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    pub client_id: [u8; 16],
    pub features: Vec<String>,
    pub version: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionOptions {
    pub client: ClientInfo,
    pub origin_local_ip: Vec<u8>,
    pub replace_existing: bool,
    pub compression_quality: u8,
    pub num_previous_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDetails {
    pub uuid: Vec<u8>,
    pub location_name: String,
    pub tunnel_is_remotely_managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionError {
    pub cause: String,
    pub retry_after_ns: i64,
    pub should_retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionResponse {
    Details(ConnectionDetails),
    Error(ConnectionError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterConnectionParams {
    pub auth: TunnelAuth,
    pub tunnel_id: Vec<u8>,
    pub conn_index: u8,
    pub options: ConnectionOptions,
}

#[derive(Debug)]
pub enum RpcError {
    Io(io::Error),
    Exception(String),
    Protocol(String),
    Timeout,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Io(e) => write!(f, "io: {e}"),
            RpcError::Exception(e) => write!(f, "rpc exception: {e}"),
            RpcError::Protocol(e) => write!(f, "protocol: {e}"),
            RpcError::Timeout => write!(f, "timeout"),
        }
    }
}

impl std::error::Error for RpcError {}

impl From<io::Error> for RpcError {
    fn from(e: io::Error) -> Self {
        RpcError::Io(e)
    }
}

// -------------------------------------------------------- low level frames

fn msg(disc: u16, dw: u16, pw: u16) -> (Builder, StructPtr, StructPtr) {
    let mut b = Builder::new();
    let root = b.init_root(1, 1);
    b.set_u16(root, 0, disc);
    let body = b.init_struct(root, 0, dw, pw);
    (b, root, body)
}

pub fn bootstrap_message(question_id: u32) -> io::Result<Vec<u8>> {
    let (mut b, _, body) = msg(M_BOOTSTRAP, 1, 1);
    b.set_u32(body, 0, question_id);
    b.try_into_bytes()
}

/// Target of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Imported(u32),
    PromisedAnswer(u32),
}

/// Build a `Call`. `fill` populates the params struct whose size is `(pdw, ppw)`.
pub fn call_message(
    question_id: u32,
    target: Target,
    interface_id: u64,
    method_id: u16,
    pdw: u16,
    ppw: u16,
    fill: impl FnOnce(&mut Builder, StructPtr),
) -> io::Result<Vec<u8>> {
    let (mut b, _, call) = msg(M_CALL, 3, 3);
    b.set_u32(call, 0, question_id);
    b.set_u16(call, 4, method_id);
    b.set_u64(call, 8, interface_id);
    // sendResultsTo = caller (0) at u16 index 3 -> already zero.
    let t = b.init_struct(call, 0, 1, 1);
    match target {
        Target::Imported(id) => {
            b.set_u32(t, 0, id);
            b.set_u16(t, 4, 0);
        }
        Target::PromisedAnswer(q) => {
            b.set_u16(t, 4, 1);
            let pa = b.init_struct(t, 0, 1, 1);
            b.set_u32(pa, 0, q);
        }
    }
    let payload = b.init_struct(call, 1, 0, 2);
    let params = b.init_struct(payload, 0, pdw, ppw);
    fill(&mut b, params);
    b.try_into_bytes()
}

pub fn finish_message(question_id: u32) -> io::Result<Vec<u8>> {
    let (mut b, _, f) = msg(M_FINISH, 1, 0);
    b.set_u32(f, 0, question_id);
    // releaseResultCaps defaults to true (bit 32 stored inverted) -> leave 0.
    b.try_into_bytes()
}

pub fn release_message(id: u32, count: u32) -> io::Result<Vec<u8>> {
    let (mut b, _, r) = msg(M_RELEASE, 1, 0);
    b.set_u32(r, 0, id);
    b.set_u32(r, 4, count);
    b.try_into_bytes()
}

/// Return with results payload whose content is a struct `(dw, pw)`.
pub fn return_results(answer_id: u32, rdw: u16, rpw: u16, fill: impl FnOnce(&mut Builder, StructPtr)) -> io::Result<Vec<u8>> {
    let (mut b, _, ret) = msg(M_RETURN, 2, 1);
    b.set_u32(ret, 0, answer_id);
    // releaseParamCaps default true -> 0; union discriminant results = 0.
    let payload = b.init_struct(ret, 0, 0, 2);
    let content = b.init_struct(payload, 0, rdw, rpw);
    fill(&mut b, content);
    b.try_into_bytes()
}

/// Return for a Bootstrap: results content is capability index 0 hosted as export `export_id`.
pub fn return_bootstrap(answer_id: u32, export_id: u32) -> io::Result<Vec<u8>> {
    let (mut b, _, ret) = msg(M_RETURN, 2, 1);
    b.set_u32(ret, 0, answer_id);
    let payload = b.init_struct(ret, 0, 0, 2);
    b.set_cap(payload, 0, 0);
    let table = b.init_struct_list(payload, 1, 1, 1, 1);
    let d = table.elem(0);
    b.set_u16(d, 0, 1); // senderHosted
    b.set_u32(d, 4, export_id);
    b.try_into_bytes()
}

pub fn return_exception(answer_id: u32, reason: &str) -> io::Result<Vec<u8>> {
    let (mut b, _, ret) = msg(M_RETURN, 2, 1);
    b.set_u32(ret, 0, answer_id);
    b.set_u16(ret, 6, 1); // exception
    let ex = b.init_struct(ret, 0, 1, 1);
    b.set_text(ex, 0, reason);
    b.set_u16(ex, 4, 0); // type failed
    b.try_into_bytes()
}

/// Parsed RPC message envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rpc {
    Bootstrap { question_id: u32 },
    Call { question_id: u32, target: Target, interface_id: u64, method_id: u16 },
    Return { answer_id: u32, body: ReturnBody },
    Finish { question_id: u32 },
    Release { id: u32 },
    Unimplemented,
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnBody {
    Results,
    Exception(String),
    Other(u16),
}

pub fn parse(m: &Message) -> io::Result<Rpc> {
    let root = m.root()?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty rpc message"))?;
    let disc = root.u16(0);
    let body = root.struct_ptr(0)?;
    Ok(match (disc, body) {
        (M_BOOTSTRAP, Some(b)) => Rpc::Bootstrap { question_id: b.u32(0) },
        (M_CALL, Some(c)) => {
            let target = match c.struct_ptr(0)? {
                Some(t) if t.u16(4) == 1 => {
                    let q = t.struct_ptr(0)?.map(|p| p.u32(0)).unwrap_or(0);
                    Target::PromisedAnswer(q)
                }
                Some(t) => Target::Imported(t.u32(0)),
                None => Target::Imported(0),
            };
            Rpc::Call { question_id: c.u32(0), target, interface_id: c.u64(8), method_id: c.u16(4) }
        }
        (M_RETURN, Some(r)) => {
            let kind = r.u16(6);
            let body = match kind {
                0 => ReturnBody::Results,
                1 => {
                    let reason = r.struct_ptr(0)?.map(|e| e.text(0)).transpose()?.unwrap_or_default();
                    ReturnBody::Exception(reason)
                }
                k => ReturnBody::Other(k),
            };
            Rpc::Return { answer_id: r.u32(0), body }
        }
        (M_FINISH, Some(f)) => Rpc::Finish { question_id: f.u32(0) },
        (M_RELEASE, Some(r)) => Rpc::Release { id: r.u32(0) },
        (M_UNIMPLEMENTED, _) => Rpc::Unimplemented,
        (d, _) => Rpc::Other(d),
    })
}

/// Params struct of a `Call` message.
pub fn call_params(m: &Message) -> io::Result<Option<StructR<'_>>> {
    let Some(root) = m.root()? else { return Ok(None) };
    let Some(call) = root.struct_ptr(0)? else { return Ok(None) };
    let Some(payload) = call.struct_ptr(1)? else { return Ok(None) };
    payload.struct_ptr(0)
}

/// Results content struct of a `Return` message.
pub fn return_content(m: &Message) -> io::Result<Option<StructR<'_>>> {
    let Some(root) = m.root()? else { return Ok(None) };
    let Some(ret) = root.struct_ptr(0)? else { return Ok(None) };
    let Some(payload) = ret.struct_ptr(0)? else { return Ok(None) };
    payload.struct_ptr(0)
}

// ------------------------------------------------- tunnelrpc (de)serialisation

pub fn encode_register_connection(question_id: u32, p: &RegisterConnectionParams) -> io::Result<Vec<u8>> {
    call_message(question_id, Target::PromisedAnswer(0), REGISTRATION_SERVER_ID, 0, 1, 3, |b, params| {
        // RegistrationServer.registerConnection @0 (auth, tunnelId, connIndex, options)
        b.set_u8(params, 0, p.conn_index);
        let auth = b.init_struct(params, 0, 0, 2);
        b.set_text(auth, 0, &p.auth.account_tag);
        b.set_data(auth, 1, &p.auth.tunnel_secret);
        b.set_data(params, 1, &p.tunnel_id);
        let opts = b.init_struct(params, 2, 1, 2);
        // ConnectionOptions: replaceExisting bit0, compressionQuality u8 @1, numPreviousAttempts u8 @2
        b.set_bit(opts, 0, p.options.replace_existing);
        b.set_u8(opts, 1, p.options.compression_quality);
        b.set_u8(opts, 2, p.options.num_previous_attempts);
        let client = b.init_struct(opts, 0, 0, 4);
        b.set_data(client, 0, &p.options.client.client_id);
        b.set_text_list(client, 1, &p.options.client.features);
        b.set_text(client, 2, &p.options.client.version);
        b.set_text(client, 3, &p.options.client.arch);
        b.set_data(opts, 1, &p.options.origin_local_ip);
    })
}

pub fn decode_register_connection(m: &Message) -> io::Result<RegisterConnectionParams> {
    let bad = |s: &str| io::Error::new(io::ErrorKind::InvalidData, s.to_string());
    let p = call_params(m)?.ok_or_else(|| bad("missing params"))?;
    let auth = p.struct_ptr(0)?.ok_or_else(|| bad("missing auth"))?;
    let opts = p.struct_ptr(2)?.ok_or_else(|| bad("missing options"))?;
    let client = opts.struct_ptr(0)?.ok_or_else(|| bad("missing client"))?;
    let mut cid = [0u8; 16];
    let c = client.data(0)?;
    if c.len() != 16 {
        return Err(bad("client_id must be 16 bytes"));
    }
    cid.copy_from_slice(c);
    Ok(RegisterConnectionParams {
        auth: TunnelAuth { account_tag: auth.text(0)?, tunnel_secret: auth.data(1)?.to_vec() },
        tunnel_id: p.data(1)?.to_vec(),
        conn_index: p.u8(0),
        options: ConnectionOptions {
            client: ClientInfo {
                client_id: cid,
                features: client.text_list(1)?,
                version: client.text(2)?,
                arch: client.text(3)?,
            },
            origin_local_ip: opts.data(1)?.to_vec(),
            replace_existing: opts.bit(0),
            compression_quality: opts.u8(1),
            num_previous_attempts: opts.u8(2),
        },
    })
}

/// Build the `Return` for registerConnection (used by mock edges and tests).
pub fn encode_connection_response(answer_id: u32, r: &ConnectionResponse) -> io::Result<Vec<u8>> {
    // results: struct { result :ConnectionResponse } ; ConnectionResponse { union { error @0, connectionDetails @1 } }
    return_results(answer_id, 0, 1, |b, res| {
        let cr = b.init_struct(res, 0, 1, 1);
        match r {
            ConnectionResponse::Error(e) => {
                b.set_u16(cr, 0, 0);
                let ce = b.init_struct(cr, 0, 2, 1);
                b.set_u64(ce, 0, e.retry_after_ns as u64);
                b.set_bit(ce, 64, e.should_retry);
                b.set_text(ce, 0, &e.cause);
            }
            ConnectionResponse::Details(d) => {
                b.set_u16(cr, 0, 1);
                let cd = b.init_struct(cr, 0, 1, 2);
                b.set_bit(cd, 0, d.tunnel_is_remotely_managed);
                b.set_data(cd, 0, &d.uuid);
                b.set_text(cd, 1, &d.location_name);
            }
        }
    })
}

pub fn decode_connection_response(m: &Message) -> io::Result<ConnectionResponse> {
    let bad = |s: &str| io::Error::new(io::ErrorKind::InvalidData, s.to_string());
    let res = return_content(m)?.ok_or_else(|| bad("missing results"))?;
    let cr = res.struct_ptr(0)?.ok_or_else(|| bad("missing ConnectionResponse"))?;
    let inner = cr.struct_ptr(0)?;
    match cr.u16(0) {
        0 => {
            let e = inner.ok_or_else(|| bad("missing error"))?;
            Ok(ConnectionResponse::Error(ConnectionError {
                cause: e.text(0)?,
                retry_after_ns: e.i64(0),
                should_retry: e.bit(64),
            }))
        }
        1 => {
            let d = inner.ok_or_else(|| bad("missing details"))?;
            Ok(ConnectionResponse::Details(ConnectionDetails {
                uuid: d.data(0)?.to_vec(),
                location_name: d.text(1)?,
                tunnel_is_remotely_managed: d.bit(0),
            }))
        }
        n => Err(bad(&format!("unknown ConnectionResponse union discriminant {n}"))),
    }
}

pub fn encode_update_local_configuration(question_id: u32, config: &[u8]) -> io::Result<Vec<u8>> {
    call_message(question_id, Target::PromisedAnswer(0), REGISTRATION_SERVER_ID, 2, 0, 1, |b, p| {
        b.set_data(p, 0, config);
    })
}

pub fn encode_unregister_connection(question_id: u32) -> io::Result<Vec<u8>> {
    call_message(question_id, Target::PromisedAnswer(0), REGISTRATION_SERVER_ID, 1, 0, 0, |_, _| {})
}

/// Edge → client: ConfigurationManager.updateConfiguration(version, config)
pub fn encode_update_configuration(question_id: u32, version: i32, config: &[u8]) -> io::Result<Vec<u8>> {
    call_message(question_id, Target::Imported(0), CONFIGURATION_MANAGER_ID, 0, 1, 1, |b, p| {
        b.set_u32(p, 0, version as u32);
        b.set_data(p, 0, config);
    })
}

pub fn decode_update_configuration(m: &Message) -> io::Result<(i32, Vec<u8>)> {
    let p = call_params(m)?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing params"))?;
    Ok((p.u32(0) as i32, p.data(0)?.to_vec()))
}

pub fn encode_update_configuration_response(answer_id: u32, version: i32, err: &str) -> io::Result<Vec<u8>> {
    return_results(answer_id, 0, 1, |b, res| {
        let r = b.init_struct(res, 0, 1, 1);
        b.set_u32(r, 0, version as u32);
        if !err.is_empty() {
            b.set_text(r, 0, err);
        }
    })
}

pub fn decode_update_configuration_response(m: &Message) -> io::Result<(i32, String)> {
    let res = return_content(m)?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing results"))?;
    let r = res.struct_ptr(0)?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing response"))?;
    Ok((r.u32(0) as i32, r.text(0)?))
}

// ----------------------------------------------------------- registration client

/// RPC client for `RegistrationServer` over an arbitrary byte stream.
pub struct RegistrationClient<R, W> {
    r: R,
    w: W,
    next_q: u32,
    bootstrapped: bool,
    poisoned: bool,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> RegistrationClient<R, W> {
    pub fn new(r: R, w: W) -> Self {
        RegistrationClient { r, w, next_q: 1, bootstrapped: false, poisoned: false }
    }

    pub fn into_parts(self) -> (R, W) {
        (self.r, self.w)
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "RPC stream poisoned by earlier write failure"));
        }
        if bytes.is_empty() {
            self.poisoned = true;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "refusing to send empty RPC frame (builder overflow)"));
        }
        let fut = async {
            self.w.write_all(bytes).await?;
            self.w.flush().await
        };
        let r = tokio::time::timeout(std::time::Duration::from_secs(30), fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "RPC write timeout"))
            .and_then(|x| x);
        if r.is_err() {
            // A partial frame may have been written; never reuse this stream.
            self.poisoned = true;
        }
        r
    }

    async fn ensure_bootstrap(&mut self) -> io::Result<()> {
        if !self.bootstrapped {
            // question 0 is the bootstrap; it is intentionally never finished so
            // that pipelined calls on it stay valid for the connection lifetime.
            // send() poisons the stream on failure, so no reuse after error.
            if let Err(e) = self.send(&bootstrap_message(0)?).await {
                self.poisoned = true;
                return Err(e);
            }
            self.bootstrapped = true;
        }
        Ok(())
    }

    async fn await_return(&mut self, qid: u32) -> Result<Message, RpcError> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let read = tokio::time::timeout_at(deadline, capnp::read_message(&mut self.r))
                .await
                .map_err(|_| RpcError::Timeout)?;
            let Some(m) = read? else {
                return Err(RpcError::Io(io::ErrorKind::UnexpectedEof.into()));
            };
            match parse(&m)? {
                Rpc::Return { answer_id, body } if answer_id == qid => match body {
                    ReturnBody::Results => return Ok(m),
                    ReturnBody::Exception(e) => return Err(RpcError::Exception(e)),
                    ReturnBody::Other(k) => return Err(RpcError::Protocol(format!("return kind {k}"))),
                },
                // Bootstrap answer (q0) or stale answers: ignore.
                Rpc::Return { .. } | Rpc::Finish { .. } | Rpc::Release { .. } => {}
                Rpc::Bootstrap { question_id } => {
                    let b = return_exception(question_id, "client does not export a bootstrap interface")?;
                    self.send(&b).await?;
                }
                Rpc::Call { question_id, .. } => {
                    let b = return_exception(question_id, "method not implemented")?;
                    self.send(&b).await?;
                }
                Rpc::Unimplemented | Rpc::Other(_) => {}
            }
        }
    }

    async fn roundtrip(&mut self, qid: u32, bytes: Vec<u8>) -> Result<Message, RpcError> {
        self.ensure_bootstrap().await?;
        self.send(&bytes).await?;
        let r = self.await_return(qid).await;
        if r.is_err() {
            // Stream may be desynced (late/partial frame); never reuse it,
            // and do not attempt a finish frame on a poisoned stream.
            self.poisoned = true;
            return r;
        }
        // Best effort finish of the completed question.
        if let Ok(f) = finish_message(qid) { let _ = self.send(&f).await; }
        r
    }

    /// Wait until the peer closes the stream (answering stray calls) or `shutdown` flips to true.
    /// Returns `true` if shutdown was requested, `false` if the stream ended.
    pub async fn idle_until(&mut self, shutdown: &mut tokio::sync::watch::Receiver<bool>) -> Result<bool, RpcError> {
        use tokio::io::AsyncReadExt;
        loop {
            if *shutdown.borrow() {
                return Ok(true);
            }
            let mut b = [0u8; 1];
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return Ok(true); }
                }
                n = self.r.read(&mut b) => {
                    if n? == 0 { return Ok(false); }
                    let m = capnp::read_message_after(&mut self.r, b[0]).await?;
                    match parse(&m)? {
                        Rpc::Bootstrap { question_id } | Rpc::Call { question_id, .. } => {
                            let reply = return_exception(question_id, "method not implemented")?;
                            self.send(&reply).await?;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn qid(&mut self) -> u32 {
        let q = self.next_q;
        // Skip 0 (bootstrap) on wrap; never reuse an in-flight id in practice
        // because roundtrips are serialised on this client.
        self.next_q = self.next_q.checked_add(1).unwrap_or(1);
        q
    }

    pub async fn register_connection(&mut self, p: &RegisterConnectionParams) -> Result<ConnectionResponse, RpcError> {
        let q = self.qid();
        let m = self.roundtrip(q, encode_register_connection(q, p)?).await?;
        Ok(decode_connection_response(&m)?)
    }

    pub async fn update_local_configuration(&mut self, config: &[u8]) -> Result<(), RpcError> {
        if config.len() > 8 * 1024 * 1024 {
            return Err(RpcError::Protocol("local configuration too large".into()));
        }
        let q = self.qid();
        self.roundtrip(q, encode_update_local_configuration(q, config)?).await?;
        Ok(())
    }

    pub async fn unregister_connection(&mut self) -> Result<(), RpcError> {
        let q = self.qid();
        self.roundtrip(q, encode_unregister_connection(q)?).await?;
        Ok(())
    }
}

// ----------------------------------------------------------- CloudflaredServer

/// Outcome of applying a remote configuration.
pub struct ConfigApplied {
    pub version: i32,
    pub err: String,
}

/// Serve the `CloudflaredServer` interface (edge → client) on a stream until EOF.
///
/// `on_update` is invoked for `updateConfiguration`; session-manager methods
/// are answered with an "unimplemented" exception (UDP/ICMP routing is out of scope).
pub async fn serve_cloudflared<R, W, F>(r: &mut R, w: &mut W, mut on_update: F) -> Result<(), RpcError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(i32, &[u8]) -> ConfigApplied,
{
    loop {
        let Some(m) = capnp::read_message(r).await? else { return Ok(()) };
        let reply = match parse(&m)? {
            Rpc::Bootstrap { question_id } => Some(return_bootstrap(question_id, 0)),
            Rpc::Call { question_id, interface_id, method_id, .. } => {
                if interface_id == CONFIGURATION_MANAGER_ID && method_id == 0 {
                    match decode_update_configuration(&m) {
                        Ok((version, cfg)) => {
                            let applied = on_update(version, &cfg);
                            Some(encode_update_configuration_response(question_id, applied.version, &applied.err))
                        }
                        Err(e) => Some(return_exception(question_id, &format!("bad params: {e}"))),
                    }
                } else {
                    Some(return_exception(question_id, "method not implemented"))
                }
            }
            _ => None,
        };
        match reply {
            Some(Ok(bytes)) => {
                w.write_all(&bytes).await?;
                w.flush().await?;
            }
            // Encoding failure is explicit, never a silently dropped reply.
            Some(Err(e)) => return Err(RpcError::Io(e)),
            None => {}
        }
    }
}

/// Same as [`serve_cloudflared`] but with the 5 s idle timeout used for edge-initiated RPC streams.
pub async fn serve_cloudflared_with_timeout<R, W, F>(r: &mut R, w: &mut W, on_update: F, limit: Duration) -> Result<(), RpcError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(i32, &[u8]) -> ConfigApplied,
{
    match tokio::time::timeout(limit, serve_cloudflared(r, w, on_update)).await {
        Ok(r) => r,
        Err(_) => Err(RpcError::Timeout),
    }
}

// ------------------------------------------------------- QUIC metadata protocol

pub const DATA_STREAM_SIGNATURE: [u8; 6] = [0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E];
pub const RPC_STREAM_SIGNATURE: [u8; 6] = [0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65];
pub const PROTOCOL_VERSION: &[u8; 2] = b"01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionType {
    Http,
    WebSocket,
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    pub dest: String,
    pub kind: ConnectionType,
    pub metadata: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectResponse {
    pub error: String,
    pub metadata: Vec<(String, String)>,
}

fn write_metadata(b: &mut Builder, owner: StructPtr, idx: usize, md: &[(String, String)]) {
    let l = b.init_struct_list(owner, idx, md.len(), 0, 2);
    for (i, (k, v)) in md.iter().enumerate() {
        let e = l.elem(i);
        b.set_text(e, 0, k);
        b.set_text(e, 1, v);
    }
}

fn read_metadata(s: StructR<'_>, idx: usize) -> io::Result<Vec<(String, String)>> {
    s.struct_list(idx)?.into_iter().map(|e| Ok((e.text(0)?, e.text(1)?))).collect()
}

pub fn encode_connect_request(r: &ConnectRequest) -> io::Result<Vec<u8>> {
    let mut b = Builder::new();
    let root = b.init_root(1, 2);
    b.set_u16(root, 0, match r.kind {
        ConnectionType::Http => 0,
        ConnectionType::WebSocket => 1,
        ConnectionType::Tcp => 2,
    });
    b.set_text(root, 0, &r.dest);
    write_metadata(&mut b, root, 1, &r.metadata);
    let mut out = Vec::new();
    out.extend_from_slice(&DATA_STREAM_SIGNATURE);
    out.extend_from_slice(PROTOCOL_VERSION);
    out.extend_from_slice(&b.try_into_bytes()?);
    Ok(out)
}

pub fn decode_connect_request(m: &Message) -> io::Result<ConnectRequest> {
    let root = m.root()?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty ConnectRequest"))?;
    let kind = match root.u16(0) {
        0 => ConnectionType::Http,
        1 => ConnectionType::WebSocket,
        2 => ConnectionType::Tcp,
        k => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown connection type {k}"))),
    };
    Ok(ConnectRequest { dest: root.text(0)?, kind, metadata: read_metadata(root, 1)? })
}

pub fn encode_connect_response(r: &ConnectResponse) -> io::Result<Vec<u8>> {
    let mut b = Builder::new();
    let root = b.init_root(0, 2);
    if !r.error.is_empty() {
        b.set_text(root, 0, &r.error);
    }
    write_metadata(&mut b, root, 1, &r.metadata);
    let mut out = Vec::new();
    out.extend_from_slice(&DATA_STREAM_SIGNATURE);
    out.extend_from_slice(PROTOCOL_VERSION);
    out.extend_from_slice(&b.try_into_bytes()?);
    Ok(out)
}

pub fn decode_connect_response(m: &Message) -> io::Result<ConnectResponse> {
    let root = m.root()?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty ConnectResponse"))?;
    Ok(ConnectResponse { error: root.text(0)?, metadata: read_metadata(root, 1)? })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params() -> RegisterConnectionParams {
        RegisterConnectionParams {
            auth: TunnelAuth { account_tag: "acct".into(), tunnel_secret: vec![7u8; 32] },
            tunnel_id: (0u8..16).collect(),
            conn_index: 3,
            options: ConnectionOptions {
                client: ClientInfo {
                    client_id: [9u8; 16],
                    features: vec!["support_datagram_v3_2".into()],
                    version: "0.1.0".into(),
                    arch: "linux_amd64".into(),
                },
                origin_local_ip: vec![127, 0, 0, 1],
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 2,
            },
        }
    }

    #[test]
    fn register_connection_roundtrip() {
        let p = sample_params();
        let bytes = encode_register_connection(1, &p).unwrap();
        let m = Message::from_bytes(&bytes).unwrap();
        match parse(&m).unwrap() {
            Rpc::Call { question_id, target, interface_id, method_id } => {
                assert_eq!(question_id, 1);
                assert_eq!(target, Target::PromisedAnswer(0));
                assert_eq!(interface_id, REGISTRATION_SERVER_ID);
                assert_eq!(method_id, 0);
            }
            o => panic!("unexpected {o:?}"),
        }
        assert_eq!(decode_register_connection(&m).unwrap(), p);
    }

    #[test]
    fn connection_response_roundtrip() {
        for r in [
            ConnectionResponse::Details(ConnectionDetails {
                uuid: vec![1; 16],
                location_name: "SYD".into(),
                tunnel_is_remotely_managed: true,
            }),
            ConnectionResponse::Error(ConnectionError { cause: "EDUPCONN".into(), retry_after_ns: 5_000_000_000, should_retry: true }),
        ] {
            let m = Message::from_bytes(&encode_connection_response(1, &r).unwrap()).unwrap();
            assert_eq!(decode_connection_response(&m).unwrap(), r);
        }
    }

    #[test]
    fn connect_request_response_roundtrip() {
        let req = ConnectRequest {
            dest: "http://localhost:8080/x?y=1".into(),
            kind: ConnectionType::WebSocket,
            metadata: vec![("HttpMethod".into(), "GET".into()), ("HttpHeader:Accept".into(), "*/*".into())],
        };
        let b = encode_connect_request(&req).unwrap();
        assert_eq!(&b[..6], &DATA_STREAM_SIGNATURE);
        assert_eq!(&b[6..8], b"01");
        let m = Message::from_bytes(&b[8..]).unwrap();
        assert_eq!(decode_connect_request(&m).unwrap(), req);
        let resp = ConnectResponse { error: String::new(), metadata: vec![("HttpStatus".into(), "200".into())] };
        let b = encode_connect_response(&resp).unwrap();
        let m = Message::from_bytes(&b[8..]).unwrap();
        assert_eq!(decode_connect_response(&m).unwrap(), resp);
    }

    #[test]
    fn update_configuration_roundtrip() {
        let m = Message::from_bytes(&encode_update_configuration(5, 42, b"{\"a\":1}").unwrap()).unwrap();
        assert_eq!(decode_update_configuration(&m).unwrap(), (42, b"{\"a\":1}".to_vec()));
        let m = Message::from_bytes(&encode_update_configuration_response(5, 42, "oops").unwrap()).unwrap();
        assert_eq!(decode_update_configuration_response(&m).unwrap(), (42, "oops".to_string()));
    }

    #[test]
    fn golden_bootstrap_bytes() {
        // Message{bootstrap{questionId=0}}: 1 segment of 4 words.
        let b = bootstrap_message(0).unwrap();
        assert_eq!(&b[..8], &[0, 0, 0, 0, 5, 0, 0, 0]);
        let m = Message::from_bytes(&b).unwrap();
        assert_eq!(parse(&m).unwrap(), Rpc::Bootstrap { question_id: 0 });
    }

    #[tokio::test]
    async fn client_against_in_memory_server() {
        let (c, s) = tokio::io::duplex(65536);
        let (cr, cw) = tokio::io::split(c);
        let (mut sr, mut sw) = tokio::io::split(s);
        let server = tokio::spawn(async move {
            let mut seen = vec![];
            while let Some(m) = capnp::read_message(&mut sr).await.unwrap() {
                match parse(&m).unwrap() {
                    Rpc::Bootstrap { question_id } => seen.push(format!("bootstrap{question_id}")),
                    Rpc::Call { question_id, interface_id, method_id, .. } => {
                        assert_eq!(interface_id, REGISTRATION_SERVER_ID);
                        seen.push(format!("call{method_id}"));
                        let reply = match method_id {
                            0 => encode_connection_response(
                                question_id,
                                &ConnectionResponse::Details(ConnectionDetails {
                                    uuid: vec![2; 16],
                                    location_name: "LAX".into(),
                                    tunnel_is_remotely_managed: false,
                                }),
                            ),
                            _ => return_results(question_id, 0, 0, |_, _| {}),
                        };
                        sw.write_all(&reply.unwrap()).await.unwrap();
                    }
                    Rpc::Finish { .. } => seen.push("finish".into()),
                    _ => {}
                }
            }
            seen
        });
        let mut client = RegistrationClient::new(cr, cw);
        let resp = client.register_connection(&sample_params()).await.unwrap();
        assert!(matches!(resp, ConnectionResponse::Details(d) if d.location_name == "LAX"));
        client.update_local_configuration(b"{}").await.unwrap();
        client.unregister_connection().await.unwrap();
        drop(client);
        let seen = server.await.unwrap();
        assert_eq!(seen[0], "bootstrap0");
        assert_eq!(seen.iter().filter(|s| s.starts_with("call")).count(), 3);
    }
}
