//! HTTP/2 transport: dial TLS to the edge and act as the HTTP/2 *server* on that connection.

use crate::ctrl::{ConnCtx, ConnError, H2Reader, H2Writer, H2_SNI, pump, run_control};
use crate::tlscfg;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use bytes::Bytes;
use cfd_ingress::http1::{BodyMode, BoxRead, BoxWrite};
use cfd_ingress::proxy::{Outcome, ProxyRequest, ReqKind, Router, dial_tcp};
use cfd_ingress::ws;
use http::{HeaderMap, Request, Response};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub const UPGRADE_HEADER: &str = "cf-cloudflared-proxy-connection-upgrade";
pub const TCP_SRC_HEADER: &str = "cf-cloudflared-proxy-src";
pub const RESP_USER_HEADERS: &str = "cf-cloudflared-response-headers";
pub const RESP_META_HEADER: &str = "cf-cloudflared-response-meta";
pub const REQ_USER_HEADERS: &str = "cf-cloudflared-request-headers";
pub const META_ORIGIN: &str = r#"{"src":"origin"}"#;
pub const META_CLOUDFLARED: &str = r#"{"src":"cloudflared"}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    UpdateConfig,
    WebSocket,
    Tcp,
    Control,
    Http,
}

/// Stream classification, evaluated in the order used by the official client.
pub fn classify(h: &HeaderMap) -> StreamType {
    let upgrade = h.get(UPGRADE_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    if upgrade == "update-configuration" {
        return StreamType::UpdateConfig;
    }
    if upgrade.eq_ignore_ascii_case("websocket") {
        return StreamType::WebSocket;
    }
    if h.get(TCP_SRC_HEADER).is_some_and(|v| !v.is_empty()) {
        return StreamType::Tcp;
    }
    if upgrade == "control-stream" {
        return StreamType::Control;
    }
    StreamType::Http
}

/// `Name` → `Name` with Go-style canonical capitalisation (`content-type` → `Content-Type`).
pub fn canonical_name(n: &str) -> String {
    let mut out = String::with_capacity(n.len());
    let mut up = true;
    for c in n.chars() {
        out.push(if up { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() });
        up = c == '-';
    }
    out
}

fn is_control_response_header(lname: &str) -> bool {
    lname.starts_with(':') || lname.starts_with("cf-int-") || lname.starts_with("cf-cloudflared-") || lname.starts_with("cf-proxy-")
}

fn is_ws_client_header(lname: &str) -> bool {
    matches!(lname, "sec-websocket-accept" | "connection" | "upgrade")
}

/// `base64raw(name):base64raw(value)` pairs joined with `;`.
pub fn serialize_headers(headers: &[(String, Vec<u8>)]) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(&B64.encode(k.as_bytes()));
        out.push(':');
        out.push_str(&B64.encode(v));
    }
    out
}

pub fn deserialize_headers(s: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for pair in s.split(';').filter(|p| !p.is_empty()) {
        let (n, v) = pair.split_once(':').ok_or("Unable to deserialize headers")?;
        let n = B64.decode(n).map_err(|_| "Unable to deserialize headers")?;
        let v = B64.decode(v).map_err(|_| "Unable to deserialize headers")?;
        out.push((String::from_utf8_lossy(&n).into_owned(), v));
    }
    Ok(out)
}

/// Build the HTTP/2 response head for an origin response.
pub fn origin_response(status: u16, headers: &[(String, Vec<u8>)]) -> Response<()> {
    let mut user: Vec<(String, Vec<u8>)> = Vec::new();
    let mut native: Vec<(String, Vec<u8>)> = Vec::new();
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if lk == "content-length" {
            native.push((canonical_name(k), v.clone()));
        }
        if !is_control_response_header(&lk) || is_ws_client_header(&lk) {
            user.push((canonical_name(k), v.clone()));
        }
    }
    let status = match status {
        101 => http::StatusCode::OK,
        code => http::StatusCode::from_u16(code).unwrap_or(http::StatusCode::BAD_GATEWAY),
    };
    let mut b = Response::builder().status(status);
    for (k, v) in native {
        if let Ok(v) = http::HeaderValue::from_bytes(&v) {
            b = b.header(k, v);
        }
    }
    b = b.header(RESP_USER_HEADERS, serialize_headers(&user));
    b = b.header(RESP_META_HEADER, META_ORIGIN);
    b.body(()).unwrap_or_else(|_| cloudflared_error_response())
}

pub fn cloudflared_error_response() -> Response<()> {
    Response::builder().status(502).header(RESP_META_HEADER, META_CLOUDFLARED).body(()).expect("valid response")
}

async fn send_all(ss: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        ss.reserve_capacity(data.len());
        let n = std::future::poll_fn(|cx| ss.poll_capacity(cx))
            .await
            .ok_or_else(|| h2::Error::from(h2::Reason::CANCEL))??;
        let n = n.min(data.len());
        if n == 0 {
            continue;
        }
        ss.send_data(data.split_to(n), false)?;
    }
    Ok(())
}

pub async fn serve(addr: SocketAddr, ctx: ConnCtx) -> Result<(), ConnError> {
    let ctx = Arc::new(ctx);
    let mut sd = ctx.shutdown.clone();
    let v6 = addr.is_ipv6();
    let ip_str = addr.ip().to_string();
    let tcp = tokio::select! {
        biased;
        _ = sd.wait_for(|v| *v) => return Ok(()),
        r = dial_tcp(&ip_str, addr.port(), Duration::from_secs(15), Duration::from_secs(15)) => {
            r.map_err(|e| ConnError::Dial { msg: e.to_string(), ipv6: v6 })?
        }
    };
    let local_ip = tcp.local_addr().ok().map(|a| a.ip());
    let roots = tlscfg::edge_roots(ctx.tls_roots_pem.as_deref()).map_err(|e| ConnError::Dial { msg: e, ipv6: v6 })?;
    let connector = tokio_rustls::TlsConnector::from(tlscfg::h2_tls_config(roots));
    let name = rustls::pki_types::ServerName::try_from(H2_SNI).expect("static sni");
    let tls = tokio::select! {
        biased;
        _ = sd.wait_for(|v| *v) => return Ok(()),
        r = tokio::time::timeout(Duration::from_secs(15), connector.connect(name, tcp)) => {
            r.map_err(|_| ConnError::Dial { msg: "tls handshake timeout".into(), ipv6: v6 })?
                .map_err(|e| ConnError::Dial { msg: format!("tls handshake: {e}"), ipv6: v6 })?
        }
    };

    let mut conn = tokio::select! {
        biased;
        _ = sd.wait_for(|v| *v) => return Ok(()),
        r = tokio::time::timeout(
            Duration::from_secs(15),
            h2::server::Builder::new()
                .max_concurrent_streams(u32::MAX)
                .initial_window_size(1 << 20)
                .initial_connection_window_size(4 << 20)
                .handshake::<_, Bytes>(tls),
        ) => {
            r.map_err(|_| ConnError::Closed("h2 handshake timeout".into()))?
                .map_err(|e| ConnError::Closed(format!("h2 handshake: {e}")))?
        }
    };

    let (ctl_tx, mut ctl_rx) = mpsc::channel::<Result<(), ConnError>>(1);
    let mut control_started = false;

    loop {
        tokio::select! {
            biased;
            _ = async { let _ = sd.wait_for(|v| *v).await; }, if !control_started => {
                conn.graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_millis(100), async { while conn.accept().await.is_some() {} }).await;
                return Ok(());
            }
            res = ctl_rx.recv() => {
                match res {
                    Some(Ok(())) => {
                        conn.graceful_shutdown();
                        let drain = ctx.inflight.drain(ctx.shared.grace);
                        let pump_conn = async { while conn.accept().await.is_some() {} };
                        tokio::select! { _ = drain => {}, _ = pump_conn => {} }
                        // give pending frames (GOAWAY, final DATA) a moment to flush
                        let _ = tokio::time::timeout(Duration::from_millis(100), async { while conn.accept().await.is_some() {} }).await;
                        return Ok(());
                    }
                    Some(Err(e)) => return Err(e),
                    None => return Err(ConnError::Closed("control task vanished".into())),
                }
            }
            next = conn.accept() => {
                match next {
                    None => return Err(ConnError::Closed("edge closed the HTTP/2 connection".into())),
                    Some(Err(e)) => return Err(ConnError::Closed(format!("h2: {e}"))),
                    Some(Ok((req, respond))) => {
                        let kind = classify(req.headers());
                        if kind == StreamType::Control {
                            if control_started {
                                let mut respond = respond;
                                let _ = respond.send_response(Response::builder().status(400).body(()).unwrap(), true);
                                continue;
                            }
                            control_started = true;
                            let ctx2 = ctx.clone();
                            let tx = ctl_tx.clone();
                            tokio::spawn(async move {
                                let r = handle_control(req, respond, &ctx2, local_ip).await;
                                let _ = tx.send(r).await;
                            });
                        } else {
                            let router = ctx.shared.router.clone();
                            let guard = ctx.inflight.enter();
                            tokio::spawn(async move {
                                let _g = guard;
                                handle_request(kind, req, respond, router).await;
                            });
                        }
                    }
                }
            }
        }
    }
}

async fn handle_control(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    ctx: &ConnCtx,
    local_ip: Option<std::net::IpAddr>,
) -> Result<(), ConnError> {
    let resp = Response::builder().status(200).header(RESP_META_HEADER, META_ORIGIN).body(()).unwrap();
    let ss = respond.send_response(resp, false).map_err(|e| ConnError::Closed(format!("control response: {e}")))?;
    run_control(H2Reader::new(req.into_body()), H2Writer::new(ss), ctx, local_ip).await
}

/// Counts body bytes and errors if they disagree with the declared
/// Content-Length (H2 DATA length vs header mismatch is malformed).
struct DeclaredLengthReader {
    inner: BoxRead,
    declared: u64,
    seen: u64,
    done: bool,
}

impl tokio::io::AsyncRead for DeclaredLengthReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.done {
            return std::task::Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, out) {
            std::task::Poll::Ready(Ok(())) => {
                let n = (out.filled().len() - before) as u64;
                if n == 0 {
                    self.done = true;
                    if self.seen != self.declared {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "HTTP/2 body shorter than Content-Length",
                        )));
                    }
                } else {
                    self.seen += n;
                    if self.seen > self.declared {
                        out.set_filled(before);
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "HTTP/2 body longer than Content-Length",
                        )));
                    }
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

fn convert_request(req: &Request<h2::RecvStream>, kind: ReqKind) -> Result<(ProxyRequest, Option<u64>), String> {
    let hm = req.headers();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| hm.get("host").and_then(|v| v.to_str().ok()).map(|s| s.to_string()))
        .unwrap_or_default();
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for (k, v) in hm.iter() {
        let n = k.as_str();
        if n == REQ_USER_HEADERS {
            if let Ok(h) = deserialize_headers(&String::from_utf8_lossy(v.as_bytes())) {
                headers.extend(h);
            }
            continue;
        }
        headers.push((canonical_name(n), v.as_bytes().to_vec()));
    }
    if hm.contains_key("transfer-encoding") {
        return Err("Transfer-Encoding not allowed in HTTP/2 request".into());
    }
    let te_vals: Vec<_> = hm.get_all("te").iter().collect();
    if !te_vals.is_empty() {
        if te_vals.len() != 1
            || !te_vals[0].to_str().map(|v| v.trim().eq_ignore_ascii_case("trailers")).unwrap_or(false)
        {
            return Err("invalid TE in HTTP/2 request".into());
        }
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("te"));
    }
    if kind != ReqKind::Http {
        // Validate framing, then strip it: no body is forwarded for
        // WebSocket/TCP, so Content-Length must never leak to the origin.
        if cfd_ingress::http1::strict_body_mode(&headers, false).map_err(|e| e.to_string())? != BodyMode::None {
            return Err("non-HTTP request must not declare a body".into());
        }
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    let mut declared: Option<u64> = None;
    let body_mode = if kind != ReqKind::Http {
        BodyMode::None
    } else {
        // Validate Content-Length syntax/conflicts, but forward the actual
        // H2 body as chunked: a declared length that disagrees with the
        // DATA frames must not truncate or pad the origin request.
        declared = match cfd_ingress::http1::strict_body_mode(&headers, true).map_err(|e| e.to_string())? {
            BodyMode::Length(n) => Some(n),
            BodyMode::None => Some(0),
            BodyMode::Chunked => None,
        };
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        // Any not-yet-ended stream is forwarded chunked through
        // DeclaredLengthReader, including declared Content-Length: 0 with
        // DATA frames (the reader then errors on the extra bytes). Only a
        // stream already ended at the headers has no body to validate.
        if req.body().is_end_stream() {
            BodyMode::None
        } else {
            BodyMode::Chunked
        }
    };
    Ok((ProxyRequest {
        kind,
        method: req.method().as_str().to_string(),
        host: authority.clone(),
        target: req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()),
        headers,
        body_mode,
        dest: authority,
    }, declared))
}

async fn handle_request(kind: StreamType, req: Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>, router: Arc<Router>) {
    match kind {
        StreamType::UpdateConfig => return handle_update_config(req, respond, router).await,
        StreamType::Control => unreachable!(),
        _ => {}
    }
    let rk = match kind {
        StreamType::WebSocket => ReqKind::WebSocket,
        StreamType::Tcp => ReqKind::Tcp,
        _ => ReqKind::Http,
    };
    let (mut preq, declared) = match convert_request(&req, rk) {
        Ok(p) => p,
        Err(msg) => {
            cfd_ingress::log_warn!("rejecting malformed request framing: {msg}");
            let _ = respond.send_response(cloudflared_error_response(), true);
            return;
        }
    };
    if rk == ReqKind::Http && req.body().is_end_stream() {
        if declared.is_some_and(|d| d > 0) {
            cfd_ingress::log_warn!("rejecting HTTP/2 request: Content-Length but empty body");
            let _ = respond.send_response(cloudflared_error_response(), true);
            return;
        }
        if preq.body_mode == BodyMode::Chunked {
            preq.body_mode = BodyMode::None;
        }
    }
    let rs = req.into_body();
    let (body, keep): (BoxRead, Option<h2::RecvStream>) = if rk == ReqKind::Http {
        let inner: BoxRead = Box::new(H2Reader::new(rs));
        let body: BoxRead = match declared {
            Some(d) => Box::new(DeclaredLengthReader { inner, declared: d, seen: 0, done: false }),
            None => inner,
        };
        (body, None)
    } else {
        (Box::new(tokio::io::empty()), Some(rs))
    };
    match router.proxy(preq, body).await {
        Outcome::Error(msg) => {
            cfd_ingress::log_warn!("{msg}");
            let _ = respond.send_response(cloudflared_error_response(), true);
        }
        Outcome::Http { status, headers, mut body } => {
            let Ok(mut ss) = respond.send_response(origin_response(status, &headers), false) else { return };
            loop {
                match body.next().await {
                    Ok(Some(chunk)) => {
                        if send_all(&mut ss, chunk).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        ss.send_reset(h2::Reason::INTERNAL_ERROR);
                        return;
                    }
                }
            }
            let _ = ss.send_data(Bytes::new(), true);
        }
        Outcome::Upgraded { status, headers, rd, wr } => {
            let Some(rs) = keep else { return };
            let Ok(ss) = respond.send_response(origin_response(status, &headers), false) else { return };
            let _ = pump(H2Reader::new(rs), H2Writer::new(ss), rd, wr).await;
        }
        Outcome::WsTcp { headers, tcp } => {
            let Some(rs) = keep else { return };
            let Ok(ss) = respond.send_response(origin_response(101, &headers), false) else { return };
            let r: BoxRead = Box::new(H2Reader::new(rs));
            let w: BoxWrite = Box::new(H2Writer::new(ss));
            ws::bridge_ws_tcp(r, w, tcp).await;
        }
        Outcome::TcpRaw(tcp) => {
            let Some(rs) = keep else { return };
            let resp = Response::builder().status(200).header(RESP_META_HEADER, META_ORIGIN).body(()).unwrap();
            let Ok(ss) = respond.send_response(resp, false) else { return };
            let (tr, tw) = tcp.into_split();
            let _ = pump(H2Reader::new(rs), H2Writer::new(ss), tr, tw).await;
        }
    }
}

async fn handle_update_config(req: Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>, router: Arc<Router>) {
    use tokio::io::AsyncReadExt;
    let mut rd = H2Reader::new(req.into_body()).take(16 * 1024 * 1024);
    let mut raw = Vec::new();
    let (version, err) = match rd.read_to_end(&mut raw).await {
        Err(e) => (router.version(), e.to_string()),
        Ok(_) => match serde_json::from_slice::<serde_json::Value>(&raw) {
            Ok(v) => {
                let version = v.get("version").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
                let cfg = v.get("config").map(|c| serde_json::to_vec(c).unwrap_or_default()).unwrap_or_default();
                router.apply_remote_config(version, &cfg)
            }
            Err(e) => (router.version(), format!("invalid update configuration request: {e}")),
        },
    };
    let body = serde_json::json!({
        "lastAppliedVersion": version,
        "err": if err.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(err) },
    })
    .to_string();
    let resp = Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .header(RESP_META_HEADER, META_ORIGIN)
        .body(())
        .unwrap();
    if let Ok(mut ss) = respond.send_response(resp, false) {
        let _ = send_all(&mut ss, Bytes::from(body)).await;
        let _ = ss.send_data(Bytes::new(), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn classification_order() {
        assert_eq!(classify(&hm(&[])), StreamType::Http);
        assert_eq!(classify(&hm(&[(UPGRADE_HEADER, "control-stream")])), StreamType::Control);
        assert_eq!(classify(&hm(&[(UPGRADE_HEADER, "websocket")])), StreamType::WebSocket);
        assert_eq!(classify(&hm(&[(UPGRADE_HEADER, "update-configuration")])), StreamType::UpdateConfig);
        assert_eq!(classify(&hm(&[(TCP_SRC_HEADER, "1.2.3.4:5")])), StreamType::Tcp);
        assert_eq!(classify(&hm(&[(TCP_SRC_HEADER, "")])), StreamType::Http);
        // websocket upgrade wins over TCP src; TCP src wins over control-stream
        assert_eq!(classify(&hm(&[(UPGRADE_HEADER, "websocket"), (TCP_SRC_HEADER, "x")])), StreamType::WebSocket);
        assert_eq!(classify(&hm(&[(UPGRADE_HEADER, "control-stream"), (TCP_SRC_HEADER, "x")])), StreamType::Tcp);
    }

    #[test]
    fn header_serialization_roundtrip() {
        let hs = vec![("Content-Type".to_string(), b"text/plain".to_vec()), ("X-Bin".to_string(), vec![0xff, 0x00, 0x41])];
        let s = serialize_headers(&hs);
        assert_eq!(s, "Q29udGVudC1UeXBl:dGV4dC9wbGFpbg;WC1CaW4:_wBB".replace('_', "/"));
        assert_eq!(deserialize_headers(&s).unwrap(), hs);
        assert!(deserialize_headers("nocolon").is_err());
    }

    #[test]
    fn response_head_rewrites() {
        let r = origin_response(
            101,
            &[
                ("upgrade".into(), b"websocket".to_vec()),
                ("sec-websocket-accept".into(), b"abc".to_vec()),
                ("cf-int-x".into(), b"1".to_vec()),
                ("content-length".into(), b"5".to_vec()),
                ("x-custom".into(), b"v".to_vec()),
            ],
        );
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers().get("content-length").unwrap(), "5");
        assert_eq!(r.headers().get(RESP_META_HEADER).unwrap(), META_ORIGIN);
        let ser = r.headers().get(RESP_USER_HEADERS).unwrap().to_str().unwrap();
        let de = deserialize_headers(ser).unwrap();
        let names: Vec<&str> = de.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, vec!["Upgrade", "Sec-Websocket-Accept", "Content-Length", "X-Custom"]);
        let e = cloudflared_error_response();
        assert_eq!(e.status(), 502);
        assert_eq!(e.headers().get(RESP_META_HEADER).unwrap(), META_CLOUDFLARED);
    }

    #[tokio::test]
    async fn declared_length_reader_enforces_content_length() {
        use tokio::io::AsyncReadExt;
        for (declared, data, ok) in [(0u64, &b"x"[..], false), (5, b"abc", false), (2, b"abc", false), (3, b"abc", true), (0, b"", true)] {
            let inner: BoxRead = Box::new(std::io::Cursor::new(data.to_vec()));
            let mut r = DeclaredLengthReader { inner, declared, seen: 0, done: false };
            let mut out = Vec::new();
            assert_eq!(r.read_to_end(&mut out).await.is_ok(), ok, "declared={declared} data={data:?}");
        }
    }

    #[test]
    fn canonical() {
        assert_eq!(canonical_name("content-type"), "Content-Type");
        assert_eq!(canonical_name("X-FOO-bar"), "X-Foo-Bar");
    }

    #[test]
    fn origin_response_out_of_range_status_falls_back_to_502() {
        for bad in [0u16, 1, 99, 1000, u16::MAX] {
            let r = origin_response(bad, &[]);
            assert_eq!(r.status(), 502, "expected 502 fallback for status {bad}");
            assert_eq!(r.headers().get(RESP_META_HEADER).unwrap(), META_ORIGIN);
        }
        assert_eq!(origin_response(200, &[]).status(), 200);
        assert_eq!(origin_response(101, &[]).status(), 200);
    }
}
