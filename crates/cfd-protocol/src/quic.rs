//! QUIC transport: connect to the edge, run the control stream and serve edge-initiated streams.

use crate::ctrl::{ConnCtx, ConnError, QUIC_SNI, pump, run_control};
use crate::tlscfg;
use cfd_ingress::http1::{BodyMode, BoxRead, BoxWrite};
use cfd_ingress::proxy::{Outcome, ProxyRequest, ReqKind, Router};
use cfd_ingress::ws;
use cfd_rpc::capnp::{read_message, read_message_after};
use cfd_rpc::rpc::{
    self, ConfigApplied, ConnectRequest, ConnectResponse, ConnectionType, DATA_STREAM_SIGNATURE, PROTOCOL_VERSION,
    RPC_STREAM_SIGNATURE,
};
use quinn::crypto::rustls::QuicClientConfig;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub const HANDSHAKE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const KEEP_ALIVE: Duration = Duration::from_secs(1);

pub fn transport_config(ipv6: bool) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    // quinn-proto pre-allocates `0..max_concurrent_*_streams` entries in StreamsState::new,
    // so keep these bounded (quinn replenishes MAX_STREAMS as streams complete).
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(4096));
    t.max_concurrent_uni_streams(quinn::VarInt::from_u32(64));
    t.keep_alive_interval(Some(KEEP_ALIVE));
    t.max_idle_timeout(Some(quinn::IdleTimeout::try_from(MAX_IDLE_TIMEOUT).unwrap()));
    t.initial_mtu(if ipv6 { 1252 } else { 1232 });
    t.receive_window(quinn::VarInt::from_u32(30 * 1024 * 1024));
    t.stream_receive_window(quinn::VarInt::from_u32(6 * 1024 * 1024));
    t.datagram_receive_buffer_size(Some(64 * 1024));
    t
}

pub fn client_config(roots: rustls::RootCertStore, ipv6: bool) -> Result<quinn::ClientConfig, String> {
    let tls = tlscfg::quic_tls_config(roots);
    let q = QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls config: {e}"))?;
    let mut cc = quinn::ClientConfig::new(Arc::new(q));
    cc.transport_config(Arc::new(transport_config(ipv6)));
    Ok(cc)
}

fn map_conn_err(e: quinn::ConnectionError) -> ConnError {
    match e {
        quinn::ConnectionError::TimedOut => ConnError::QuicBroken("idle timeout".into()),
        other => ConnError::Closed(other.to_string()),
    }
}

/// Run one QUIC connection until it ends. `Ok(())` means graceful shutdown completed.
pub async fn serve(addr: SocketAddr, ctx: ConnCtx) -> Result<(), ConnError> {
    let roots = tlscfg::edge_roots(ctx.tls_roots_pem.as_deref()).map_err(|e| ConnError::Dial { msg: e, ipv6: false })?;
    let cc = client_config(roots, addr.is_ipv6()).map_err(|e| ConnError::Dial { msg: e, ipv6: false })?;
    let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let endpoint = quinn::Endpoint::client(bind).map_err(|e| {
        let m = e.to_string();
        if m.contains("not permitted") { ConnError::QuicBroken(m) } else { ConnError::Dial { msg: m, ipv6: addr.is_ipv6() } }
    })?;
    let connecting = endpoint
        .connect_with(cc, addr, QUIC_SNI)
        .map_err(|e| ConnError::Dial { msg: e.to_string(), ipv6: addr.is_ipv6() })?;
    let mut sd = ctx.shutdown.clone();
    let conn = tokio::select! {
        biased;
        _ = sd.wait_for(|v| *v) => return Ok(()),
        r = tokio::time::timeout(HANDSHAKE_IDLE_TIMEOUT, connecting) => match r {
            Err(_) => return Err(ConnError::QuicBroken("handshake timeout".into())),
            Ok(Err(quinn::ConnectionError::TimedOut)) => return Err(ConnError::QuicBroken("handshake timeout".into())),
            Ok(Err(e)) => return Err(ConnError::Dial { msg: e.to_string(), ipv6: addr.is_ipv6() }),
            Ok(Ok(c)) => c,
        },
    };
    let local_ip: Option<IpAddr> = endpoint.local_addr().ok().map(|a| a.ip()).filter(|ip| !ip.is_unspecified());

    let (send, recv) = tokio::select! {
        biased;
        _ = sd.wait_for(|v| *v) => {
            conn.close(quinn::VarInt::from_u32(0), b"graceful shutdown");
            return Ok(());
        }
        r = conn.open_bi() => r.map_err(map_conn_err)?,
    };

    let acceptor = {
        let conn = conn.clone();
        let router = ctx.shared.router.clone();
        let inflight = ctx.inflight.clone();
        let shutdown = ctx.shutdown.clone();
        tokio::spawn(async move {
            loop {
                match conn.accept_bi().await {
                    Ok((s, r)) => {
                        let router = router.clone();
                        let inflight = inflight.clone();
                        let shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_stream(s, r, router, inflight, shutdown).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        })
    };

    let res = tokio::select! {
        r = run_control(recv, send, &ctx, local_ip) => r,
        e = conn.closed() => Err(map_conn_err(e)),
    };
    if res.is_ok() {
        ctx.inflight.drain(ctx.shared.grace).await;
    }
    conn.close(quinn::VarInt::from_u32(0), b"graceful shutdown");
    acceptor.abort();
    let _ = tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
    res
}

const STREAM_SIG_TIMEOUT: Duration = Duration::from_secs(5);

async fn handle_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    router: Arc<Router>,
    inflight: Arc<crate::ctrl::Inflight>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut sig = [0u8; 6];
    let sig_ok = tokio::select! {
        biased;
        _ = shutdown.wait_for(|v| *v) => false,
        r = tokio::time::timeout(STREAM_SIG_TIMEOUT, recv.read_exact(&mut sig)) => {
            matches!(r, Ok(Ok(())))
        }
    };
    if !sig_ok {
        return;
    }
    if sig == RPC_STREAM_SIGNATURE {
        let rt = router.clone();
        let res = tokio::select! {
            biased;
            _ = shutdown.wait_for(|v| *v) => return,
            r = rpc::serve_cloudflared_with_timeout(
                &mut recv,
                &mut send,
                move |version, cfg| {
                    let (v, err) = rt.apply_remote_config(version, cfg);
                    ConfigApplied { version: v, err }
                },
                Duration::from_secs(5),
            ) => r,
        };
        if let Err(e) = res {
            cfd_ingress::log_debug!("edge RPC stream ended: {e}");
        }
        let _ = send.finish();
    } else if sig == DATA_STREAM_SIGNATURE {
        let _g = inflight.enter();
        handle_data_stream(send, recv, router).await;
    } else {
        cfd_ingress::log_warn!("unknown QUIC stream signature {sig:02x?}");
        let _ = send.reset(quinn::VarInt::from_u32(1));
    }
}

fn md_get<'a>(md: &'a [(String, String)], key: &str) -> Option<&'a str> {
    md.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Translate a decoded `ConnectRequest` into a [`ProxyRequest`].
pub fn build_proxy_request(req: &ConnectRequest) -> Result<ProxyRequest, String> {
    match req.kind {
        ConnectionType::Tcp => Ok(ProxyRequest {
            kind: ReqKind::Tcp,
            method: String::new(),
            host: String::new(),
            target: String::new(),
            headers: vec![],
            body_mode: BodyMode::None,
            dest: req.dest.clone(),
        }),
        ConnectionType::Http | ConnectionType::WebSocket => {
            let url = url::Url::parse(&req.dest).map_err(|e| format!("bad destination url {:?}: {e}", req.dest))?;
            let mut target = url.path().to_string();
            if let Some(q) = url.query() {
                target.push('?');
                target.push_str(q);
            }
            let host = md_get(&req.metadata, "HttpHost")
                .map(|s| s.to_string())
                .or_else(|| url.host_str().map(|h| h.to_string()))
                .unwrap_or_default();
            let method = md_get(&req.metadata, "HttpMethod").unwrap_or("GET").to_string();
            let mut headers = Vec::new();
            for (k, v) in &req.metadata {
                if let Some(name) = k.strip_prefix("HttpHeader:") {
                    headers.push((name.to_string(), v.clone().into_bytes()));
                }
            }
            let is_ws = req.kind == ConnectionType::WebSocket;
            // Validate framing even for WebSocket (headers are forwarded).
            let framed = cfd_ingress::http1::strict_body_mode(&headers, false).map_err(|e| e.to_string())?;
            if is_ws && framed != BodyMode::None {
                return Err("WebSocket request must not declare a body".into());
            }
            if is_ws {
                headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding")
                });
            }
            let body_mode = if is_ws { BodyMode::None } else { framed };
            Ok(ProxyRequest {
                kind: if is_ws { ReqKind::WebSocket } else { ReqKind::Http },
                method,
                host,
                target,
                headers,
                body_mode,
                dest: req.dest.clone(),
            })
        }
    }
}

pub fn response_metadata(status: u16, headers: &[(String, Vec<u8>)]) -> Vec<(String, String)> {
    let mut md = vec![("HttpStatus".to_string(), status.to_string())];
    for (k, v) in headers {
        md.push((format!("HttpHeader:{k}"), String::from_utf8_lossy(v).into_owned()));
    }
    md
}

async fn write_response(send: &mut quinn::SendStream, r: &ConnectResponse) -> std::io::Result<()> {
    send.write_all(&rpc::encode_connect_response(r)?).await?;
    Ok(())
}

async fn handle_data_stream(mut send: quinn::SendStream, mut recv: quinn::RecvStream, router: Arc<Router>) {
    let mut ver = [0u8; 2];
    if recv.read_exact(&mut ver).await.is_err() || &ver != PROTOCOL_VERSION {
        let _ = send.reset(quinn::VarInt::from_u32(1));
        return;
    }
    let msg = match read_message(&mut recv).await {
        Ok(Some(m)) => m,
        _ => {
            let _ = send.reset(quinn::VarInt::from_u32(1));
            return;
        }
    };
    let creq = match rpc::decode_connect_request(&msg) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_response(&mut send, &ConnectResponse { error: e.to_string(), metadata: vec![] }).await;
            let _ = send.finish();
            return;
        }
    };
    let preq = match build_proxy_request(&creq) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_response(&mut send, &ConnectResponse { error: e, metadata: vec![] }).await;
            let _ = send.finish();
            return;
        }
    };
    let kind = preq.kind;
    // For non-HTTP kinds the request body stream is the tunnelled payload; keep it for pumping.
    let (body, keep): (BoxRead, Option<quinn::RecvStream>) = if kind == ReqKind::Http {
        (Box::new(recv), None)
    } else {
        (Box::new(tokio::io::empty()), Some(recv))
    };
    match router.proxy(preq, body).await {
        Outcome::Error(msg) => {
            cfd_ingress::log_warn!("{msg}");
            let md = if kind == ReqKind::Tcp { vec![] } else { vec![("HttpStatus".to_string(), "502".to_string())] };
            let _ = write_response(&mut send, &ConnectResponse { error: msg, metadata: md }).await;
            let _ = send.finish();
        }
        Outcome::Http { status, headers, mut body } => {
            if write_response(&mut send, &ConnectResponse { error: String::new(), metadata: response_metadata(status, &headers) })
                .await
                .is_err()
            {
                return;
            }
            loop {
                match body.next().await {
                    Ok(Some(chunk)) => {
                        if send.write_all(&chunk).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = send.reset(quinn::VarInt::from_u32(0));
                        return;
                    }
                }
            }
            let _ = send.finish();
        }
        Outcome::Upgraded { status, headers, rd, wr } => {
            let Some(recv) = keep else { return };
            if write_response(&mut send, &ConnectResponse { error: String::new(), metadata: response_metadata(status, &headers) })
                .await
                .is_err()
            {
                return;
            }
            let _ = pump(recv, send, rd, wr).await;
        }
        Outcome::WsTcp { headers, tcp } => {
            let Some(recv) = keep else { return };
            if write_response(&mut send, &ConnectResponse { error: String::new(), metadata: response_metadata(101, &headers) })
                .await
                .is_err()
            {
                return;
            }
            let r: BoxRead = Box::new(recv);
            let w: BoxWrite = Box::new(send);
            ws::bridge_ws_tcp(r, w, tcp).await;
        }
        Outcome::TcpRaw(tcp) => {
            let Some(recv) = keep else { return };
            if write_response(&mut send, &ConnectResponse::default()).await.is_err() {
                return;
            }
            let (tr, tw) = tcp.into_split();
            let _ = pump(recv, send, tr, tw).await;
        }
    }
}

#[allow(dead_code)]
async fn _unused(r: &mut quinn::RecvStream) {
    let _ = read_message_after(r, 0).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_translation() {
        let req = ConnectRequest {
            dest: "http://origin.example/api/v1?q=1".into(),
            kind: ConnectionType::Http,
            metadata: vec![
                ("HttpMethod".into(), "POST".into()),
                ("HttpHost".into(), "app.example.com".into()),
                ("HttpHeader:Content-Length".into(), "12".into()),
                ("HttpHeader:X-A".into(), "b".into()),
            ],
        };
        let p = build_proxy_request(&req).unwrap();
        assert_eq!(p.method, "POST");
        assert_eq!(p.host, "app.example.com");
        assert_eq!(p.target, "/api/v1?q=1");
        assert_eq!(p.body_mode, BodyMode::Length(12));
        assert_eq!(p.headers.len(), 2);
        let tcp = build_proxy_request(&ConnectRequest { dest: "127.0.0.1:22".into(), kind: ConnectionType::Tcp, metadata: vec![] }).unwrap();
        assert_eq!(tcp.kind, ReqKind::Tcp);
        assert_eq!(tcp.dest, "127.0.0.1:22");
    }

    #[test]
    fn response_meta() {
        let md = response_metadata(200, &[("Content-Type".into(), b"text/plain".to_vec())]);
        assert_eq!(md[0], ("HttpStatus".into(), "200".into()));
        assert_eq!(md[1], ("HttpHeader:Content-Type".into(), "text/plain".into()));
    }

    #[tokio::test]
    async fn transport_and_client_config_valid() {
        let cc = client_config(rustls::RootCertStore::empty(), false).unwrap();
        let ep = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        let _c = ep.connect_with(cc, "127.0.0.1:1".parse().unwrap(), QUIC_SNI).unwrap();
        assert!(client_config(rustls::RootCertStore::empty(), true).is_ok());
    }
}
