//! Origin proxying: routes a decoded edge request to its ingress service.

use crate::config::Config;
use crate::http1::{self, BodyMode, BoxRead, BoxStream, BoxWrite, RespBody};
use crate::ingress::{Ingress, Rule, Service};
use crate::{tls, ws};
use std::io;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqKind {
    Http,
    WebSocket,
    Tcp,
}

pub struct ProxyRequest {
    pub kind: ReqKind,
    pub method: String,
    /// Request `Host` (authority) used for ingress matching and forwarding.
    pub host: String,
    /// Path and query, e.g. `/a/b?x=1`.
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body_mode: BodyMode,
    /// `host:port` for raw TCP requests.
    pub dest: String,
}

pub enum Outcome {
    Http { status: u16, headers: Vec<(String, Vec<u8>)>, body: RespBody },
    /// Origin switched protocols; bytes are relayed verbatim in both directions.
    Upgraded { status: u16, headers: Vec<(String, Vec<u8>)>, rd: BoxRead, wr: BoxWrite },
    /// `tcp://` ingress: tunnel side speaks WebSocket, origin side raw TCP.
    WsTcp { headers: Vec<(String, Vec<u8>)>, tcp: TcpStream },
    /// Raw TCP stream request.
    TcpRaw(TcpStream),
    /// Could not serve; surfaced as HTTP 502 / stream error.
    Error(String),
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Router {
    ingress: RwLock<Arc<Ingress>>,
    version: AtomicI32,
}

impl Router {
    pub fn new(ingress: Ingress) -> Arc<Router> {
        Arc::new(Router { ingress: RwLock::new(Arc::new(ingress)), version: AtomicI32::new(-1) })
    }

    pub fn current(&self) -> Arc<Ingress> {
        self.ingress.read().unwrap().clone()
    }

    pub fn set_ingress(&self, i: Ingress) {
        *self.ingress.write().unwrap() = Arc::new(i);
    }

    pub fn version(&self) -> i32 {
        self.version.load(Ordering::SeqCst)
    }

    /// Apply a remotely pushed configuration (JSON). Returns (latest applied version, error).
    pub fn apply_remote_config(&self, version: i32, json: &[u8]) -> (i32, String) {
        let cur = self.version.load(Ordering::SeqCst);
        if cur >= 0 && version <= cur {
            return (cur, String::new());
        }
        let text = String::from_utf8_lossy(json);
        let conf = match Config::from_json(&text) {
            Ok(c) => c,
            Err(e) => return (cur, format!("invalid configuration: {e}")),
        };
        let ing = if conf.ingress.is_empty() {
            Ok(Ingress::default_503())
        } else {
            Ingress::from_config(&conf)
        };
        match ing {
            Ok(i) => {
                self.set_ingress(i);
                self.version.store(version, Ordering::SeqCst);
                (version, String::new())
            }
            Err(e) => (cur, e),
        }
    }

    pub async fn proxy(&self, req: ProxyRequest, body: BoxRead) -> Outcome {
        if req.kind == ReqKind::Tcp {
            return match dial_tcp_dest(&req.dest, Duration::from_secs(30), Duration::from_secs(30)).await {
                Ok(s) => Outcome::TcpRaw(s),
                Err(e) => Outcome::Error(format!("Unable to reach the origin service {}: {e}", req.dest)),
            };
        }
        let ing = self.current();
        let path = req.target.split('?').next().unwrap_or("/");
        let Some(rule) = ing.find(&req.host, path) else {
            return Outcome::Error("no ingress rule matched".into());
        };
        match &rule.service {
            Service::Status(code) => {
                // Drain (and thereby length-validate) the request body so a
                // malformed Content-Length is rejected on this path too.
                let mut body = tokio::io::AsyncReadExt::take(body, 16 * 1024 * 1024 + 1);
                let mut sink = tokio::io::sink();
                match tokio::time::timeout(Duration::from_secs(10), tokio::io::copy(&mut body, &mut sink)).await {
                    Ok(Ok(n)) if n > 16 * 1024 * 1024 => {
                        Outcome::Error("request body too large for status service".into())
                    }
                    Err(_) => Outcome::Error("request body drain timeout".into()),
                    Ok(Ok(_)) => Outcome::Http { status: *code, headers: vec![], body: RespBody::empty() },
                    Ok(Err(e)) => Outcome::Error(format!("invalid request body: {e}")),
                }
            }
            Service::Tcp { host, port } => {
                if req.kind != ReqKind::WebSocket {
                    return Outcome::Error("tcp:// ingress services require a WebSocket connection".into());
                }
                let key = http1::header_value(&req.headers, "sec-websocket-key")
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                match dial_tcp(host, *port, rule.origin.connect_timeout, rule.origin.tcp_keep_alive).await {
                    Ok(tcp) => Outcome::WsTcp {
                        headers: vec![
                            ("Upgrade".into(), b"websocket".to_vec()),
                            ("Connection".into(), b"Upgrade".to_vec()),
                            ("Sec-WebSocket-Accept".into(), ws::accept_key(&key).into_bytes()),
                        ],
                        tcp,
                    },
                    Err(e) => Outcome::Error(format!("Unable to reach the origin service {host}:{port}: {e}")),
                }
            }
            Service::Unix { path } => {
                #[cfg(not(unix))]
                {
                    let _ = (&req, &body);
                    Outcome::Error(format!("unix:{path} origin is not supported on this platform"))
                }
                #[cfg(unix)]
                {
                    let stream = tokio::time::timeout(rule.origin.connect_timeout, tokio::net::UnixStream::connect(path)).await;
                    match stream {
                        Ok(Ok(unix)) => match forward_http_stream(rule, Box::new(unix), req, body, "localhost".to_string()).await {
                            Ok(o) => o,
                            Err(e) => Outcome::Error(format!("Unable to reach the origin service unix:{path}: {e}")),
                        },
                        Ok(Err(e)) => Outcome::Error(format!("Unable to reach the origin service unix:{path}: {e}")),
                        Err(_) => Outcome::Error(format!("Unable to reach the origin service unix:{path}: dial timeout")),
                    }
                }
            }
            Service::Http { tls, host, port } => match forward_http(rule, *tls, host, *port, req, body).await {
                Ok(o) => o,
                Err(e) => Outcome::Error(format!("Unable to reach the origin service. The service may be down or it may not be responding to traffic from cloudflared: {e}")),
            },
        }
    }
}

fn keepalive(s: &TcpStream, ka: Duration) {
    let _ = s.set_nodelay(true);
    if !ka.is_zero() {
        let sock = socket2::SockRef::from(s);
        let _ = sock.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(ka));
    }
}

pub async fn dial_tcp(host: &str, port: u16, timeout: Duration, ka: Duration) -> io::Result<TcpStream> {
    let fut = async {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no addresses resolved");
        for addr in tokio::net::lookup_host((host, port)).await? {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    keepalive(&s, ka);
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "dial timeout")),
    }
}

async fn dial_tcp_dest(dest: &str, timeout: Duration, ka: Duration) -> io::Result<TcpStream> {
    let (h, p) = dest.rsplit_once(':').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination missing port"))?;
    let port: u16 = p.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad destination port"))?;
    dial_tcp(h.trim_matches(|c| c == '[' || c == ']'), port, timeout, ka).await
}

async fn connect_origin(rule: &Rule, tls_on: bool, host: &str, port: u16, req_host: &str) -> io::Result<BoxStream> {
    let tcp = dial_tcp(host, port, rule.origin.connect_timeout, rule.origin.tcp_keep_alive).await?;
    if !tls_on {
        return Ok(Box::new(tcp));
    }
    let cfg = if rule.origin.no_tls_verify {
        tls::no_verify_config()
    } else if let Some(p) = &rule.origin.ca_pool {
        let mut store = rustls::RootCertStore::empty();
        let pem = std::fs::read(p)?;
        tls::add_pem(&mut store, &pem).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Arc::new(tls::client_config(store))
    } else {
        tls::default_origin_config()
    };
    let sni = rule
        .origin
        .origin_server_name
        .clone()
        .or_else(|| (rule.origin.match_sni_to_host && !req_host.is_empty()).then(|| crate::ingress::strip_port(req_host).to_string()))
        .unwrap_or_else(|| host.to_string());
    let name = rustls::pki_types::ServerName::try_from(sni)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad server name: {e}")))?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    match tokio::time::timeout(rule.origin.tls_timeout, connector.connect(name, tcp)).await {
        Ok(Ok(s)) => Ok(Box::new(s)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tls handshake timeout")),
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "te" | "trailer" | "upgrade" | "expect" | "proxy-authenticate" | "proxy-authorization"
    )
}

async fn forward_http(
    rule: &Rule,
    tls_on: bool,
    host: &str,
    port: u16,
    req: ProxyRequest,
    mut body: BoxRead,
) -> io::Result<Outcome> {
    let stream = connect_origin(rule, tls_on, host, port, &req.host).await?;
    forward_http_stream(rule, stream, req, body, format!("{host}:{port}")).await
}

async fn forward_http_stream(
    rule: &Rule,
    stream: BoxStream,
    req: ProxyRequest,
    mut body: BoxRead,
    fallback_host: String,
) -> io::Result<Outcome> {
    let is_ws = req.kind == ReqKind::WebSocket;
    let (mut rd, mut wr) = tokio::io::split(stream);

    let mut headers: Vec<(String, Vec<u8>)> = Vec::with_capacity(req.headers.len() + 6);
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if lk == "host" || lk == "content-length" || lk.starts_with("cf-cloudflared-") || is_hop_by_hop(&lk) {
            continue;
        }
        headers.push((k.clone(), v.clone()));
    }
    let host_hdr = rule
        .origin
        .http_host_header
        .clone()
        .or_else(|| (!req.host.is_empty()).then(|| req.host.clone()))
        .unwrap_or(fallback_host);
    headers.insert(0, ("Host".into(), host_hdr.into_bytes()));
    let mode = if is_ws { BodyMode::None } else { req.body_mode };
    match mode {
        BodyMode::Length(n) => headers.push(("Content-Length".into(), n.to_string().into_bytes())),
        BodyMode::Chunked => headers.push(("Transfer-Encoding".into(), b"chunked".to_vec())),
        BodyMode::None => {
            if !is_ws && matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
                headers.push(("Content-Length".into(), b"0".to_vec()));
            }
        }
    }
    if is_ws {
        headers.push(("Connection".into(), b"Upgrade".to_vec()));
        headers.push(("Upgrade".into(), b"websocket".to_vec()));
        if http1::header_value(&headers, "sec-websocket-version").is_none() {
            headers.push(("Sec-WebSocket-Version".into(), b"13".to_vec()));
        }
    } else {
        headers.push(("Connection".into(), b"close".to_vec()));
    }
    if http1::header_value(&headers, "user-agent").is_none() {
        headers.push(("User-Agent".into(), Vec::new()));
    }
    let head = http1::write_request_head(&req.method, if req.target.is_empty() { "/" } else { &req.target }, &headers)?;
    wr.write_all(&head).await?;
    wr.flush().await?;

    let mut wr_opt = Some(wr);
    let mut guard: Option<Box<dyn std::any::Any + Send>> = None;
    if mode != BodyMode::None {
        let mut w = wr_opt.take().expect("write half");
        guard = Some(Box::new(AbortOnDrop(tokio::spawn(async move {
            if http1::send_body(mode, &mut body, &mut w).await.is_ok() {
                // keep the write half open until the response is complete (dropped with the guard)
                std::future::pending::<()>().await;
            }
        }))));
    }

    let resp = http1::read_response_head(&mut rd).await?;
    if resp.status == 101 {
        let Some(w) = wr_opt else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected protocol switch from origin"));
        };
        let r: BoxRead = Box::new(std::io::Cursor::new(resp.leftover.clone()).chain(rd));
        return Ok(Outcome::Upgraded { status: 101, headers: resp.headers, rd: r, wr: Box::new(w) });
    }
    if guard.is_none() {
        // Keep the request side open (a FIN could make some origins abort the response).
        guard = wr_opt.take().map(|w| Box::new(w) as Box<dyn std::any::Any + Send>);
    }
    let headers: Vec<(String, Vec<u8>)> = resp
        .headers
        .iter()
        .filter(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            !matches!(lk.as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding")
        })
        .cloned()
        .collect();
    let rb: BoxRead = Box::new(rd);
    let mut rbody = RespBody::new(rb, resp.leftover.clone(), req.method == "HEAD", &resp);
    if let Some(g) = guard {
        rbody.set_guard(g);
    }
    Ok(Outcome::Http { status: resp.status, headers, body: rbody })
}
