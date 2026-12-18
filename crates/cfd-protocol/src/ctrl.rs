//! Shared per-connection context, control-stream logic and stream plumbing helpers.

use bytes::Bytes;
use cfd_ingress::proxy::Router;
use cfd_rpc::rpc::{
    ClientInfo, ConnectionDetails, ConnectionOptions, ConnectionResponse, RegisterConnectionParams, RegistrationClient, RpcError,
    TunnelAuth,
};
use crate::creds::Credentials;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};

/// Fixed edge SNI names.
pub const QUIC_SNI: &str = "quic.cftunnel.com";
pub const H2_SNI: &str = "h2.cftunnel.com";
pub const ALPN_QUIC: &[u8] = b"argotunnel";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Quic,
    Http2,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Quic => "quic",
            Protocol::Http2 => "http2",
        }
    }
}

/// Why a connection ended.
#[derive(Debug)]
pub enum ConnError {
    /// Could not connect (TCP/UDP/TLS/QUIC handshake).
    Dial { msg: String, ipv6: bool },
    /// QUIC-level breakage (idle timeout, handshake timeout, EPERM): candidate for H2 fallback.
    QuicBroken(String),
    /// Edge refused registration.
    Register { cause: String, retry_after: Duration, should_retry: bool },
    Rpc(String),
    /// Edge closed the control stream / connection.
    Closed(String),
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnError::Dial { msg, .. } => write!(f, "dial: {msg}"),
            ConnError::QuicBroken(m) => write!(f, "quic broken: {m}"),
            ConnError::Register { cause, should_retry, .. } => write!(f, "registration rejected: {cause} (retry: {should_retry})"),
            ConnError::Rpc(m) => write!(f, "rpc: {m}"),
            ConnError::Closed(m) => write!(f, "closed: {m}"),
        }
    }
}

impl ConnError {
    pub fn is_dup_conn(&self) -> bool {
        matches!(self, ConnError::Register { cause, .. } if cause.contains("EDUPCONN"))
    }
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, ConnError::Register { cause, .. } if cause.contains("RateLimitExceeded"))
    }
}

/// Tracks in-flight streams so shutdown can drain.
#[derive(Default)]
pub struct Inflight {
    count: AtomicUsize,
    notify: Notify,
}

pub struct InflightGuard(Arc<Inflight>);

impl Inflight {
    pub fn enter(self: &Arc<Self>) -> InflightGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        InflightGuard(self.clone())
    }
    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
    /// Wait for in-flight streams, up to `limit`.
    pub async fn drain(&self, limit: Duration) {
        let _ = tokio::time::timeout(limit, async {
            loop {
                let n = self.notify.notified();
                tokio::pin!(n);
                n.as_mut().enable();
                if self.count() == 0 {
                    return;
                }
                n.await;
            }
        })
        .await;
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.notify.notify_waiters();
        }
    }
}

pub struct Shared {
    pub creds: Credentials,
    pub version: String,
    pub client_id: [u8; 16],
    pub features: Vec<String>,
    pub arch: String,
    pub router: Arc<Router>,
    /// JSON sent via `updateLocalConfiguration` on connIndex 0 (non-remotely-managed tunnels).
    pub local_config: Option<Vec<u8>>,
    pub grace: Duration,
}

pub type RegisteredHook = Arc<dyn Fn(u8, &ConnectionDetails, Protocol) + Send + Sync>;

pub struct ConnCtx {
    pub shared: Arc<Shared>,
    pub index: u8,
    pub attempts: u8,
    pub protocol: Protocol,
    pub shutdown: watch::Receiver<bool>,
    pub inflight: Arc<Inflight>,
    pub on_registered: RegisteredHook,
    pub tls_roots_pem: Option<Vec<u8>>,
}

pub fn host_arch() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    format!("{}_{}", std::env::consts::OS, arch)
}

/// Registration + control-stream lifecycle over an already open bidirectional stream.
pub async fn run_control<R, W>(r: R, w: W, ctx: &ConnCtx, local_ip: Option<IpAddr>) -> Result<(), ConnError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let sh = &ctx.shared;
    let mut client = RegistrationClient::new(r, w);
    let params = RegisterConnectionParams {
        auth: TunnelAuth { account_tag: sh.creds.account_tag.clone(), tunnel_secret: sh.creds.tunnel_secret.clone() },
        tunnel_id: sh.creds.tunnel_id.to_vec(),
        conn_index: ctx.index,
        options: ConnectionOptions {
            client: ClientInfo {
                client_id: sh.client_id,
                features: sh.features.clone(),
                version: sh.version.clone(),
                arch: sh.arch.clone(),
            },
            origin_local_ip: match local_ip {
                Some(IpAddr::V4(a)) => a.octets().to_vec(),
                Some(IpAddr::V6(a)) => a.octets().to_vec(),
                None => vec![],
            },
            replace_existing: false,
            compression_quality: 0,
            num_previous_attempts: ctx.attempts,
        },
    };
    let mut shutdown = ctx.shutdown.clone();
    let resp = tokio::select! {
        biased;
        _ = shutdown.wait_for(|v| *v) => return Ok(()),
        r = tokio::time::timeout(Duration::from_secs(15), client.register_connection(&params)) => {
            r.map_err(|_| ConnError::Rpc("registerConnection timed out".into()))?
                .map_err(|e| match e {
                    RpcError::Io(e) => ConnError::Closed(e.to_string()),
                    e => ConnError::Rpc(e.to_string()),
                })?
        }
    };
    let details = match resp {
        ConnectionResponse::Details(d) => d,
        ConnectionResponse::Error(e) => {
            return Err(ConnError::Register {
                cause: e.cause,
                retry_after: Duration::from_nanos(e.retry_after_ns.max(0) as u64),
                should_retry: e.should_retry,
            });
        }
    };
    (ctx.on_registered)(ctx.index, &details, ctx.protocol);

    if ctx.index == 0 && !details.tunnel_is_remotely_managed {
        if let Some(cfg) = &sh.local_config {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => return Ok(()),
                r = tokio::time::timeout(Duration::from_secs(10), client.update_local_configuration(cfg)) => {
                    match r {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => cfdlog_warn(format!("updateLocalConfiguration failed: {e}")),
                        Err(_) => cfdlog_warn("updateLocalConfiguration timed out".into()),
                    }
                }
            }
        }
    }

    match client.idle_until(&mut shutdown).await {
        Ok(true) => {
            // graceful: unregister, then the caller drains in-flight streams.
            let limit = sh.grace.min(Duration::from_secs(2)).max(Duration::from_millis(200));
            match tokio::time::timeout(limit, client.unregister_connection()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => cfdlog_warn(format!("unregisterConnection failed: {e}")),
                Err(_) => cfdlog_warn("unregisterConnection timed out".into()),
            }
            Ok(())
        }
        Ok(false) => Err(ConnError::Closed("control stream closed by edge".into())),
        Err(e) => Err(ConnError::Closed(e.to_string())),
    }
}

fn cfdlog_warn(m: String) {
    cfd_ingress::log_warn!("{m}");
}

// ----------------------------------------------------------------- H2 adapters

/// `AsyncRead` over an `h2::RecvStream` with flow-control release.
pub struct H2Reader {
    rs: h2::RecvStream,
    buf: Bytes,
}

impl H2Reader {
    pub fn new(rs: h2::RecvStream) -> Self {
        H2Reader { rs, buf: Bytes::new() }
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(out.remaining());
                let chunk = self.buf.split_to(n);
                out.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.rs.poll_data(cx)) {
                Some(Ok(b)) => {
                    let _ = self.rs.flow_control().release_capacity(b.len());
                    self.buf = b;
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// `AsyncWrite` over an `h2::SendStream`.
pub struct H2Writer {
    ss: h2::SendStream<Bytes>,
    shut: bool,
}

impl H2Writer {
    pub fn new(ss: h2::SendStream<Bytes>) -> Self {
        H2Writer { ss, shut: false }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.ss.reserve_capacity(buf.len());
        match ready!(self.ss.poll_capacity(cx)) {
            Some(Ok(n)) => {
                let n = n.min(buf.len());
                if n == 0 {
                    return Poll::Pending;
                }
                self.ss
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
            Some(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shut {
            self.shut = true;
            self.ss.send_data(Bytes::new(), true).map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

/// Bidirectional copy; an error on one direction tears down both, EOF half-closes.
pub async fn pump<AR, AW, BR, BW>(mut ar: AR, mut aw: AW, mut br: BR, mut bw: BW) -> io::Result<()>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let a2b = async {
        tokio::io::copy(&mut ar, &mut bw).await?;
        let _ = bw.shutdown().await;
        Ok::<_, io::Error>(())
    };
    let b2a = async {
        tokio::io::copy(&mut br, &mut aw).await?;
        let _ = aw.shutdown().await;
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(a2b, b2a).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inflight_drain() {
        let inf = Arc::new(Inflight::default());
        let g = inf.enter();
        assert_eq!(inf.count(), 1);
        let i2 = inf.clone();
        let h = tokio::spawn(async move { i2.drain(Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(g);
        tokio::time::timeout(Duration::from_secs(1), h).await.unwrap().unwrap();
        // timeout path
        let _g = inf.enter();
        let t = std::time::Instant::now();
        inf.drain(Duration::from_millis(50)).await;
        assert!(t.elapsed() >= Duration::from_millis(50));
    }

    #[tokio::test]
    async fn pump_halfclose() {
        let (a1, a2) = tokio::io::duplex(1024);
        let (b1, b2) = tokio::io::duplex(1024);
        let (ar, aw) = tokio::io::split(a2);
        let (br, bw) = tokio::io::split(b1);
        let t = tokio::spawn(pump(ar, aw, br, bw));
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut a1r, mut a1w) = tokio::io::split(a1);
        let (mut b2r, mut b2w) = tokio::io::split(b2);
        a1w.write_all(b"ping").await.unwrap();
        a1w.shutdown().await.unwrap();
        let mut got = vec![];
        b2r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");
        b2w.write_all(b"pong").await.unwrap();
        b2w.shutdown().await.unwrap();
        let mut got = vec![];
        a1r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"pong");
        t.await.unwrap().unwrap();
    }
}
