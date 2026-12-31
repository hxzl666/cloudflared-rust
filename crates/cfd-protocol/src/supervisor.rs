//! Supervisor: HA connections, protocol fallback, reconnect backoff and graceful shutdown.

use crate::backoff::Backoff;
use crate::creds::Credentials;
use crate::ctrl::{ConnCtx, ConnError, Inflight, Protocol, RegisteredHook, Shared, host_arch};
use crate::edge::{Edge, IpVersion};
use crate::{h2t, quic};
use cfd_ingress::proxy::Router;
use cfd_ingress::{log_debug, log_error, log_info, log_warn};
use cfd_rpc::rpc::ConnectionDetails;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolMode {
    Auto,
    Quic,
    Http2,
}

impl ProtocolMode {
    pub fn parse(s: &str) -> Option<ProtocolMode> {
        match s {
            "auto" | "" => Some(ProtocolMode::Auto),
            "quic" => Some(ProtocolMode::Quic),
            "http2" => Some(ProtocolMode::Http2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Event {
    Registered { index: u8, location: String, protocol: Protocol, connection_id: String },
    FallbackToHttp2,
    ConnectionLost { index: u8, error: String },
    EdgeAddr { index: u8, addr: SocketAddr },
}

pub type Observer = Arc<dyn Fn(Event) + Send + Sync>;

pub struct TunnelConfig {
    pub creds: Credentials,
    pub protocol: ProtocolMode,
    pub ha: usize,
    pub edge_ip: IpVersion,
    pub region: String,
    pub grace: Duration,
    pub retries: u32,
    pub max_edge_addr_retries: u32,
    pub edge_override: Vec<SocketAddr>,
    pub cacert_pem: Option<Vec<u8>>,
    pub version: String,
    pub router: Arc<Router>,
    pub local_config: Option<Vec<u8>>,
    pub features: Vec<String>,
    pub observer: Option<Observer>,
}

struct SelectorState {
    current: Protocol,
    /// Last successful QUIC registration; fallback is blocked only while
    /// QUIC was recently healthy, not forever after one success.
    quic_ok_at: Option<std::time::Instant>,
    fallback_at: Option<std::time::Instant>,
    /// Single-flight recovery probe in progress: only that one connection
    /// tries QUIC, others stay on HTTP/2 until the probe succeeds.
    probing: bool,
    probing_since: Option<std::time::Instant>,
}

struct Selector {
    mode: ProtocolMode,
    // One lock for all selector state: no lock-ordering hazards.
    state: Mutex<SelectorState>,
    max_failures: u32,
}

const QUIC_HEALTH_WINDOW: Duration = Duration::from_secs(600);
const QUIC_RECOVERY_PROBE: Duration = Duration::from_secs(600);

impl Selector {
    fn new(mode: ProtocolMode, max_failures: u32) -> Selector {
        let cur = if mode == ProtocolMode::Http2 { Protocol::Http2 } else { Protocol::Quic };
        Selector {
            mode,
            state: Mutex::new(SelectorState { current: cur, quic_ok_at: None, fallback_at: None, probing: false, probing_since: None }),
            max_failures,
        }
    }
    fn current(&self) -> Protocol {
        let mut st = self.state.lock().unwrap();
        // Recovery probe: after a while on HTTP/2, let one connection try QUIC again.
        // A probe lease expires so a cancelled probe connection cannot
        // block QUIC recovery forever.
        if st.probing && st.probing_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(120)) {
            st.probing = false;
            st.probing_since = None;
            st.fallback_at = Some(std::time::Instant::now());
        }
        if self.mode == ProtocolMode::Auto && st.current == Protocol::Http2 && !st.probing {
            let probe_due = st
                .fallback_at
                .map(|t| t.elapsed() >= QUIC_RECOVERY_PROBE)
                .unwrap_or(false);
            if probe_due {
                st.probing = true;
                st.probing_since = Some(std::time::Instant::now());
                return Protocol::Quic;
            }
        }
        st.current
    }
    fn note_quic_ok(&self) {
        let mut st = self.state.lock().unwrap();
        st.quic_ok_at = Some(std::time::Instant::now());
        st.probing = false;
        st.probing_since = None;
        st.fallback_at = None;
        if self.mode == ProtocolMode::Auto {
            st.current = Protocol::Quic;
        }
    }
    /// Returns true if the selector just switched to HTTP/2.
    fn maybe_fallback(&self, failures: u32, quic_broken: bool) -> bool {
        if self.mode != ProtocolMode::Auto {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        let recently_healthy = st
            .quic_ok_at
            .is_some_and(|t| t.elapsed() < QUIC_HEALTH_WINDOW);
        if recently_healthy && !quic_broken && failures < self.max_failures && !st.probing {
            return false;
        }
        // A failed recovery probe ends immediately and re-arms the window,
        // regardless of the ordinary failure threshold.
        if failures >= self.max_failures || quic_broken || st.probing {
            let was_probing = st.probing;
            st.probing = false;
            st.probing_since = None;
            if st.current == Protocol::Quic || was_probing {
                st.current = Protocol::Http2;
                st.fallback_at = Some(std::time::Instant::now());
                return true;
            }
        }
        false
    }
}

fn emit(o: &Option<Observer>, e: Event) {
    if let Some(o) = o {
        o(e);
    }
}

/// Run the tunnel until `shutdown` flips to `true` and all connections have drained.
pub async fn run(cfg: TunnelConfig, shutdown: watch::Receiver<bool>) -> Result<(), String> {
    let cfg = Arc::new(cfg);
    let mut client_id = [0u8; 16];
    for b in client_id.iter_mut() {
        *b = rand::random();
    }
    // UUIDv4 bits
    client_id[6] = (client_id[6] & 0x0f) | 0x40;
    client_id[8] = (client_id[8] & 0x3f) | 0x80;

    let shared = Arc::new(Shared {
        creds: cfg.creds.clone(),
        version: cfg.version.clone(),
        client_id,
        features: cfg.features.clone(),
        arch: host_arch(),
        router: cfg.router.clone(),
        local_config: cfg.local_config.clone(),
        grace: cfg.grace,
    });

    // Edge discovery with supervisor-level backoff.
    let mut sb = Backoff::new(Duration::from_secs(10), cfg.retries);
    let mut sd = shutdown.clone();
    let edge = loop {
        let attempt = if !cfg.edge_override.is_empty() {
            Ok(Edge::from_static(cfg.edge_override.clone(), cfg.edge_ip))
        } else {
            let region = if !cfg.region.is_empty() { cfg.region.clone() } else { cfg.creds.endpoint.clone() };
            if !cfg.region.is_empty() && !cfg.creds.endpoint.is_empty() {
                return Err("region provided in both --region and the tunnel credentials/token; use only one".into());
            }
            tokio::select! {
                r = Edge::discover(&region, cfg.edge_ip) => r,
                _ = sd.wait_for(|v| *v) => return Ok(()),
            }
        };
        match attempt {
            Ok(e) => break e,
            Err(e) => {
                log_error!("Failed to discover Cloudflare edge: {e}");
                let w = sb.next_wait();
                log_info!("Retrying edge discovery in {:?}", w);
                tokio::select! {
                    _ = tokio::time::sleep(w) => {}
                    _ = sd.changed() => { if *sd.borrow() { return Ok(()); } }
                }
            }
        }
    };
    let edge = Arc::new(Mutex::new(edge));
    let selector = Arc::new(Selector::new(cfg.protocol, cfg.max_edge_addr_retries));
    let (c0_tx, mut c0_rx) = watch::channel(false);
    let c0_tx = Arc::new(c0_tx);

    let hook: RegisteredHook = {
        let sel = selector.clone();
        let obs = cfg.observer.clone();
        let c0 = c0_tx.clone();
        Arc::new(move |index: u8, d: &ConnectionDetails, p: Protocol| {
            if p == Protocol::Quic {
                sel.note_quic_ok();
            }
            let id = crate::creds::format_uuid(&d.uuid);
            log_info!(
                "Registered tunnel connection connIndex={index} connection={id} location={} protocol={}",
                d.location_name,
                p.as_str()
            );
            emit(&obs, Event::Registered { index, location: d.location_name.clone(), protocol: p, connection_id: id });
            if index == 0 {
                let _ = c0.send(true);
            }
        })
    };

    let ha = cfg.ha.max(1).min(255);
    let mut set = JoinSet::new();
    let mk = |index: u8| {
        let (cfg, shared, edge, selector, hook, shutdown) =
            (cfg.clone(), shared.clone(), edge.clone(), selector.clone(), hook.clone(), shutdown.clone());
        conn_loop(index, cfg, shared, edge, selector, hook, shutdown)
    };
    set.spawn(mk(0));

    // Start 1..N-1 once connection 0 registered, staggered by 1s.
    let mut sd = shutdown.clone();
    let started = tokio::select! {
        r = c0_rx.wait_for(|v| *v) => r.is_ok(),
        _ = sd.wait_for(|v| *v) => false,
    };
    if started && ha > 1 {
        for i in 1..ha {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = sd.wait_for(|v| *v) => break,
            }
            if *shutdown.borrow() {
                break;
            }
            set.spawn(mk(i as u8));
        }
    }

    // Wait for shutdown, then for all connection loops to drain.
    let mut sd = shutdown.clone();
    let _ = sd.wait_for(|v| *v).await;
    log_info!("Initiating graceful shutdown");
    let limit = cfg.grace + Duration::from_secs(10);
    let _ = tokio::time::timeout(limit, async { while set.join_next().await.is_some() {} }).await;
    set.abort_all();
    log_info!("Tunnel shutdown complete");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn conn_loop(
    index: u8,
    cfg: Arc<TunnelConfig>,
    shared: Arc<Shared>,
    edge: Arc<Mutex<Edge>>,
    selector: Arc<Selector>,
    hook: RegisteredHook,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(1), cfg.retries);
    let mut failures = 0u32;
    let mut attempts = 0u8;
    let mut rotate = false;
    let tls_pem = cfg.cacert_pem.clone();
    let mut last_addrs: HashMap<u8, SocketAddr> = HashMap::new();
    loop {
        if *shutdown.borrow() {
            return;
        }
        let addr = edge.lock().unwrap().addr_for(index, rotate);
        rotate = false;
        let Some(addr) = addr else {
            log_error!("No edge address available for connIndex={index}");
            if sleep_or_shutdown(backoff.next_wait(), &mut shutdown).await {
                return;
            }
            continue;
        };
        if last_addrs.insert(index, addr) != Some(addr) {
            emit(&cfg.observer, Event::EdgeAddr { index, addr });
        }
        let proto = selector.current();
        let registered = Arc::new(AtomicBool::new(false));
        let hook2: RegisteredHook = {
            let (h, r) = (hook.clone(), registered.clone());
            Arc::new(move |i, d, p| {
                r.store(true, Ordering::SeqCst);
                h(i, d, p)
            })
        };
        let ctx = ConnCtx {
            shared: shared.clone(),
            index,
            attempts,
            protocol: proto,
            shutdown: shutdown.clone(),
            inflight: Arc::new(Inflight::default()),
            on_registered: hook2,
            tls_roots_pem: tls_pem.clone(),
        };
        log_info!("Connecting to edge connIndex={index} addr={addr} protocol={}", proto.as_str());
        let started = Instant::now();
        let res = match proto {
            Protocol::Quic => quic::serve(addr, ctx).await,
            Protocol::Http2 => h2t::serve(addr, ctx).await,
        };
        let err = match res {
            Ok(()) => return,
            Err(e) => e,
        };
        if *shutdown.borrow() {
            return;
        }
        log_warn!("Connection terminated connIndex={index} error={err}");
        emit(&cfg.observer, Event::ConnectionLost { index, error: err.to_string() });
        let was_registered = registered.load(Ordering::SeqCst);
        if was_registered && started.elapsed() > Duration::from_secs(10) {
            backoff.reset();
            failures = 0;
        }
        let mut wait: Option<Duration> = None;
        match &err {
            e if e.is_rate_limited() => {
                log_error!("Connection slot {index} stopped: rate limited by the edge");
                return;
            }
            ConnError::Register { should_retry: false, cause, .. } => {
                log_error!("Registration permanently rejected for connIndex={index}: {cause}");
                return;
            }
            ConnError::Register { retry_after, .. } => {
                rotate = e_dup(&err);
                if !retry_after.is_zero() {
                    wait = Some(*retry_after);
                }
            }
            ConnError::Dial { ipv6, .. } => {
                if *ipv6 {
                    edge.lock().unwrap().note_ipv6_failure();
                }
                rotate = true;
                failures += 1;
                if proto == Protocol::Quic && selector.maybe_fallback(failures, false) {
                    log_warn!("Too many QUIC failures; falling back to HTTP/2");
                    emit(&cfg.observer, Event::FallbackToHttp2);
                    backoff.reset();
                    failures = 0;
                    continue;
                }
            }
            ConnError::QuicBroken(_) => {
                failures += 1;
                rotate = true;
                if proto == Protocol::Quic && selector.maybe_fallback(failures, true) {
                    log_warn!("QUIC appears to be blocked or broken; falling back to HTTP/2");
                    emit(&cfg.observer, Event::FallbackToHttp2);
                    backoff.reset();
                    failures = 0;
                    continue;
                }
            }
            ConnError::Closed(_) | ConnError::Rpc(_) => {
                if !was_registered {
                    failures += 1;
                    rotate = true;
                }
            }
        }
        attempts = attempts.saturating_add(1);
        let w = wait.unwrap_or_else(|| backoff.next_wait());
        log_info!("Retrying connection in {:?} connIndex={index}", w);
        log_debug!("failures={failures} rotate={rotate}");
        if sleep_or_shutdown(w, &mut shutdown).await {
            return;
        }
    }
}

fn e_dup(e: &ConnError) -> bool {
    e.is_dup_conn()
}

/// Sleep; returns true if shutdown was requested meanwhile.
async fn sleep_or_shutdown(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => {}
        _ = shutdown.wait_for(|v| *v) => return true,
    }
    *shutdown.borrow()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_fallback_rules() {
        let s = Selector::new(ProtocolMode::Auto, 8);
        assert_eq!(s.current(), Protocol::Quic);
        assert!(!s.maybe_fallback(7, false));
        assert!(s.maybe_fallback(8, false));
        assert_eq!(s.current(), Protocol::Http2);
        let s = Selector::new(ProtocolMode::Auto, 8);
        assert!(s.maybe_fallback(1, true));
        // recently-healthy QUIC blocks soft fallback, but broken QUIC still falls back
        let s = Selector::new(ProtocolMode::Auto, 8);
        s.note_quic_ok();
        assert!(!s.maybe_fallback(1, false));
        assert!(s.maybe_fallback(100, false));
        assert_eq!(s.current(), Protocol::Http2);
        // recovery probe: after the probe window on HTTP/2, current() lets
        // new connections try QUIC once; a failed probe falls back again
        // and re-arms the window (no flapping within a window).
        let s = Selector::new(ProtocolMode::Auto, 8);
        assert!(s.maybe_fallback(8, false));
        assert_eq!(s.current(), Protocol::Http2);
        s.state.lock().unwrap().fallback_at =
            Some(std::time::Instant::now() - QUIC_RECOVERY_PROBE - std::time::Duration::from_secs(1));
        assert_eq!(s.current(), Protocol::Quic);
        // single-flight: other new connections stay on HTTP/2 during probe
        assert_eq!(s.current(), Protocol::Http2);
        assert!(s.maybe_fallback(8, false));
        assert_eq!(s.current(), Protocol::Http2);
        // probe success switches everyone back to QUIC
        s.state.lock().unwrap().fallback_at =
            Some(std::time::Instant::now() - QUIC_RECOVERY_PROBE - std::time::Duration::from_secs(1));
        assert_eq!(s.current(), Protocol::Quic);
        s.note_quic_ok();
        assert_eq!(s.current(), Protocol::Quic);
        // expired health record no longer blocks soft fallback
        let s = Selector::new(ProtocolMode::Auto, 8);
        s.state.lock().unwrap().quic_ok_at =
            Some(std::time::Instant::now() - QUIC_HEALTH_WINDOW - std::time::Duration::from_secs(1));
        assert!(s.maybe_fallback(8, false));
        assert_eq!(s.current(), Protocol::Http2);
        // explicit modes never switch
        let s = Selector::new(ProtocolMode::Quic, 8);
        assert!(!s.maybe_fallback(100, true));
        assert_eq!(Selector::new(ProtocolMode::Http2, 8).current(), Protocol::Http2);
    }

    #[test]
    fn mode_parse() {
        assert_eq!(ProtocolMode::parse("auto"), Some(ProtocolMode::Auto));
        assert_eq!(ProtocolMode::parse("quic"), Some(ProtocolMode::Quic));
        assert_eq!(ProtocolMode::parse("http2"), Some(ProtocolMode::Http2));
        assert_eq!(ProtocolMode::parse("h3"), None);
    }
}
