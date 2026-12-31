//! Application orchestration for `cloudflared-rust`.

use crate::args::{self, Command, Opts, VERSION};
use crate::quick::{self, DEFAULT_QUICK_SERVICE};
use crate::validate::{self, expand_tilde, find_default_config};
use cfd_ingress::config::{Config, EdgeList, parse_go_duration};
use cfd_ingress::ingress::{ERR_URL_INCOMPATIBLE, Ingress, OriginRequest};
use cfd_ingress::log::{self, Level};
use cfd_ingress::proxy::Router;
use cfd_ingress::{log_error, log_info, log_warn};
use cfd_protocol::creds::Credentials;
use cfd_protocol::edge::IpVersion;
use cfd_protocol::supervisor::{self, Event, Observer, ProtocolMode, TunnelConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const MAX_GRACE: Duration = Duration::from_secs(180);
const DEFAULT_GRACE: Duration = Duration::from_secs(30);
const DEFAULT_URL: &str = "http://localhost:8080";

pub fn main_entry() -> i32 {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match args::parse_args(raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    match parsed.cmd {
        Command::Help => {
            print!("{}", args::help_text());
            0
        }
        Command::Version { short } => {
            println!("{}", args::version_string(short));
            0
        }
        Command::TunnelIngressValidate { json } => {
            validate::run_validate(parsed.opts.config.as_deref(), json.as_deref())
        }
        Command::Update => {
            eprintln!("update is not supported in cloudflared-rust: this build has no auto-updater; install a new release manually");
            1
        }
        Command::TunnelQuick => run_async(run_quick(parsed.opts)),
        Command::TunnelRun { tunnel } => run_async(run_named(parsed.opts, tunnel)),
    }
}

fn run_async<F: std::future::Future<Output = Result<(), String>>>(fut: F) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start async runtime: {e}");
            return 1;
        }
    };
    match rt.block_on(fut) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn load_config(path: Option<&str>) -> Result<Config, String> {
    if let Some(p) = path {
        let full = expand_tilde(p);
        let text = std::fs::read_to_string(&full).map_err(|e| format!("couldn't read config {}: {e}", full.display()))?;
        let mut c = Config::from_yaml(&text)?;
        c.source = Some(full.display().to_string());
        return Ok(c);
    }
    if let Some(full) = find_default_config() {
        let text = std::fs::read_to_string(&full).map_err(|e| format!("couldn't read config {}: {e}", full.display()))?;
        let mut c = Config::from_yaml(&text)?;
        c.source = Some(full.display().to_string());
        return Ok(c);
    }
    Ok(Config::default())
}

fn apply_loglevel(opts: &Opts, conf: &Config) -> Result<(), String> {
    let lvl = opts.loglevel.as_deref().or(conf.loglevel.as_deref()).unwrap_or("info");
    let parsed = log::parse_level(lvl).ok_or_else(|| format!("invalid --loglevel {lvl:?}"))?;
    log::set_level(parsed);
    Ok(())
}

fn resolve_protocol(opts: &Opts, conf: &Config) -> Result<ProtocolMode, String> {
    let p = opts.protocol.as_deref().or(conf.protocol.as_deref()).unwrap_or("auto");
    ProtocolMode::parse(p).ok_or_else(|| format!("invalid protocol {p:?} (expected auto, quic, or http2)"))
}

fn resolve_ip_version(opts: &Opts, conf: &Config) -> Result<IpVersion, String> {
    let v = opts.edge_ip_version.as_deref().or(conf.edge_ip_version.as_deref()).unwrap_or("auto");
    IpVersion::parse(v).ok_or_else(|| format!("invalid --edge-ip-version {v:?} (expected auto, 4, or 6)"))
}

fn resolve_grace(opts: &Opts, conf: &Config) -> Result<Duration, String> {
    let d = if let Some(s) = &opts.grace_period {
        parse_go_duration(s)?
    } else if let Some(d) = conf.grace_period {
        d.0
    } else {
        DEFAULT_GRACE
    };
    Ok(d.min(MAX_GRACE))
}

fn resolve_edges(opts: &Opts, conf: &Config) -> Result<Vec<SocketAddr>, String> {
    let mut raw = opts.edge.clone();
    if raw.is_empty() {
        match &conf.edge {
            Some(EdgeList::One(s)) => raw.push(s.clone()),
            Some(EdgeList::Many(v)) => raw.extend(v.iter().cloned()),
            None => {}
        }
    }
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let addr: SocketAddr = s.parse().map_err(|e| format!("invalid --edge address {s:?}: {e}"))?;
        out.push(addr);
    }
    Ok(out)
}

fn load_cacert(opts: &Opts, conf: &Config) -> Result<Option<Vec<u8>>, String> {
    let Some(p) = opts.cacert.as_deref().or(conf.cacert.as_deref()) else {
        return Ok(None);
    };
    let full = expand_tilde(p);
    let bytes = std::fs::read(&full).map_err(|e| format!("couldn't read --cacert {}: {e}", full.display()))?;
    Ok(Some(bytes))
}

fn install_signal_handler() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });
    rx
}

fn spawn_metrics(addr: &str, active: Arc<AtomicUsize>, mut shutdown: watch::Receiver<bool>) {
    let addr = addr.to_string();
    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind(&addr).await else {
            log_warn!("Failed to bind metrics listener on {addr}");
            return;
        };
        log_info!("Starting metrics server on http://{addr}/metrics");
        loop {
            tokio::select! {
                _ = shutdown.wait_for(|v| *v) => break,
                res = listener.accept() => {
                    let Ok((mut s, _)) = res else { break };
                    let active = active.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req.split_whitespace().nth(1).unwrap_or("/");
                        let conns = active.load(Ordering::Relaxed);
                        let (status, ctype, body) = match path {
                            "/ready" => {
                                let code = if conns > 0 { "200 OK" } else { "503 Service Unavailable" };
                                let b = format!("{{\"status\":{},\"readyConnections\":{conns}}}\n", if conns > 0 { 200 } else { 503 });
                                (code, "application/json", b)
                            }
                            "/metrics" => {
                                let b = format!("# TYPE cloudflared_tunnel_ha_connections gauge\ncloudflared_tunnel_ha_connections {conns}\n");
                                ("200 OK", "text/plain; version=0.0.4", b)
                            }
                            _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
}

fn metrics_observer(active: Arc<AtomicUsize>) -> Observer {
    Arc::new(move |ev: Event| match ev {
        Event::Registered { .. } => {
            active.fetch_add(1, Ordering::Relaxed);
        }
        Event::ConnectionLost { .. } => {
            let _ = active.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(1)));
        }
        _ => {}
    })
}

async fn run_quick(opts: Opts) -> Result<(), String> {
    let conf = if opts.config.is_some() { load_config(opts.config.as_deref())? } else { Config::default() };
    apply_loglevel(&opts, &conf)?;
    let protocol = resolve_protocol(&opts, &conf)?;
    let edge_ip = resolve_ip_version(&opts, &conf)?;
    let grace = resolve_grace(&opts, &conf)?;
    let edge_override = resolve_edges(&opts, &conf)?;
    let cacert_pem = load_cacert(&opts, &conf)?;
    let url = opts.url.as_deref().or(conf.url.as_deref()).unwrap_or(DEFAULT_URL);
    let defaults = OriginRequest::merged(&OriginRequest::default(), &conf.origin_request);
    let ingress = Ingress::single_catch_all(url, defaults)?;
    let quick_service = opts.quick_service.as_deref().or(conf.quick_service.as_deref()).unwrap_or(DEFAULT_QUICK_SERVICE);

    log_info!(
        "Thank you for trying Cloudflare Tunnel. Doing so, without a Cloudflare account, is a quick way to experiment and try it out. However, be aware that these account-less Tunnels have no uptime guarantee, are subject to the Cloudflare Online Services Terms of Use (https://www.cloudflare.com/website-terms/), and Cloudflare reserves the right to investigate your use of Tunnels for violations of such terms. If you intend to use Tunnels in production you should use a pre-created named tunnel by following: https://developers.cloudflare.com/cloudflare-one/connections/connect-apps"
    );
    log_info!("Requesting new quick Tunnel on trycloudflare.com...");
    let qt = quick::request_quick_tunnel(quick_service, VERSION, cacert_pem.as_deref()).await?;
    quick::print_quick_banner(&qt.hostname);

    let shutdown = install_signal_handler();
    let active = Arc::new(AtomicUsize::new(0));
    if let Some(m) = opts.metrics.as_deref().or(conf.metrics.as_deref()) {
        spawn_metrics(m, active.clone(), shutdown.clone());
    }

    let tcfg = TunnelConfig {
        creds: qt.creds,
        protocol,
        ha: 1,
        edge_ip,
        region: opts.region.or(conf.region).unwrap_or_default(),
        grace,
        retries: opts.retries.or(conf.retries).unwrap_or(5),
        max_edge_addr_retries: opts.max_edge_addr_retries.or(conf.max_edge_addr_retries).unwrap_or(8),
        edge_override,
        cacert_pem,
        version: VERSION.to_string(),
        router: Router::new(ingress),
        local_config: None,
        features: vec![],
        observer: Some(metrics_observer(active)),
    };
    supervisor::run(tcfg, shutdown).await
}

fn resolve_credentials(opts: &Opts, conf: &Config, tunnel_arg: Option<&str>) -> Result<(Credentials, bool), String> {
    // Precedence: --token > --token-file > --credentials-file > config token > config token-file > config credentials-file > auto <tunnelID>.json
    if let Some(tok) = opts.token.as_deref() {
        return Ok((Credentials::from_token(tok)?, true));
    }
    if let Some(p) = opts.token_file.as_deref() {
        let full = expand_tilde(p);
        let tok = std::fs::read_to_string(&full).map_err(|e| format!("couldn't read --token-file {}: {e}", full.display()))?;
        return Ok((Credentials::from_token(&tok)?, true));
    }
    if let Some(p) = opts.credentials_file.as_deref() {
        let full = expand_tilde(p);
        return Ok((Credentials::from_file(&full.to_string_lossy())?, false));
    }
    if let Some(tok) = conf.token.as_deref() {
        return Ok((Credentials::from_token(tok)?, true));
    }
    if let Some(p) = conf.token_file.as_deref() {
        let full = expand_tilde(p);
        let tok = std::fs::read_to_string(&full).map_err(|e| format!("couldn't read token-file {}: {e}", full.display()))?;
        return Ok((Credentials::from_token(&tok)?, true));
    }
    if let Some(p) = conf.credentials_file.as_deref() {
        let full = expand_tilde(p);
        return Ok((Credentials::from_file(&full.to_string_lossy())?, false));
    }
    if let Some(t) = tunnel_arg.or(conf.tunnel.as_deref()) {
        let candidate = expand_tilde(&format!("~/.cloudflared/{t}.json"));
        if candidate.is_file() {
            return Ok((Credentials::from_file(&candidate.to_string_lossy())?, false));
        }
        return Err(format!(
            "credentials file not found for tunnel {t:?} (checked {}); pass --token, --token-file, or --credentials-file",
            candidate.display()
        ));
    }
    Err("tunnel run requires --token, --token-file, --credentials-file, or a config.yml with tunnel credentials".into())
}

fn build_local_config_json(conf: &Config) -> Option<Vec<u8>> {
    if conf.ingress.is_empty() {
        return None;
    }
    let rules: Vec<serde_json::Value> = conf
        .ingress
        .iter()
        .map(|r| {
            let mut m = serde_json::Map::new();
            if !r.hostname.is_empty() {
                m.insert("hostname".into(), serde_json::Value::String(r.hostname.clone()));
            }
            if !r.path.is_empty() {
                m.insert("path".into(), serde_json::Value::String(r.path.clone()));
            }
            m.insert("service".into(), serde_json::Value::String(r.service.clone()));
            if let Ok(ov) = serde_json::to_value(&r.origin_request) {
                if ov.as_object().is_some_and(|o| !o.is_empty()) {
                    m.insert("originRequest".into(), ov);
                }
            }
            serde_json::Value::Object(m)
        })
        .collect();
    let mut top = serde_json::Map::new();
    top.insert("ingress".into(), serde_json::Value::Array(rules));
    if let Ok(ov) = serde_json::to_value(&conf.origin_request) {
        if ov.as_object().is_some_and(|o| !o.is_empty()) {
            top.insert("originRequest".into(), ov);
        }
    }
    serde_json::to_vec(&serde_json::Value::Object(top)).ok()
}

async fn run_named(opts: Opts, tunnel_arg: Option<String>) -> Result<(), String> {
    let conf = load_config(opts.config.as_deref())?;
    apply_loglevel(&opts, &conf)?;
    let protocol = resolve_protocol(&opts, &conf)?;
    let edge_ip = resolve_ip_version(&opts, &conf)?;
    let grace = resolve_grace(&opts, &conf)?;
    let edge_override = resolve_edges(&opts, &conf)?;
    let cacert_pem = load_cacert(&opts, &conf)?;
    let (creds, from_token) = resolve_credentials(&opts, &conf, tunnel_arg.as_deref())?;

    let url_opt = opts.url.as_deref().or(conf.url.as_deref());
    let (ingress, local_config) = if !conf.ingress.is_empty() {
        if url_opt.is_some() {
            return Err(ERR_URL_INCOMPATIBLE.into());
        }
        (Ingress::from_config(&conf)?, build_local_config_json(&conf))
    } else if let Some(u) = url_opt {
        let defaults = OriginRequest::merged(&OriginRequest::default(), &conf.origin_request);
        (Ingress::single_catch_all(u, defaults)?, None)
    } else if from_token {
        (Ingress::default_503(), None)
    } else {
        log_error!("No ingress rules or --url specified in configuration");
        return Err("no ingress rules or --url configured".into());
    };

    let ha = opts.ha_connections.or(conf.ha_connections).unwrap_or(4) as usize;
    let shutdown = install_signal_handler();
    let active = Arc::new(AtomicUsize::new(0));
    if let Some(m) = opts.metrics.as_deref().or(conf.metrics.as_deref()) {
        spawn_metrics(m, active.clone(), shutdown.clone());
    }

    log_info!("Starting tunnel tunnelID={}", creds.tunnel_id_str);
    let _ = Level::Info;
    let tcfg = TunnelConfig {
        creds,
        protocol,
        ha,
        edge_ip,
        region: opts.region.or(conf.region).unwrap_or_default(),
        grace,
        retries: opts.retries.or(conf.retries).unwrap_or(5),
        max_edge_addr_retries: opts.max_edge_addr_retries.or(conf.max_edge_addr_retries).unwrap_or(8),
        edge_override,
        cacert_pem,
        version: VERSION.to_string(),
        router: Router::new(ingress),
        local_config,
        features: vec![],
        observer: Some(metrics_observer(active)),
    };
    supervisor::run(tcfg, shutdown).await
}
