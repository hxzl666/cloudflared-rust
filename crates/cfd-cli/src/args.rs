//! CLI argument parsing for `cloudflared-rust`.
//!
//! Mirrors official `cloudflared` command/flag layout (flags may appear before or
//! after subcommands, with `--flag value` or `--flag=value`).

use std::env;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version { short: bool },
    Help,
    TunnelQuick,
    TunnelRun { tunnel: Option<String> },
    TunnelIngressValidate { json: Option<String> },
    Update,
}

#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub config: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub credentials_file: Option<String>,
    pub url: Option<String>,
    pub protocol: Option<String>,
    pub loglevel: Option<String>,
    pub ha_connections: Option<u32>,
    pub edge_ip_version: Option<String>,
    pub region: Option<String>,
    pub grace_period: Option<String>,
    pub retries: Option<u32>,
    pub max_edge_addr_retries: Option<u32>,
    pub quick_service: Option<String>,
    pub cacert: Option<String>,
    pub edge: Vec<String>,
    pub metrics: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Parsed {
    pub cmd: Command,
    pub opts: Opts,
}

fn env_nonempty(k: &str) -> Option<String> {
    env::var(k).ok().filter(|v| !v.is_empty())
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, String> {
    let raw: Vec<String> = args.into_iter().collect();
    let mut opts = Opts::default();
    let mut positionals: Vec<String> = Vec::new();
    let mut short_ver = false;
    let mut want_ver = false;
    let mut want_help = false;
    let mut validate_json: Option<String> = None;

    let mut i = 0usize;
    while i < raw.len() {
        let a = &raw[i];
        if a == "--" {
            positionals.extend(raw[i + 1..].iter().cloned());
            break;
        }
        if !a.starts_with('-') || a == "-" {
            positionals.push(a.clone());
            i += 1;
            continue;
        }

        // Boolean flags
        match a.as_str() {
            "-h" | "--help" => {
                want_help = true;
                i += 1;
                continue;
            }
            "-v" | "-V" | "--version" => {
                want_ver = true;
                i += 1;
                continue;
            }
            "--no-autoupdate" => {
                // Compatibility no-op: this build has no auto-updater (upstream flag).
                i += 1;
                continue;
            }
            "-s" | "--short" => {
                short_ver = true;
                i += 1;
                continue;
            }
            _ => {}
        }

        // Split `--flag=value` or take next arg as value.
        let (flag, val) = if let Some((k, v)) = a.split_once('=') {
            (k, v.to_string())
        } else {
            i += 1;
            let v = raw.get(i).ok_or_else(|| format!("flag needs an argument: {a}"))?.clone();
            (a.as_str(), v)
        };

        match flag {
            "--config" => opts.config = Some(val),
            "--token" => opts.token = Some(val),
            "--token-file" => opts.token_file = Some(val),
            "--credentials-file" | "--cred-file" => opts.credentials_file = Some(val),
            "--url" => opts.url = Some(val),
            "-p" | "--protocol" => opts.protocol = Some(val),
            "--loglevel" => opts.loglevel = Some(val),
            "--ha-connections" => {
                opts.ha_connections = Some(val.parse::<u32>().map_err(|_| format!("invalid --ha-connections value: {val}"))?);
            }
            "--edge-ip-version" => opts.edge_ip_version = Some(val),
            "--region" => opts.region = Some(val),
            "--grace-period" => opts.grace_period = Some(val),
            "--retries" => {
                opts.retries = Some(val.parse::<u32>().map_err(|_| format!("invalid --retries value: {val}"))?);
            }
            "--max-edge-addr-retries" => {
                opts.max_edge_addr_retries =
                    Some(val.parse::<u32>().map_err(|_| format!("invalid --max-edge-addr-retries value: {val}"))?);
            }
            "--quick-service" => opts.quick_service = Some(val),
            "--cacert" => opts.cacert = Some(val),
            "--edge" => opts.edge.push(val),
            "--metrics" => opts.metrics = Some(val),
            "-j" | "--json" => validate_json = Some(val),
            _ => return Err(format!("flag provided but not defined: {flag}")),
        }
        i += 1;
    }

    // Apply environment variable fallbacks when CLI flags were not explicitly provided.
    if opts.token.is_none() {
        opts.token = env_nonempty("TUNNEL_TOKEN");
    }
    if opts.token_file.is_none() {
        opts.token_file = env_nonempty("TUNNEL_TOKEN_FILE");
    }
    if opts.credentials_file.is_none() {
        opts.credentials_file = env_nonempty("TUNNEL_CRED_FILE");
    }
    if opts.url.is_none() {
        opts.url = env_nonempty("TUNNEL_URL");
    }
    if opts.protocol.is_none() {
        opts.protocol = env_nonempty("TUNNEL_TRANSPORT_PROTOCOL");
    }
    if opts.loglevel.is_none() {
        opts.loglevel = env_nonempty("TUNNEL_LOGLEVEL");
    }
    if opts.edge_ip_version.is_none() {
        opts.edge_ip_version = env_nonempty("TUNNEL_EDGE_IP_VERSION");
    }
    if opts.region.is_none() {
        opts.region = env_nonempty("TUNNEL_REGION");
    }
    if opts.grace_period.is_none() {
        opts.grace_period = env_nonempty("TUNNEL_GRACE_PERIOD");
    }
    if opts.retries.is_none() {
        if let Some(v) = env_nonempty("TUNNEL_RETRIES") {
            opts.retries = Some(v.parse::<u32>().map_err(|_| format!("invalid TUNNEL_RETRIES value: {v}"))?);
        }
    }
    if opts.metrics.is_none() {
        opts.metrics = env_nonempty("TUNNEL_METRICS");
    }
    if validate_json.is_none() {
        validate_json = env_nonempty("TUNNEL_INGRESS_VALIDATE_JSON");
    }

    if want_help {
        return Ok(Parsed { cmd: Command::Help, opts });
    }
    if want_ver {
        return Ok(Parsed { cmd: Command::Version { short: short_ver }, opts });
    }

    let pos: Vec<&str> = positionals.iter().map(|s| s.as_str()).collect();
    let cmd = match pos.as_slice() {
        [] => Command::Help,
        ["version"] => Command::Version { short: short_ver },
        ["update"] => Command::Update,
        ["update", extra, ..] => return Err(format!("unexpected argument {extra:?} for update")),
        ["help", ..] => Command::Help,
        ["tunnel"] => Command::TunnelQuick,
        ["tunnel", "run"] => Command::TunnelRun { tunnel: None },
        ["tunnel", "run", t] => Command::TunnelRun { tunnel: Some((*t).to_string()) },
        ["tunnel", "ingress", "validate"] => Command::TunnelIngressValidate { json: validate_json },
        ["tunnel", "ingress", "validate", extra, ..] => {
            return Err(format!("unexpected argument {extra:?} for tunnel ingress validate"));
        }
        other => return Err(format!("unknown command: {}", other.join(" "))),
    };
    Ok(Parsed { cmd, opts })
}

pub fn version_string(short: bool) -> String {
    if short {
        VERSION.to_string()
    } else {
        format!("cloudflared version {VERSION} (built cloudflared-rust)")
    }
}

pub fn help_text() -> &'static str {
    "cloudflared-rust - Cloudflare Tunnel client (Rust v0.1.0)\n\
\n\
USAGE:\n\
    cloudflared-rust [GLOBAL OPTIONS] COMMAND [COMMAND OPTIONS]\n\
\n\
COMMANDS:\n\
    tunnel [--url URL]              Start a quick tunnel (trycloudflare.com)\n\
    tunnel run [TUNNEL]             Run a named tunnel (--token, --token-file, or config.yml)\n\
    tunnel ingress validate         Validate ingress rules from config.yml, --json, or stdin\n\
    version [--short]               Print the version\n    update                          Not supported in cloudflared-rust (no auto-updater)\n\
\n\
OPTIONS:\n\
    --config PATH                   YAML config file path\n\
    --token TOKEN                   Connector token (env: TUNNEL_TOKEN)\n\
    --token-file PATH               File containing connector token (env: TUNNEL_TOKEN_FILE)\n\
    --credentials-file PATH         Credentials JSON file (env: TUNNEL_CRED_FILE)\n\
    --url URL                       Origin URL for quick/single-origin tunnel (env: TUNNEL_URL)\n\
    -p, --protocol PROTO            auto, quic, or http2 (default: auto)\n\
    --loglevel LEVEL                debug, info, warn, error, fatal (default: info)\n\
    --ha-connections N              Number of edge connections (default: 4; 1 for quick)\n\
    --edge-ip-version VER           auto, 4, or 6 (default: auto)\n\
    --region REGION                 Regional edge SRV prefix\n\
    --grace-period DUR              Graceful shutdown drain timeout (default: 30s, max: 3m)\n\
    --retries N                     Reconnect backoff exponent cap (default: 5)\n\
    --quick-service URL             Quick tunnel API base URL (default: https://api.trycloudflare.com)\n\
    --cacert PATH                   Custom root CA PEM file for edge TLS\n\
    --edge ADDR                     Explicit edge address override (repeatable)\n\
    --metrics ADDR                  Optional HTTP /metrics and /ready listen address\n\
    --no-autoupdate                 Accepted for compatibility (no auto-updater)\n    -v, -V, --version               Print the version\n\
    -h, --help                      Show help\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parse_version_flags() {
        assert_eq!(parse_args(s(&["--version"])).unwrap().cmd, Command::Version { short: false });
        assert_eq!(parse_args(s(&["-v"])).unwrap().cmd, Command::Version { short: false });
        assert_eq!(parse_args(s(&["version", "--short"])).unwrap().cmd, Command::Version { short: true });
        assert_eq!(parse_args(s(&["version", "-s"])).unwrap().cmd, Command::Version { short: true });
    }

    #[test]
    fn parse_no_autoupdate_and_update() {
        assert_eq!(parse_args(s(&["--no-autoupdate", "tunnel", "run"])).unwrap().cmd, Command::TunnelRun { tunnel: None });
        assert_eq!(parse_args(s(&["tunnel", "run", "--no-autoupdate"])).unwrap().cmd, Command::TunnelRun { tunnel: None });
        assert_eq!(parse_args(s(&["update"])).unwrap().cmd, Command::Update);
        assert!(parse_args(s(&["update", "extra"])).is_err());
        assert!(parse_args(s(&["--no-autoupdate", "update", "extra"])).is_err());
    }

    #[test]
    fn parse_tunnel_variants() {
        let p = parse_args(s(&["tunnel", "--url", "http://127.0.0.1:8080", "-p", "http2"])).unwrap();
        assert_eq!(p.cmd, Command::TunnelQuick);
        assert_eq!(p.opts.url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(p.opts.protocol.as_deref(), Some("http2"));

        let p = parse_args(s(&["--config=/tmp/c.yml", "tunnel", "run", "--token", "abc"])).unwrap();
        assert_eq!(p.cmd, Command::TunnelRun { tunnel: None });
        assert_eq!(p.opts.config.as_deref(), Some("/tmp/c.yml"));
        assert_eq!(p.opts.token.as_deref(), Some("abc"));

        let p = parse_args(s(&["tunnel", "run", "my-tunnel"])).unwrap();
        assert_eq!(p.cmd, Command::TunnelRun { tunnel: Some("my-tunnel".into()) });

        let p = parse_args(s(&["tunnel", "ingress", "validate", "--json", "{}"])).unwrap();
        assert_eq!(p.cmd, Command::TunnelIngressValidate { json: Some("{}".into()) });
    }

    #[test]
    fn rejects_unknown_flag_or_cmd() {
        assert!(parse_args(s(&["--nope"])).is_err());
        assert!(parse_args(s(&["tunnel", "bogus"])).is_err());
    }
}
