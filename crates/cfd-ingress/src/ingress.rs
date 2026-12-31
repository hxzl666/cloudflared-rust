//! Ingress rule compilation, validation and matching.

use crate::config::{Config, OriginRequestCfg, RuleCfg};
use regex::Regex;
use std::time::Duration;

/// Effective per-rule origin settings after merging defaults.
#[derive(Debug, Clone)]
pub struct OriginRequest {
    pub connect_timeout: Duration,
    pub tls_timeout: Duration,
    pub tcp_keep_alive: Duration,
    pub no_tls_verify: bool,
    pub http_host_header: Option<String>,
    pub origin_server_name: Option<String>,
    pub match_sni_to_host: bool,
    pub ca_pool: Option<String>,
    pub disable_chunked_encoding: bool,
}

impl Default for OriginRequest {
    fn default() -> Self {
        OriginRequest {
            connect_timeout: Duration::from_secs(30),
            tls_timeout: Duration::from_secs(10),
            tcp_keep_alive: Duration::from_secs(30),
            no_tls_verify: false,
            http_host_header: None,
            origin_server_name: None,
            match_sni_to_host: false,
            ca_pool: None,
            disable_chunked_encoding: false,
        }
    }
}

impl OriginRequest {
    pub fn merged(base: &OriginRequest, c: &OriginRequestCfg) -> OriginRequest {
        OriginRequest {
            connect_timeout: c.connect_timeout.map(|d| d.0).unwrap_or(base.connect_timeout),
            tls_timeout: c.tls_timeout.map(|d| d.0).unwrap_or(base.tls_timeout),
            tcp_keep_alive: c.tcp_keep_alive.map(|d| d.0).unwrap_or(base.tcp_keep_alive),
            no_tls_verify: c.no_tls_verify.unwrap_or(base.no_tls_verify),
            http_host_header: c.http_host_header.clone().or_else(|| base.http_host_header.clone()),
            origin_server_name: c.origin_server_name.clone().or_else(|| base.origin_server_name.clone()),
            match_sni_to_host: c.match_sni_to_host.unwrap_or(base.match_sni_to_host),
            ca_pool: c.ca_pool.clone().or_else(|| base.ca_pool.clone()),
            disable_chunked_encoding: c.disable_chunked_encoding.unwrap_or(base.disable_chunked_encoding),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// HTTP(S) origin (ws/wss are mapped to http/https).
    Http { tls: bool, host: String, port: u16 },
    /// Raw TCP origin reached by clients via WebSocket (`tcp://host:port`).
    Tcp { host: String, port: u16 },
    /// Fixed status code reply.
    Status(u16),
    /// HTTP origin over a Unix socket (`unix:/path/to.sock`).
    Unix { path: String },
}

impl Service {
    pub fn describe(&self) -> String {
        match self {
            Service::Http { tls, host, port } => format!("{}://{}:{}", if *tls { "https" } else { "http" }, host, port),
            Service::Tcp { host, port } => format!("tcp://{host}:{port}"),
            Service::Status(c) => format!("http_status:{c}"),
            Service::Unix { path } => format!("unix:{path}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub hostname: String,
    pub punycode_hostname: Option<String>,
    pub path_src: String,
    pub path: Option<Regex>,
    pub service: Service,
    pub origin: OriginRequest,
}

impl Rule {
    fn match_host(pattern: &str, host: &str) -> bool {
        if let Some(suffix) = pattern.strip_prefix('*') {
            if !suffix.is_empty() {
                return host.ends_with(suffix);
            }
        }
        pattern == host
    }

    pub fn matches(&self, host: &str, path: &str) -> bool {
        let host_ok = if self.hostname.is_empty() || self.hostname == "*" {
            true
        } else {
            Self::match_host(&self.hostname, host)
                || self.punycode_hostname.as_deref().is_some_and(|p| Self::match_host(p, host))
        };
        host_ok && self.path.as_ref().is_none_or(|re| re.is_match(path))
    }

    pub fn is_catch_all(&self) -> bool {
        (self.hostname.is_empty() || self.hostname == "*") && self.path_src.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Ingress {
    pub rules: Vec<Rule>,
    pub defaults: OriginRequest,
}

pub const ERR_NO_RULES: &str = "The config file doesn't contain any ingress rules";
const ERR_LAST_NOT_CATCH_ALL: &str = "The last ingress rule must match all URLs (i.e. it should not have a hostname or path filter)";
const ERR_BAD_WILDCARD: &str = "Hostname patterns can have at most one wildcard character (\"*\") and it can only be used for subdomains, e.g. \"*.example.com\"";
const ERR_HOSTNAME_PORT: &str = "Hostname cannot contain a port";
pub const ERR_URL_INCOMPATIBLE: &str = "You can't set the --url flag (or $TUNNEL_URL) when using multiple-origin ingress rules";

/// Strip a `:port` suffix from a Host header value (handles bracketed IPv6).
pub fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    }
}

impl Ingress {
    pub fn from_config(conf: &Config) -> Result<Ingress, String> {
        if conf.ingress.is_empty() {
            return Err(ERR_NO_RULES.into());
        }
        let defaults = OriginRequest::merged(&OriginRequest::default(), &conf.origin_request);
        Self::from_rules(&conf.ingress, defaults)
    }

    pub fn from_rules(rules: &[RuleCfg], defaults: OriginRequest) -> Result<Ingress, String> {
        let total = rules.len();
        let mut out = Vec::with_capacity(total);
        for (i, r) in rules.iter().enumerate() {
            let origin = OriginRequest::merged(&defaults, &r.origin_request);
            let service = parse_service(&r.service)?;
            validate_hostname(r, i, total)?;
            let catch_all = (r.hostname.is_empty() || r.hostname == "*") && r.path.is_empty();
            let punycode = if catch_all {
                None
            } else {
                match idna::domain_to_ascii(&r.hostname) {
                    Ok(p) if p != r.hostname && !p.is_empty() => Some(p),
                    _ => None,
                }
            };
            let path = if r.path.is_empty() {
                None
            } else {
                Some(Regex::new(&r.path).map_err(|e| format!("Rule #{} has an invalid regex: {}", i + 1, e))?)
            };
            out.push(Rule {
                hostname: r.hostname.clone(),
                punycode_hostname: punycode,
                path_src: r.path.clone(),
                path,
                service,
                origin,
            });
        }
        Ok(Ingress { rules: out, defaults })
    }

    /// Single catch-all rule for `--url` quick/named tunnels.
    pub fn single_catch_all(service: &str, defaults: OriginRequest) -> Result<Ingress, String> {
        let rule = RuleCfg { service: service.to_string(), ..Default::default() };
        Self::from_rules(&[rule], defaults)
    }

    /// Default when nothing is configured: 503 to everything.
    pub fn default_503() -> Ingress {
        Ingress::single_catch_all("http_status:503", OriginRequest::default()).expect("static rule")
    }

    /// First matching rule (the validated list always ends with a catch-all).
    pub fn find(&self, host: &str, path: &str) -> Option<&Rule> {
        let host = strip_port(host).to_ascii_lowercase();
        self.rules.iter().find(|r| r.matches(&host, path))
    }

    /// Index of the first matching rule (for `ingress rule` style reporting).
    pub fn find_index(&self, host: &str, path: &str) -> Option<usize> {
        let host = strip_port(host).to_ascii_lowercase();
        self.rules.iter().position(|r| r.matches(&host, path))
    }
}

/// Mirrors whether Go's `net.SplitHostPort` would succeed.
fn split_host_port_ok(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        return rest.find(']').is_some_and(|i| rest[i + 1..].starts_with(':') && !rest[i + 2..].contains(':'));
    }
    s.matches(':').count() == 1
}

fn validate_hostname(r: &RuleCfg, idx: usize, total: usize) -> Result<(), String> {
    if split_host_port_ok(&r.hostname) {
        return Err(ERR_HOSTNAME_PORT.into());
    }
    if r.hostname.rfind('*').is_some_and(|i| i > 0) {
        return Err(ERR_BAD_WILDCARD.into());
    }
    let catch_all = (r.hostname.is_empty() || r.hostname == "*") && r.path.is_empty();
    let last = idx == total - 1;
    if last && !catch_all {
        return Err(ERR_LAST_NOT_CATCH_ALL.into());
    }
    if !last && catch_all {
        return Err(format!(
            "Rule #{} is matching the hostname '{}', but this will match every hostname, meaning the rules which follow it will never be triggered.",
            idx + 1,
            r.hostname
        ));
    }
    Ok(())
}

fn parse_service(s: &str) -> Result<Service, String> {
    if let Some(path) = s.strip_prefix("unix:") {
        if path.is_empty() || !path.starts_with('/') {
            return Err(format!("{s} is an invalid address, unix socket path must be absolute"));
        }
        return Ok(Service::Unix { path: path.to_string() });
    }
    if let Some(code) = s.strip_prefix("http_status:") {
        let n: i64 = code.parse().map_err(|e| format!("invalid HTTP status code: {e}"))?;
        if !(100..=999).contains(&n) {
            return Err(format!("invalid HTTP status code: {n}"));
        }
        return Ok(Service::Status(n as u16));
    }
    let invalid_addr = || format!("{s} is an invalid address, please make sure it has a scheme and a hostname");
    let u = url::Url::parse(s).map_err(|e| {
        if matches!(e, url::ParseError::RelativeUrlWithoutBase | url::ParseError::EmptyHost) {
            invalid_addr()
        } else {
            e.to_string()
        }
    })?;
    let host = u.host_str().unwrap_or("").to_string();
    if host.is_empty() {
        return Err(invalid_addr());
    }
    let after_scheme = s.split_once("://").map(|x| x.1).unwrap_or("");
    if after_scheme.split(['?', '#']).next().unwrap_or("").contains('/') {
        return Err(format!(
            "{s} is an invalid address, ingress rules don't support proxying to a different path on the origin service. The path will be the same as the eyeball request's path"
        ));
    }
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok(match u.scheme() {
        "http" | "ws" => Service::Http { tls: false, host, port: u.port().unwrap_or(80) },
        "https" | "wss" => Service::Http { tls: true, host, port: u.port().unwrap_or(443) },
        "tcp" => Service::Tcp { host, port: u.port().unwrap_or(7864) },
        "ssh" => Service::Tcp { host, port: u.port().unwrap_or(22) },
        "rdp" => Service::Tcp { host, port: u.port().unwrap_or(3389) },
        "smb" => Service::Tcp { host, port: u.port().unwrap_or(445) },
        other => return Err(format!("{s} is an invalid address: scheme {other:?} is not supported by cloudflared-rust")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<Ingress, String> {
        Ingress::from_config(&Config::from_yaml(yaml).unwrap())
    }

    #[test]
    fn valid_multi_rule() {
        let i = parse(
            "ingress:\n  - hostname: a.example.com\n    service: http://localhost:8000\n  - hostname: '*.example.org'\n    path: /api/.*\n    service: https://localhost:8443\n  - hostname: ssh.example.com\n    service: tcp://127.0.0.1:22\n  - service: http_status:404\n",
        )
        .unwrap();
        assert_eq!(i.rules.len(), 4);
        assert_eq!(i.find("a.example.com:443", "/").unwrap().service, Service::Http { tls: false, host: "localhost".into(), port: 8000 });
        assert_eq!(i.find("x.example.org", "/api/v1").unwrap().service, Service::Http { tls: true, host: "localhost".into(), port: 8443 });
        assert_eq!(i.find("x.y.example.org", "/api/v1").unwrap().service.describe(), "https://localhost:8443");
        assert_eq!(i.find("x.example.org", "/other").unwrap().service, Service::Status(404));
        assert_eq!(i.find("ssh.example.com", "/").unwrap().service, Service::Tcp { host: "127.0.0.1".into(), port: 22 });
        assert_eq!(i.find("example.org", "/api/x").unwrap().service, Service::Status(404));
    }

    #[test]
    fn unknown_scheme_rejected() {
        assert!(parse("ingress:\n  - service: ftp://127.0.0.1:21\n").is_err());
        assert!(parse("ingress:\n  - service: unix:/tmp/x.sock\n").is_ok());
    }

    #[test]
    fn invalid_configs() {
        assert_eq!(parse("ingress: []\n").unwrap_err(), ERR_NO_RULES);
        assert!(parse("ingress:\n  - hostname: a.com\n    service: http://x:1\n").unwrap_err().contains("last ingress rule"));
        assert!(parse("ingress:\n  - service: http://x:1\n  - service: http_status:404\n").unwrap_err().contains("Rule #1 is matching"));
        assert_eq!(
            parse("ingress:\n  - hostname: a.com:80\n    service: http://x:1\n  - service: http_status:404\n").unwrap_err(),
            ERR_HOSTNAME_PORT
        );
        assert_eq!(
            parse("ingress:\n  - hostname: a.*.com\n    service: http://x:1\n  - service: http_status:404\n").unwrap_err(),
            ERR_BAD_WILDCARD
        );
        assert!(parse("ingress:\n  - hostname: a.com\n    path: '('\n    service: http://x:1\n  - service: http_status:404\n")
            .unwrap_err()
            .contains("Rule #1 has an invalid regex"));
        assert!(parse("ingress:\n  - hostname: a.com\n    service: http://x:1/path\n  - service: http_status:404\n")
            .unwrap_err()
            .contains("ingress rules don't support proxying to a different path"));
        assert_eq!(
            parse("ingress:\n  - service: http_status:99\n").unwrap_err(),
            "invalid HTTP status code: 99"
        );
        assert!(parse("ingress:\n  - service: localhost:80\n").is_err());
        assert!(parse("ingress:\n  - service: foo\n").unwrap_err().contains("invalid address"));
    }

    #[test]
    fn precedence_and_path_only_rule() {
        let i = parse(
            "ingress:\n  - hostname: a.com\n    service: http://one:1\n  - hostname: a.com\n    service: http://two:2\n  - path: /static\n    service: http://three:3\n  - service: http_status:503\n",
        )
        .unwrap();
        assert_eq!(i.find("a.com", "/").unwrap().service.describe(), "http://one:1");
        assert_eq!(i.find("b.com", "/static/x").unwrap().service.describe(), "http://three:3");
        assert_eq!(i.find("b.com", "/").unwrap().service, Service::Status(503));
    }

    #[test]
    fn strip_port_cases() {
        assert_eq!(strip_port("a.com:443"), "a.com");
        assert_eq!(strip_port("a.com"), "a.com");
        assert_eq!(strip_port("[::1]:80"), "::1");
    }

    #[test]
    fn idna_hostname() {
        let i = parse("ingress:\n  - hostname: bücher.example\n    service: http://x:1\n  - service: http_status:404\n").unwrap();
        assert!(i.find("xn--bcher-kva.example", "/").unwrap().service.describe().starts_with("http://"));
    }
}
