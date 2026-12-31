//! Configuration file model (`config.yml` subset) shared by the CLI and ingress compiler.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Duration accepting Go-style strings (`"30s"`, `"1m30s"`) or numbers (seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dur(pub Duration);

pub fn parse_go_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        if end == 0 {
            return Err(format!("invalid duration {s:?}"));
        }
        let num: f64 = rest[..end].parse().map_err(|_| format!("invalid duration {s:?}"))?;
        rest = &rest[end..];
        let uend = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let unit = &rest[..uend];
        rest = &rest[uend..];
        let mult = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "" => return Err(format!("missing unit in duration {s:?}")),
            u => return Err(format!("unknown unit {u:?} in duration {s:?}")),
        };
        total += num * mult;
    }
    Ok(Duration::from_secs_f64(total))
}

impl Serialize for Dur {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&format!("{}s", self.0.as_secs_f64()))
    }
}

impl<'de> Deserialize<'de> for Dur {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = Dur;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a duration string like \"30s\" or a number of seconds")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Dur, E> {
                parse_go_duration(v).map(Dur).map_err(E::custom)
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Dur, E> {
                Ok(Dur(Duration::from_secs(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Dur, E> {
                Ok(Dur(Duration::from_secs(v.max(0) as u64)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Dur, E> {
                Ok(Dur(Duration::from_secs_f64(v.max(0.0))))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct OriginRequestCfg {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "connectTimeout")]
    pub connect_timeout: Option<Dur>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "tlsTimeout")]
    pub tls_timeout: Option<Dur>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "tcpKeepAlive")]
    pub tcp_keep_alive: Option<Dur>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "noHappyEyeballs")]
    pub no_happy_eyeballs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "keepAliveConnections")]
    pub keep_alive_connections: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "keepAliveTimeout")]
    pub keep_alive_timeout: Option<Dur>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "httpHostHeader")]
    pub http_host_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "originServerName")]
    pub origin_server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "matchSNItoHost")]
    pub match_sni_to_host: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "caPool")]
    pub ca_pool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "noTLSVerify")]
    pub no_tls_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "disableChunkedEncoding")]
    pub disable_chunked_encoding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "http2Origin")]
    pub http2_origin: Option<bool>,
}

pub const ORIGIN_REQUEST_KEYS: &[&str] = &[
    "connectTimeout",
    "tlsTimeout",
    "tcpKeepAlive",
    "noHappyEyeballs",
    "keepAliveConnections",
    "keepAliveTimeout",
    "httpHostHeader",
    "originServerName",
    "matchSNItoHost",
    "caPool",
    "noTLSVerify",
    "disableChunkedEncoding",
    "bastionMode",
    "proxyAddress",
    "proxyPort",
    "proxyType",
    "ipRules",
    "http2Origin",
    "access",
];

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RuleCfg {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service: String,
    #[serde(default, rename = "originRequest")]
    pub origin_request: OriginRequestCfg,
}

const RULE_KEYS: &[&str] = &["hostname", "path", "service", "originRequest"];

/// Top-level configuration subset (unknown keys are tolerated; see [`Config::unknown_keys`]).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    pub tunnel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "credentials-file")]
    pub credentials_file: Option<String>,
    #[serde(default)]
    pub ingress: Vec<RuleCfg>,
    pub protocol: Option<String>,
    pub loglevel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "ha-connections")]
    pub ha_connections: Option<u32>,
    #[serde(default, rename = "originRequest")]
    pub origin_request: OriginRequestCfg,
    pub url: Option<String>,
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "token-file")]
    pub token_file: Option<String>,
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "edge-ip-version")]
    pub edge_ip_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "grace-period")]
    pub grace_period: Option<Dur>,
    pub retries: Option<u32>,
    pub metrics: Option<String>,
    #[serde(rename = "no-autoupdate")]
    pub no_autoupdate: Option<bool>,
    #[serde(rename = "autoupdate-freq")]
    pub autoupdate_freq: Option<Dur>,
    pub cacert: Option<String>,
    #[serde(rename = "max-edge-addr-retries")]
    pub max_edge_addr_retries: Option<u32>,
    #[serde(rename = "quick-service")]
    pub quick_service: Option<String>,
    pub edge: Option<EdgeList>,
    #[serde(skip)]
    pub source: Option<String>,
}

/// `edge:` may be a single address or a list.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum EdgeList {
    One(String),
    Many(Vec<String>),
}

/// Top-level keys that official cloudflared understands (flags are valid config keys).
const KNOWN_TOP_LEVEL: &[&str] = &[
    "tunnel", "credentials-file", "ingress", "protocol", "loglevel", "ha-connections", "originRequest", "url", "token",
    "token-file", "region", "edge-ip-version", "grace-period", "retries", "metrics", "cacert", "edge", "warp-routing", "autoupdate-freq",
    "logfile", "log-directory", "transport-loglevel", "no-autoupdate", "origincert", "pidfile",
    "max-edge-addr-retries", "quick-service", "label", "tag", "management-diagnostics", "post-quantum", "name",
    "hostname", "no-tls-verify", "http-host-header", "proxy-dns", "edge-bind-address", "features", "rpc-timeout",
    "write-stream-timeout", "dial-edge-timeout", "api-url", "trace-output", "is-autoupdated", "overwrite-dns",
];

/// Known upstream keys this build does not implement: setting them must fail
/// loudly instead of being silently ignored (no fake parameters).
const UNSUPPORTED_TOP_LEVEL: &[&str] = &[
    "warp-routing", "autoupdate-freq", "logfile", "log-directory", "transport-loglevel", "origincert", "pidfile",
    "label", "tag", "management-diagnostics", "post-quantum", "proxy-dns", "edge-bind-address",
    "features", "rpc-timeout", "write-stream-timeout", "dial-edge-timeout", "api-url",
    "trace-output", "is-autoupdated", "overwrite-dns", "hostname", "no-tls-verify", "http-host-header", "name",
];
const UNSUPPORTED_ORIGIN_KEYS: &[&str] = &[
    "noHappyEyeballs", "keepAliveConnections", "keepAliveTimeout", "http2Origin",
    "bastionMode", "proxyAddress", "proxyPort", "proxyType", "ipRules", "access",
];

pub fn unsupported_keys(raw: &serde_yaml_ng::Value) -> Vec<String> {
    let mut out = Vec::new();
    let _ = validate_unsupported(raw, &mut out);
    out
}

fn check_lenient_raw(raw: &serde_yaml_ng::Value) -> Result<(), String> {
    if !raw.is_null() && raw.as_mapping().is_none() {
        return Err("config root must be a mapping".into());
    }
    let unsupported = unsupported_keys(raw);
    if !unsupported.is_empty() {
        return Err(unsupported.join("; "));
    }
    Ok(())
}

fn validate_raw(raw: &serde_yaml_ng::Value) -> Result<(), String> {
    if !raw.is_null() && raw.as_mapping().is_none() {
        return Err("config root must be a mapping".into());
    }
    let unknown = unknown_keys(raw);
    if !unknown.is_empty() {
        return Err(unknown.join("; "));
    }
    let mut out = Vec::new();
    validate_unsupported(raw, &mut out)?;
    if !out.is_empty() {
        return Err(out.join("; "));
    }
    Ok(())
}

fn validate_unsupported(raw: &serde_yaml_ng::Value, out: &mut Vec<String>) -> Result<(), String> {
    let Some(map) = raw.as_mapping() else { return Ok(()) };
    for (k, v) in map {
        let Some(key) = k.as_str() else { continue };
        if key == "no-autoupdate" && v.as_bool() == Some(false) {
            out.push("config field no-autoupdate: false is not supported by cloudflared-rust (no auto-updater)".into());
        }
        if UNSUPPORTED_TOP_LEVEL.contains(&key) && !v.is_null() {
            out.push(format!("config field {key} is not supported by cloudflared-rust"));
        }
        let mut check_origin = |ov: &serde_yaml_ng::Value, ctx: &str| -> Result<(), String> {
            if let Some(m) = ov.as_mapping() {
                for ok in m.keys() {
                    if let Some(n) = ok.as_str() {
                        if UNSUPPORTED_ORIGIN_KEYS.contains(&n) {
                            out.push(format!("{ctx}.{n} is not supported by cloudflared-rust"));
                        }
                    }
                }
            }
            Ok(())
        };
        match key {
            "originRequest" => check_origin(v, "originRequest")?,
            "ingress" => {
                if let Some(rules) = v.as_sequence() {
                    for (i, r) in rules.iter().enumerate() {
                        if let Some(ov) = r.as_mapping().and_then(|m| m.get(serde_yaml_ng::Value::String("originRequest".into()))) {
                            check_origin(ov, &format!("ingress[{i}].originRequest"))?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl Config {
    pub fn from_yaml(text: &str) -> Result<Config, String> {
        if text.trim().is_empty() {
            return Ok(Config::default());
        }
        let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
        validate_raw(&raw)?;
        serde_yaml_ng::from_value::<Option<Config>>(raw).map(|c| c.unwrap_or_default()).map_err(|e| e.to_string())
    }

    /// Lenient parse for `ingress validate`: unknown keys are warnings there
    /// (upstream behaviour); unsupported known fields still fail in validate_raw
    /// via from_yaml. This variant skips strict validation entirely.
    /// Lenient = unknown keys tolerated (validate-command warnings), but
    /// unsupported keys and non-mapping roots still fail loudly.
    pub fn from_yaml_lenient(text: &str) -> Result<Config, String> {
        if text.trim().is_empty() {
            return Ok(Config::default());
        }
        let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
        check_lenient_raw(&raw)?;
        serde_yaml_ng::from_str::<Option<Config>>(text).map(|c| c.unwrap_or_default()).map_err(|e| e.to_string())
    }

    pub fn from_json_lenient(text: &str) -> Result<Config, String> {
        let raw: serde_yaml_ng::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        check_lenient_raw(&raw)?;
        serde_json::from_str::<Option<Config>>(text).map(|c| c.unwrap_or_default()).map_err(|e| e.to_string())
    }

    pub fn from_json(text: &str) -> Result<Config, String> {
        let raw: serde_yaml_ng::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        validate_raw(&raw)?;
        serde_json::from_str::<Option<Config>>(text).map(|c| c.unwrap_or_default()).map_err(|e| e.to_string())
    }
}

/// Collect warnings about keys official cloudflared would not use.
pub fn unknown_keys(raw: &serde_yaml_ng::Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(map) = raw.as_mapping() else { return out };
    for (k, v) in map {
        let Some(key) = k.as_str() else { continue };
        if !KNOWN_TOP_LEVEL.contains(&key) {
            out.push(format!("field {key} not found in type config.configFileSettings"));
            continue;
        }
        match key {
            "ingress" => {
                if let Some(rules) = v.as_sequence() {
                    for (i, r) in rules.iter().enumerate() {
                        if let Some(rm) = r.as_mapping() {
                            for (rk, rv) in rm {
                                match rk.as_str() {
                                    Some(n) if RULE_KEYS.contains(&n) => {
                                        if n == "originRequest" {
                                            origin_keys(rv, &mut out, &format!("ingress[{i}].originRequest"));
                                        }
                                    }
                                    Some(n) => out.push(format!("ingress[{i}]: field {n} not found in type config.UnvalidatedIngressRule")),
                                    None => {}
                                }
                            }
                        }
                    }
                }
            }
            "originRequest" => origin_keys(v, &mut out, "originRequest"),
            _ => {}
        }
    }
    out
}

fn origin_keys(v: &serde_yaml_ng::Value, out: &mut Vec<String>, ctx: &str) {
    if let Some(m) = v.as_mapping() {
        for k in m.keys() {
            if let Some(n) = k.as_str() {
                if !ORIGIN_REQUEST_KEYS.contains(&n) {
                    out.push(format!("{ctx}: field {n} not found in type config.OriginRequestConfig"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_config_rejects_unknown_and_unsupported() {
        assert!(Config::from_yaml("bogus-field: 1\n").is_err());
        assert!(Config::from_yaml("warp-routing:\n  enabled: true\n").is_err());
        assert!(Config::from_yaml("originRequest:\n  http2Origin: true\n").is_err());
        assert!(Config::from_yaml("ingress:\n  - service: http://127.0.0.1:8080\n    originRequest:\n      bastionMode: true\n").is_err());
        assert!(Config::from_yaml("no-autoupdate: true\ningress:\n  - service: http_status:404\n").is_ok());
        assert!(Config::from_json("{\"bogus\":1}").is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_go_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_go_duration("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_go_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert!(parse_go_duration("30").is_err());
        assert!(parse_go_duration("abc").is_err());
    }

    #[test]
    fn yaml_parse() {
        let c = Config::from_yaml(
            "tunnel: abc\ncredentials-file: /x.json\nprotocol: http2\nha-connections: 2\noriginRequest:\n  connectTimeout: 5s\n  noTLSVerify: true\ningress:\n  - hostname: a.example.com\n    service: http://localhost:1\n  - service: http_status:404\n",
        )
        .unwrap();
        assert_eq!(c.tunnel.as_deref(), Some("abc"));
        assert_eq!(c.ingress.len(), 2);
        assert_eq!(c.origin_request.connect_timeout.unwrap().0, Duration::from_secs(5));
        assert_eq!(c.origin_request.no_tls_verify, Some(true));
    }

    #[test]
    fn warnings() {
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str("foo: 1\ningress:\n  - service: x\n    bogus: 2\n").unwrap();
        let w = unknown_keys(&v);
        assert_eq!(w.len(), 2, "{w:?}");
    }
}
