//! `tunnel ingress validate` implementation.

use cfd_ingress::config::{self, Config};
use cfd_ingress::ingress::Ingress;
use std::io::Read;
use std::path::PathBuf;

pub fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(p)
}

pub fn default_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        paths.push(PathBuf::from(&home).join(".cloudflared/config.yml"));
        paths.push(PathBuf::from(&home).join(".cloudflared/config.yaml"));
    }
    paths.push(PathBuf::from("/etc/cloudflared/config.yml"));
    paths.push(PathBuf::from("/usr/local/etc/cloudflared/config.yml"));
    paths
}

pub fn find_default_config() -> Option<PathBuf> {
    default_config_paths().into_iter().find(|p| p.is_file())
}

/// Validate a YAML or JSON configuration string, returning `(warnings, Result<(), String>)`.
pub fn validate_text(text: &str, is_json: bool) -> (Vec<String>, Result<(), String>) {
    let mut warnings = Vec::new();
    let conf = if is_json {
        if let Ok(raw) = serde_json::from_str::<serde_yaml_ng::Value>(text) {
            warnings = config::unknown_keys(&raw);
            let unsupported = config::unsupported_keys(&raw);
            if !unsupported.is_empty() {
                return (warnings, Err(unsupported.join("; ")));
            }
        }
        match Config::from_json_lenient(text) {
            Ok(c) => c,
            Err(e) => return (warnings, Err(e)),
        }
    } else {
        if let Ok(raw) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) {
            warnings = config::unknown_keys(&raw);
            let unsupported = config::unsupported_keys(&raw);
            if !unsupported.is_empty() {
                return (warnings, Err(unsupported.join("; ")));
            }
        }
        match Config::from_yaml_lenient(text) {
            Ok(c) => c,
            Err(e) => return (warnings, Err(e)),
        }
    };
    let res = Ingress::from_config(&conf).map(|_| ());
    (warnings, res)
}

pub fn run_validate(config_path: Option<&str>, json_arg: Option<&str>) -> i32 {
    let (source_label, text, is_json) = if let Some(j) = json_arg {
        ("JSON argument".to_string(), j.to_string(), true)
    } else if let Some(p) = config_path {
        if p == "-" {
            let mut buf = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                eprintln!("Validation failed: couldn't read stdin: {e}");
                return 1;
            }
            ("stdin".to_string(), buf, false)
        } else {
            let path = expand_tilde(p);
            match std::fs::read_to_string(&path) {
                Ok(t) => (path.display().to_string(), t, false),
                Err(e) => {
                    eprintln!("Validation failed: couldn't read {}: {e}", path.display());
                    return 1;
                }
            }
        }
    } else if let Some(path) = find_default_config() {
        match std::fs::read_to_string(&path) {
            Ok(t) => (path.display().to_string(), t, false),
            Err(e) => {
                eprintln!("Validation failed: couldn't read {}: {e}", path.display());
                return 1;
            }
        }
    } else {
        let mut buf = String::new();
        if std::io::stdin().read_to_string(&mut buf).is_ok() && !buf.trim().is_empty() {
            let trimmed = buf.trim_start();
            let is_json = trimmed.starts_with('{');
            ("stdin".to_string(), buf, is_json)
        } else {
            eprintln!("Validation failed: no configuration file found (use --config, --json, or stdin)");
            return 1;
        }
    };

    println!("Validating rules from {source_label}");
    let (warnings, res) = validate_text(&text, is_json);
    for w in warnings {
        eprintln!("WARNING: {w}");
    }
    match res {
        Ok(()) => {
            println!("OK");
            0
        }
        Err(e) => {
            eprintln!("Validation failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_corpus() {
        let ok_yaml = "\
ingress:
  - hostname: app.example.com
    path: ^/api/.*
    service: http://127.0.0.1:8080
  - hostname: '*.example.com'
    service: tcp://127.0.0.1:2222
  - service: http_status:404
";
        let (w, r) = validate_text(ok_yaml, false);
        assert!(w.is_empty());
        assert!(r.is_ok());

        let warn_yaml = "unknown-top-key: 123\ningress:\n  - service: http_status:404\n";
        let (w, r) = validate_text(warn_yaml, false);
        assert!(!w.is_empty());
        assert!(r.is_ok());

        let missing_catchall = "ingress:\n  - hostname: a.example.com\n    service: http://127.0.0.1:80\n";
        assert!(validate_text(missing_catchall, false).1.is_err());

        let non_last_catchall = "ingress:\n  - service: http_status:404\n  - hostname: a.example.com\n    service: http://127.0.0.1:80\n";
        assert!(validate_text(non_last_catchall, false).1.is_err());

        let port_host = "ingress:\n  - hostname: a.example.com:8080\n    service: http://127.0.0.1:80\n  - service: http_status:404\n";
        assert!(validate_text(port_host, false).1.is_err());

        let bad_wild = "ingress:\n  - hostname: a.*.example.com\n    service: http://127.0.0.1:80\n  - service: http_status:404\n";
        assert!(validate_text(bad_wild, false).1.is_err());

        let bad_regex = "ingress:\n  - hostname: a.example.com\n    path: '[unclosed'\n    service: http://127.0.0.1:80\n  - service: http_status:404\n";
        assert!(validate_text(bad_regex, false).1.is_err());

        let url_with_path = "ingress:\n  - service: http://127.0.0.1:8080/sub\n";
        assert!(validate_text(url_with_path, false).1.is_err());

        let bad_status = "ingress:\n  - service: http_status:99\n";
        assert!(validate_text(bad_status, false).1.is_err());

        let ok_json = r#"{"ingress":[{"hostname":"x.test","service":"http://localhost:8080"},{"service":"http_status:404"}]}"#;
        assert!(validate_text(ok_json, true).1.is_ok());
    }
}
