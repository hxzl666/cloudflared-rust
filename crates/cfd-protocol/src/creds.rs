//! Tunnel credentials: credentials file and connector token.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
    pub tunnel_id: [u8; 16],
    pub tunnel_id_str: String,
    pub endpoint: String,
}

#[derive(Deserialize)]
struct FileCreds {
    #[serde(rename = "AccountTag", default)]
    account_tag: String,
    #[serde(rename = "TunnelSecret", default)]
    tunnel_secret: String,
    #[serde(rename = "TunnelID", default)]
    tunnel_id: String,
    #[serde(rename = "Endpoint", default)]
    endpoint: String,
}

#[derive(Deserialize)]
struct TokenCreds {
    #[serde(rename = "a", default)]
    account_tag: String,
    #[serde(rename = "s", default)]
    tunnel_secret: String,
    #[serde(rename = "t", default)]
    tunnel_id: String,
    #[serde(rename = "e", default)]
    endpoint: String,
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    if !s.is_ascii() || s.len() > 36 {
        return Err(format!("invalid tunnel ID {s:?}"));
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid tunnel ID {s:?}"));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| format!("invalid tunnel ID {s:?}"))?;
    }
    Ok(out)
}

pub fn format_uuid(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    if h.len() != 32 {
        return h;
    }
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn build(account_tag: String, secret_b64: &str, tunnel_id: &str, endpoint: String) -> Result<Credentials, String> {
    let secret = STANDARD
        .decode(secret_b64.trim())
        .or_else(|_| STANDARD_NO_PAD.decode(secret_b64.trim()))
        .map_err(|e| format!("invalid tunnel secret: {e}"))?;
    if secret.is_empty() {
        return Err("tunnel secret is empty".into());
    }
    if secret.len() < 32 {
        return Err("tunnel secret must be at least 32 bytes".into());
    }
    let id = parse_uuid(tunnel_id.trim())?;
    Ok(Credentials {
        account_tag,
        tunnel_secret: secret,
        tunnel_id: id,
        tunnel_id_str: format_uuid(&id),
        endpoint: endpoint.to_ascii_lowercase(),
    })
}

impl Credentials {
    pub fn from_json(text: &str) -> Result<Credentials, String> {
        let c: FileCreds = serde_json::from_str(text).map_err(|e| format!("couldn't parse credentials: {e}"))?;
        build(c.account_tag, &c.tunnel_secret, &c.tunnel_id, c.endpoint)
    }

    pub fn from_file(path: &str) -> Result<Credentials, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("couldn't read credentials file {path}: {e}"))?;
        Self::from_json(&text)
    }

    pub fn from_token(token: &str) -> Result<Credentials, String> {
        let t = token.trim();
        let raw = STANDARD
            .decode(t)
            .or_else(|_| STANDARD_NO_PAD.decode(t))
            .or_else(|_| URL_SAFE.decode(t))
            .or_else(|_| URL_SAFE_NO_PAD.decode(t))
            .map_err(|e| format!("Provided Tunnel token is not valid (base64): {e}"))?;
        let c: TokenCreds = serde_json::from_slice(&raw).map_err(|e| format!("Provided Tunnel token is not valid: {e}"))?;
        build(c.account_tag, &c.tunnel_secret, &c.tunnel_id, c.endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "1b4ab0b1-0f5c-4b7e-9a3e-0c4d2f6b7a11";

    #[test]
    fn creds_file_and_token_agree() {
        let secret = STANDARD.encode([7u8; 32]);
        let file = format!(r#"{{"AccountTag":"acct","TunnelSecret":"{secret}","TunnelID":"{ID}","Endpoint":"US"}}"#);
        let a = Credentials::from_json(&file).unwrap();
        let tok = STANDARD.encode(format!(r#"{{"a":"acct","s":"{secret}","t":"{ID}","e":"US"}}"#));
        let b = Credentials::from_token(&tok).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.tunnel_secret, vec![7u8; 32]);
        assert_eq!(a.endpoint, "us");
        assert_eq!(format_uuid(&a.tunnel_id), ID);
        assert_eq!(a.tunnel_id[0], 0x1b);
        assert_eq!(a.tunnel_id[15], 0x11);
    }

    #[test]
    fn bad_inputs() {
        assert!(Credentials::from_token("!!!").is_err());
        assert!(Credentials::from_token(&STANDARD.encode("{}")).is_err());
        assert!(Credentials::from_json("{").is_err());
        assert!(parse_uuid("zz").is_err());
    }

    #[test]
    fn parse_uuid_multibyte_does_not_panic() {
        // 29 ASCII bytes + 2-byte 'é' + 1 ASCII byte = 32 bytes total (previously panicked slicing UTF-8).
        let s = format!("{}éa", "a".repeat(29));
        assert_eq!(s.len(), 32);
        assert!(parse_uuid(&s).is_err());
        // Multibyte in credentials JSON / token also returns Err cleanly.
        let secret = STANDARD.encode([7u8; 32]);
        let json = format!(r#"{{"AccountTag":"acct","TunnelSecret":"{secret}","TunnelID":"{s}"}}"#);
        assert!(Credentials::from_json(&json).is_err());
    }

    #[test]
    fn short_tunnel_secret_rejected() {
        let short = STANDARD.encode([7u8; 16]);
        let file = format!(r#"{{"AccountTag":"acct","TunnelSecret":"{short}","TunnelID":"{ID}"}}"#);
        let err = Credentials::from_json(&file).unwrap_err();
        assert!(err.contains("32 bytes"), "got: {err}");
    }
}
