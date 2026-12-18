//! Quick tunnel API client (`POST https://api.trycloudflare.com/tunnel`).

use cfd_ingress::http1::{self, BoxStream};
use cfd_ingress::tls;
use cfd_protocol::creds::Credentials;
use serde::Deserialize;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub const DEFAULT_QUICK_SERVICE: &str = "https://api.trycloudflare.com";
pub const QUICK_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QuickTunnel {
    pub hostname: String,
    pub creds: Credentials,
}

#[derive(Deserialize)]
struct ApiResponse {
    #[serde(default)]
    success: bool,
    result: Option<ApiResult>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Deserialize)]
struct ApiResult {
    id: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    account_tag: String,
    #[serde(default)]
    secret: String,
}

#[derive(Deserialize)]
struct ApiError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

fn format_api_errors(status: u16, body: &[u8]) -> String {
    if let Ok(resp) = serde_json::from_slice::<ApiResponse>(body) {
        if !resp.errors.is_empty() {
            let parts: Vec<String> = resp.errors.iter().map(|e| format!("[{}] {}", e.code, e.message)).collect();
            return format!("quick tunnel provisioning failed with status {status}: {}", parts.join(", "));
        }
    }
    format!("quick tunnel provisioning failed with status {status}")
}

async fn connect_quick(u: &url::Url, cacert_pem: Option<&[u8]>) -> io::Result<BoxStream> {
    let tls_on = match u.scheme() {
        "https" => true,
        "http" => false,
        s => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unsupported quick-service scheme {s:?}"))),
    };
    let host = u.host_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "quick-service URL missing host"))?;
    let port = u.port_or_known_default().unwrap_or(if tls_on { 443 } else { 80 });

    // Try all resolved AAAA/A addresses (IPv6 -> IPv4 fallback).
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no addresses resolved");
    let mut tcp = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let tcp = tcp.ok_or(last_err)?;
    if !tls_on {
        return Ok(Box::new(tcp));
    }

    let roots = match cacert_pem {
        Some(pem) => {
            let mut s = rustls::RootCertStore::empty();
            tls::add_pem(&mut s, pem).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            s
        }
        None => tls::system_roots(),
    };
    let cfg = Arc::new(tls::client_config(roots));
    let sni = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid host {host:?}: {e}")))?;
    let tls = tokio_rustls::TlsConnector::from(cfg).connect(sni, tcp).await?;
    Ok(Box::new(tls))
}

/// Request a new quick tunnel from `<base_url>/tunnel`.
pub async fn request_quick_tunnel(base_url: &str, version: &str, cacert_pem: Option<&[u8]>) -> Result<QuickTunnel, String> {
    let trimmed = base_url.trim_end_matches('/');
    let full = format!("{trimmed}/tunnel");
    let u = url::Url::parse(&full).map_err(|e| format!("invalid --quick-service URL {base_url:?}: {e}"))?;
    let host_header = match u.port() {
        Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
        None => u.host_str().unwrap_or("").to_string(),
    };
    let path = u.path();

    let fut = async {
        let mut stream = connect_quick(&u, cacert_pem)
            .await
            .map_err(|e| format!("failed to request quick Tunnel: Post \"{full}\": {e}"))?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nUser-Agent: cloudflared/{version}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("failed to request quick Tunnel: Post \"{full}\": {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("failed to request quick Tunnel: Post \"{full}\": {e}"))?;

        let head = http1::read_response_head(&mut stream)
            .await
            .map_err(|e| format!("failed to request quick Tunnel: Post \"{full}\": {e}"))?;
        let mut body = http1::RespBody::new(Box::new(stream), head.leftover.clone(), false, &head);

        let mut raw = Vec::new();
        loop {
            match body.next().await {
                Ok(Some(chunk)) => {
                    if raw.len() + chunk.len() > MAX_BODY {
                        return Err("quick tunnel response exceeded 1 MiB limit".into());
                    }
                    raw.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                // Tolerate TLS servers closing without close_notify if we already received a valid JSON payload.
                Err(_) if !raw.is_empty() && serde_json::from_slice::<ApiResponse>(&raw).is_ok() => break,
                Err(e) => return Err(format!("failed to request quick Tunnel: Post \"{full}\": {e}")),
            }
        }
        Ok::<(u16, Vec<u8>), String>((head.status, raw))
    };

    let (status, raw) = tokio::time::timeout(QUICK_TIMEOUT, fut)
        .await
        .map_err(|_| format!("failed to request quick Tunnel: Post \"{full}\": context deadline exceeded"))??;

    if !(200..300).contains(&status) {
        return Err(format_api_errors(status, &raw));
    }

    let parsed: ApiResponse =
        serde_json::from_slice(&raw).map_err(|e| format!("failed to parse quick tunnel response: {e}"))?;
    if !parsed.success || !parsed.errors.is_empty() {
        return Err(format_api_errors(status, &raw));
    }
    let res = parsed.result.ok_or_else(|| "quick tunnel response missing result".to_string())?;
    let creds_json = serde_json::json!({
        "AccountTag": res.account_tag,
        "TunnelSecret": res.secret,
        "TunnelID": res.id,
    })
    .to_string();
    let creds = Credentials::from_json(&creds_json)?;
    Ok(QuickTunnel { hostname: res.hostname, creds })
}

pub fn print_quick_banner(hostname: &str) {
    let url = format!("https://{hostname}");
    let width = url.len().max(76);
    let border = format!("+{}+", "-".repeat(width + 2));
    cfd_ingress::log_info!("{border}");
    cfd_ingress::log_info!("|  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |");
    cfd_ingress::log_info!("|  {url:<width$}  |");
    cfd_ingress::log_info!("{border}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn mock_server(resp: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn quick_200_success() {
        let body = r#"{"success":true,"result":{"id":"1b4ab0b1-0f5c-4b7e-9a3e-0c4d2f6b7a11","name":"test","hostname":"foo-bar.trycloudflare.com","account_tag":"acct1","secret":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="},"errors":[]}"#;
        let resp = Box::leak(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).into_boxed_str());
        let base = mock_server(resp).await;
        let qt = request_quick_tunnel(&base, "0.1.0", None).await.unwrap();
        assert_eq!(qt.hostname, "foo-bar.trycloudflare.com");
        assert_eq!(qt.creds.account_tag, "acct1");
        assert_eq!(qt.creds.tunnel_id_str, "1b4ab0b1-0f5c-4b7e-9a3e-0c4d2f6b7a11");
    }

    #[tokio::test]
    async fn quick_403_plain_and_json_errors() {
        let base = mock_server("HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden").await;
        let err = request_quick_tunnel(&base, "0.1.0", None).await.unwrap_err();
        assert_eq!(err, "quick tunnel provisioning failed with status 403");

        let j = r#"{"success":false,"errors":[{"code":1001,"message":"rate limited"}]}"#;
        let resp = Box::leak(format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\n\r\n{}", j.len(), j).into_boxed_str());
        let base2 = mock_server(resp).await;
        let err2 = request_quick_tunnel(&base2, "0.1.0", None).await.unwrap_err();
        assert_eq!(err2, "quick tunnel provisioning failed with status 429: [1001] rate limited");
    }
}
