//! TLS configuration for edge connections.

use cfd_ingress::tls;
use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;

pub const CLOUDFLARE_CA_PEM: &str = include_str!("cloudflare_ca.pem");

/// Root pool for edge connections: `--cacert` only, or system roots plus embedded Cloudflare CAs.
pub fn edge_roots(cacert_pem: Option<&[u8]>) -> Result<RootCertStore, String> {
    let mut store = if cacert_pem.is_some() { RootCertStore::empty() } else { tls::system_roots() };
    match cacert_pem {
        Some(pem) => {
            if tls::add_pem(&mut store, pem)? == 0 {
                return Err("no certificates found in --cacert file".into());
            }
        }
        None => {
            tls::add_pem(&mut store, CLOUDFLARE_CA_PEM.as_bytes())?;
        }
    }
    Ok(store)
}

fn tls13(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub fn quic_tls_config(roots: RootCertStore) -> ClientConfig {
    let mut c = tls13(roots);
    c.alpn_protocols = vec![crate::ctrl::ALPN_QUIC.to_vec()];
    c.enable_early_data = false;
    c
}

/// HTTP/2 transport: TLS 1.3, no ALPN (raw H2 over TLS), SNI `h2.cftunnel.com`.
pub fn h2_tls_config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(tls13(roots))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_cas_parse() {
        let mut s = RootCertStore::empty();
        assert_eq!(tls::add_pem(&mut s, CLOUDFLARE_CA_PEM.as_bytes()).unwrap(), 3);
    }

    #[test]
    fn alpn_and_versions() {
        let c = quic_tls_config(RootCertStore::empty());
        assert_eq!(c.alpn_protocols, vec![b"argotunnel".to_vec()]);
        let h = h2_tls_config(RootCertStore::empty());
        assert!(h.alpn_protocols.is_empty());
    }
}
