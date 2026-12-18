//! TLS helpers shared by origin dialing and edge dialing.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::{Arc, OnceLock};

#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(ring::default_provider())).clone()
}

/// System roots, falling back to the bundled Mozilla set when none are found.
pub fn system_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let res = rustls_native_certs::load_native_certs();
    let (added, _) = store.add_parsable_certificates(res.certs);
    if added == 0 {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    store
}

pub fn add_pem(store: &mut RootCertStore, pem: &[u8]) -> Result<usize, String> {
    let mut rd = std::io::BufReader::new(pem);
    let mut n = 0;
    for c in rustls_pemfile_lite::certs(&mut rd)? {
        store.add(c).map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}

/// Minimal PEM certificate extraction (avoids another dependency).
pub mod rustls_pemfile_lite {
    use base64::Engine;
    use rustls::pki_types::CertificateDer;
    use std::io::BufRead;

    pub fn certs<R: BufRead>(rd: &mut R) -> Result<Vec<CertificateDer<'static>>, String> {
        let mut out = Vec::new();
        let mut cur: Option<String> = None;
        let mut line = String::new();
        loop {
            line.clear();
            if rd.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                break;
            }
            let t = line.trim();
            if t.starts_with("-----BEGIN CERTIFICATE") {
                cur = Some(String::new());
            } else if t.starts_with("-----END CERTIFICATE") {
                if let Some(b) = cur.take() {
                    let der = base64::engine::general_purpose::STANDARD.decode(b.as_bytes()).map_err(|e| e.to_string())?;
                    out.push(CertificateDer::from(der));
                }
            } else if let Some(b) = cur.as_mut() {
                b.push_str(t);
            }
        }
        Ok(out)
    }
}

pub fn client_config(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub fn default_origin_config() -> Arc<ClientConfig> {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    C.get_or_init(|| Arc::new(client_config(system_roots()))).clone()
}

#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Config that accepts any certificate (`noTLSVerify: true`).
pub fn no_verify_config() -> Arc<ClientConfig> {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        let p = provider();
        let cfg = ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}
