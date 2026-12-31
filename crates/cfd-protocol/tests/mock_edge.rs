//! Mock-edge replay integration tests (QUIC, HTTP/2, Cap'n Proto RPC, ingress, fallback, shutdown).

use bytes::Bytes;
use cfd_ingress::config::Config;
use cfd_ingress::ingress::Ingress;
use cfd_ingress::proxy::Router;
use cfd_protocol::creds::Credentials;
use cfd_protocol::ctrl::{H2Reader, H2Writer, Protocol};
use cfd_protocol::edge::IpVersion;
use cfd_protocol::h2t::{
    META_ORIGIN, RESP_META_HEADER, RESP_USER_HEADERS, TCP_SRC_HEADER, UPGRADE_HEADER, deserialize_headers,
};
use cfd_protocol::supervisor::{Event, ProtocolMode, TunnelConfig};
use cfd_rpc::capnp;
use cfd_rpc::rpc::{
    self, ConnectRequest, ConnectionDetails, ConnectionResponse, ConnectionType, DATA_STREAM_SIGNATURE,
    PROTOCOL_VERSION, REGISTRATION_SERVER_ID, RPC_STREAM_SIGNATURE, Rpc,
};
use http::Request;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn test_creds() -> Credentials {
    let json = r#"{"AccountTag":"acct-test","TunnelSecret":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","TunnelID":"1b4ab0b1-0f5c-4b7e-9a3e-0c4d2f6b7a11"}"#;
    Credentials::from_json(json).unwrap()
}

fn generate_edge_cert() -> (Vec<u8>, CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec![
        "quic.cftunnel.com".to_string(),
        "h2.cftunnel.com".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let pem = cert.cert.pem().into_bytes();
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    (pem, der, key)
}

async fn spawn_http_origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.contains("/hello") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Origin: yes\r\nContent-Length: 17\r\nConnection: close\r\n\r\nhello-from-origin"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn serve_mock_control<R, W>(
    mut r: R,
    mut w: W,
    saw_local_cfg: Arc<AtomicBool>,
    saw_unregister: Arc<AtomicBool>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    while let Ok(Some(m)) = capnp::read_message(&mut r).await {
        match rpc::parse(&m) {
            Ok(Rpc::Bootstrap { .. }) => {}
            Ok(Rpc::Call { question_id, interface_id, method_id, .. }) => {
                assert_eq!(interface_id, REGISTRATION_SERVER_ID);
                let reply = match method_id {
                    0 => {
                        let params = rpc::decode_register_connection(&m).unwrap();
                        assert_eq!(params.auth.account_tag, "acct-test");
                        assert_eq!(params.conn_index, 0);
                        rpc::encode_connection_response(
                            question_id,
                            &ConnectionResponse::Details(ConnectionDetails {
                                uuid: vec![0xaa; 16],
                                location_name: "SYD".into(),
                                tunnel_is_remotely_managed: false,
                            }),
                        )
                    }
                    1 => {
                        saw_unregister.store(true, Ordering::SeqCst);
                        rpc::return_results(question_id, 0, 0, |_, _| {})
                    }
                    2 => {
                        saw_local_cfg.store(true, Ordering::SeqCst);
                        rpc::return_results(question_id, 0, 0, |_, _| {})
                    }
                    _ => rpc::return_results(question_id, 0, 0, |_, _| {}),
                };
                if w.write_all(&reply.unwrap()).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
            Ok(Rpc::Finish { .. }) => {}
            _ => {}
        }
    }
}

fn loopback_udp_permitted() -> bool {
    let Ok(s) = std::net::UdpSocket::bind("127.0.0.1:0") else { return false };
    let Ok(port) = s.local_addr().map(|a| a.port()) else { return false };
    let Ok(c) = std::net::UdpSocket::bind("127.0.0.1:0") else { return false };
    c.send_to(b"x", ("127.0.0.1", port)).is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_edge_quic_framing_and_rpc_replay() {
    let http_origin = spawn_http_origin().await;
    let tcp_origin = spawn_tcp_echo().await;

    let cfg_yaml = format!(
        "ingress:\n  - hostname: app.example.com\n    service: http://{http_origin}\n  - service: http_status:404\n"
    );
    let router = Router::new(Ingress::from_config(&Config::from_yaml(&cfg_yaml).unwrap()).unwrap());

    // 1. Control stream (Stream 0): registerConnection + updateLocalConfiguration + unregisterConnection
    let saw_local_cfg = Arc::new(AtomicBool::new(false));
    let saw_unregister = Arc::new(AtomicBool::new(false));
    let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
    let (cr, cw) = tokio::io::split(c_stream);
    let (sr, sw) = tokio::io::split(s_stream);
    let ctl_srv = tokio::spawn(serve_mock_control(sr, sw, saw_local_cfg.clone(), saw_unregister.clone()));

    let (sd_tx, sd_rx) = watch::channel(false);
    let shared = Arc::new(cfd_protocol::ctrl::Shared {
        creds: test_creds(),
        version: "0.1.0".into(),
        client_id: [0x11; 16],
        features: vec![],
        arch: "linux_amd64".into(),
        router: router.clone(),
        local_config: Some(b"{\"ingress\":[]}".to_vec()),
        grace: Duration::from_secs(2),
    });
    let registered = Arc::new(AtomicBool::new(false));
    let reg2 = registered.clone();
    let ctx = cfd_protocol::ctrl::ConnCtx {
        shared,
        index: 0,
        attempts: 0,
        protocol: Protocol::Quic,
        shutdown: sd_rx,
        inflight: Arc::new(cfd_protocol::ctrl::Inflight::default()),
        on_registered: Arc::new(move |_i, d, _p| {
            assert_eq!(d.location_name, "SYD");
            reg2.store(true, Ordering::SeqCst);
        }),
        tls_roots_pem: None,
    };
    let ctl_cli = tokio::spawn(async move { cfd_protocol::ctrl::run_control(cr, cw, &ctx, None).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(registered.load(Ordering::SeqCst));
    assert!(saw_local_cfg.load(Ordering::SeqCst));

    // 2. QUIC data stream framing: HTTP 200, catch-all 404, and raw TCP echo
    let creq = ConnectRequest {
        dest: "http://app.example.com/hello".into(),
        kind: ConnectionType::Http,
        metadata: vec![("HttpMethod".into(), "GET".into()), ("HttpHost".into(), "app.example.com".into())],
    };
    let wire = rpc::encode_connect_request(&creq).unwrap();
    assert_eq!(&wire[..6], &DATA_STREAM_SIGNATURE);
    assert_eq!(&wire[6..8], PROTOCOL_VERSION);
    let decoded = rpc::decode_connect_request(&capnp::Message::from_bytes(&wire[8..]).unwrap()).unwrap();
    let preq = cfd_protocol::quic::build_proxy_request(&decoded).unwrap();
    match router.proxy(preq, Box::new(tokio::io::empty())).await {
        cfd_ingress::proxy::Outcome::Http { status, headers, mut body } => {
            assert_eq!(status, 200);
            let md = cfd_protocol::quic::response_metadata(status, &headers);
            let resp_wire = rpc::encode_connect_response(&rpc::ConnectResponse { error: String::new(), metadata: md }).unwrap();
            assert_eq!(&resp_wire[..6], &DATA_STREAM_SIGNATURE);
            assert_eq!(&resp_wire[6..8], PROTOCOL_VERSION);
            let rdec = rpc::decode_connect_response(&capnp::Message::from_bytes(&resp_wire[8..]).unwrap()).unwrap();
            assert!(rdec.metadata.iter().any(|(k, v)| k == "HttpStatus" && v == "200"));
            assert!(rdec.metadata.iter().any(|(k, v)| k.eq_ignore_ascii_case("HttpHeader:X-Origin") && v == "yes"));
            let mut got = Vec::new();
            while let Some(c) = body.next().await.unwrap() {
                got.extend_from_slice(&c);
            }
            assert_eq!(got, b"hello-from-origin");
        }
        _ => panic!("expected HTTP outcome"),
    }

    // Raw TCP via QUIC ConnectRequest
    let tcp_req = cfd_protocol::quic::build_proxy_request(&ConnectRequest {
        dest: tcp_origin.to_string(),
        kind: ConnectionType::Tcp,
        metadata: vec![],
    })
    .unwrap();
    match router.proxy(tcp_req, Box::new(tokio::io::empty())).await {
        cfd_ingress::proxy::Outcome::TcpRaw(mut tcp) => {
            tcp.write_all(b"quic-tcp-echo").await.unwrap();
            tcp.shutdown().await.unwrap();
            let mut buf = Vec::new();
            tcp.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"quic-tcp-echo");
        }
        _ => panic!("expected TcpRaw outcome"),
    }

    // 3. QUIC edge-initiated RPC stream: updateConfiguration
    let (mut rpc_edge, mut rpc_cli) = tokio::io::duplex(16 * 1024);
    let rt2 = router.clone();
    let srv_rpc = tokio::spawn(async move {
        let mut sig = [0u8; 6];
        rpc_cli.read_exact(&mut sig).await.unwrap();
        assert_eq!(sig, RPC_STREAM_SIGNATURE);
        let (mut r, mut w) = tokio::io::split(rpc_cli);
        rpc::serve_cloudflared_with_timeout(
            &mut r,
            &mut w,
            move |v, cfg| {
                let (applied, err) = rt2.apply_remote_config(v, cfg);
                rpc::ConfigApplied { version: applied, err }
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    });
    rpc_edge.write_all(&RPC_STREAM_SIGNATURE).await.unwrap();
    let new_cfg = serde_json::json!({"ingress":[{"service":"http_status:418"}]}).to_string();
    rpc_edge.write_all(&rpc::encode_update_configuration(7, 2, new_cfg.as_bytes()).unwrap()).await.unwrap();
    let reply = capnp::read_message(&mut rpc_edge).await.unwrap().unwrap();
    let (ver, err) = rpc::decode_update_configuration_response(&reply).unwrap();
    assert_eq!(ver, 2);
    assert!(err.is_empty());
    drop(rpc_edge);
    srv_rpc.await.unwrap();

    // Shutdown control stream
    let _ = sd_tx.send(true);
    ctl_cli.await.unwrap().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ctl_srv).await;
    assert!(saw_unregister.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_edge_quic_end_to_end() {
    if !loopback_udp_permitted() {
        eprintln!("SKIP mock_edge_quic_end_to_end: sandbox blocks loopback UDP sendto (EPERM)");
        return;
    }
    let (ca_pem, cert_der, key_der) = generate_edge_cert();
    let http_origin = spawn_http_origin().await;
    let tcp_origin = spawn_tcp_echo().await;

    let mut tls = rustls::ServerConfig::builder_with_provider(cfd_ingress::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tls.alpn_protocols = vec![b"argotunnel".to_vec()];
    let qtls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(qtls));
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let edge_addr = endpoint.local_addr().unwrap();

    let saw_local_cfg = Arc::new(AtomicBool::new(false));
    let saw_unregister = Arc::new(AtomicBool::new(false));
    let (sd_tx, sd_rx) = watch::channel(false);

    let cfg_yaml = format!(
        "ingress:\n  - hostname: app.example.com\n    service: http://{http_origin}\n  - hostname: '*.wild.example'\n    service: http://{http_origin}\n  - service: http_status:404\n"
    );
    let conf = Config::from_yaml(&cfg_yaml).unwrap();
    let ingress = Ingress::from_config(&conf).unwrap();

    let tcfg = TunnelConfig {
        creds: test_creds(),
        protocol: ProtocolMode::Quic,
        ha: 1,
        edge_ip: IpVersion::V4,
        region: String::new(),
        grace: Duration::from_secs(2),
        retries: 1,
        max_edge_addr_retries: 2,
        edge_override: vec![edge_addr],
        cacert_pem: Some(ca_pem),
        version: "0.1.0".into(),
        router: Router::new(ingress),
        local_config: Some(b"{\"ingress\":[]}".to_vec()),
        features: vec![],
        observer: None,
    };

    let sup = tokio::spawn(cfd_protocol::supervisor::run(tcfg, sd_rx));

    // Mock edge accepts connection & control stream
    let incoming = tokio::time::timeout(Duration::from_secs(5), endpoint.accept()).await.unwrap().unwrap();
    let conn = incoming.await.unwrap();
    let (ctl_send, ctl_recv) = conn.accept_bi().await.unwrap();
    let ctl_task = tokio::spawn(serve_mock_control(ctl_recv, ctl_send, saw_local_cfg.clone(), saw_unregister.clone()));

    // Wait briefly for registration + local config update
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(saw_local_cfg.load(Ordering::SeqCst), "expected updateLocalConfiguration on connIndex 0");

    // 1. HTTP GET matched by exact hostname
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let creq = ConnectRequest {
            dest: "http://app.example.com/hello".into(),
            kind: ConnectionType::Http,
            metadata: vec![("HttpMethod".into(), "GET".into()), ("HttpHost".into(), "app.example.com".into())],
        };
        s.write_all(&rpc::encode_connect_request(&creq).unwrap()).await.unwrap();
        s.finish().unwrap();

        let mut hdr = [0u8; 8];
        r.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..6], &DATA_STREAM_SIGNATURE);
        assert_eq!(&hdr[6..8], PROTOCOL_VERSION);
        let msg = capnp::read_message(&mut r).await.unwrap().unwrap();
        let cresp = rpc::decode_connect_response(&msg).unwrap();
        assert!(cresp.error.is_empty());
        assert!(cresp.metadata.iter().any(|(k, v)| k == "HttpStatus" && v == "200"));
        assert!(cresp.metadata.iter().any(|(k, v)| k.eq_ignore_ascii_case("HttpHeader:X-Origin") && v == "yes"));
        let mut body = Vec::new();
        r.read_to_end(4096).await.map(|b| body = b).unwrap();
        assert_eq!(body, b"hello-from-origin");
    }

    // 2. Wildcard + catch-all 404
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let creq = ConnectRequest {
            dest: "http://unknown.test/".into(),
            kind: ConnectionType::Http,
            metadata: vec![("HttpMethod".into(), "GET".into()), ("HttpHost".into(), "unknown.test".into())],
        };
        s.write_all(&rpc::encode_connect_request(&creq).unwrap()).await.unwrap();
        s.finish().unwrap();
        let mut hdr = [0u8; 8];
        r.read_exact(&mut hdr).await.unwrap();
        let msg = capnp::read_message(&mut r).await.unwrap().unwrap();
        let cresp = rpc::decode_connect_response(&msg).unwrap();
        assert!(cresp.metadata.iter().any(|(k, v)| k == "HttpStatus" && v == "404"));
    }

    // 3. Raw TCP echo stream
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let creq = ConnectRequest {
            dest: tcp_origin.to_string(),
            kind: ConnectionType::Tcp,
            metadata: vec![],
        };
        s.write_all(&rpc::encode_connect_request(&creq).unwrap()).await.unwrap();
        s.write_all(b"tcp-ping").await.unwrap();
        s.finish().unwrap();
        let mut hdr = [0u8; 8];
        r.read_exact(&mut hdr).await.unwrap();
        let msg = capnp::read_message(&mut r).await.unwrap().unwrap();
        let cresp = rpc::decode_connect_response(&msg).unwrap();
        assert!(cresp.error.is_empty());
        let echoed = r.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"tcp-ping");
    }

    // 4. Edge-initiated RPC stream: updateConfiguration
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(&RPC_STREAM_SIGNATURE).await.unwrap();
        let new_cfg = serde_json::json!({"ingress":[{"service":"http_status:418"}]}).to_string();
        s.write_all(&rpc::encode_update_configuration(7, 2, new_cfg.as_bytes()).unwrap()).await.unwrap();
        s.finish().unwrap();
        let reply = capnp::read_message(&mut r).await.unwrap().unwrap();
        let (ver, err) = rpc::decode_update_configuration_response(&reply).unwrap();
        assert_eq!(ver, 2);
        assert!(err.is_empty());
    }

    // Graceful shutdown -> verify unregisterConnection
    let _ = sd_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), sup).await.unwrap().unwrap().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ctl_task).await;
    assert!(saw_unregister.load(Ordering::SeqCst), "expected unregisterConnection RPC on shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_edge_h2_end_to_end() {
    let (ca_pem, cert_der, key_der) = generate_edge_cert();
    let http_origin = spawn_http_origin().await;
    let tcp_origin = spawn_tcp_echo().await;

    let tls = rustls::ServerConfig::builder_with_provider(cfd_ingress::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();

    let saw_local_cfg = Arc::new(AtomicBool::new(false));
    let saw_unregister = Arc::new(AtomicBool::new(false));
    let (sd_tx, sd_rx) = watch::channel(false);

    let cfg_yaml = format!(
        "ingress:\n  - hostname: app.example.com\n    service: http://{http_origin}\n  - service: http_status:404\n"
    );
    let ingress = Ingress::from_config(&Config::from_yaml(&cfg_yaml).unwrap()).unwrap();
    let tcfg = TunnelConfig {
        creds: test_creds(),
        protocol: ProtocolMode::Http2,
        ha: 1,
        edge_ip: IpVersion::V4,
        region: String::new(),
        grace: Duration::from_secs(2),
        retries: 1,
        max_edge_addr_retries: 2,
        edge_override: vec![edge_addr],
        cacert_pem: Some(ca_pem),
        version: "0.1.0".into(),
        router: Router::new(ingress),
        local_config: Some(b"{\"ingress\":[]}".to_vec()),
        features: vec![],
        observer: None,
    };
    let sup = tokio::spawn(cfd_protocol::supervisor::run(tcfg, sd_rx));

    // Mock H2 edge accepts TLS and initiates H2 client handshake (inverted role)
    let (tcp, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
    let tls_stream = acceptor.accept(tcp).await.unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Open control-stream
    let ctl_req = Request::builder()
        .method("POST")
        .uri("https://h2.cftunnel.com/")
        .header(UPGRADE_HEADER, "control-stream")
        .body(())
        .unwrap();
    let (ctl_resp_fut, ctl_send) = h2_client.send_request(ctl_req, false).unwrap();
    let ctl_resp = ctl_resp_fut.await.unwrap();
    assert_eq!(ctl_resp.status(), 200);
    let ctl_task = tokio::spawn(serve_mock_control(
        H2Reader::new(ctl_resp.into_body()),
        H2Writer::new(ctl_send),
        saw_local_cfg.clone(),
        saw_unregister.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(saw_local_cfg.load(Ordering::SeqCst));

    // 1. HTTP GET with :authority only (no Host header)
    {
        let req = Request::builder().method("GET").uri("https://app.example.com/hello").body(()).unwrap();
        let (resp_fut, _) = h2_client.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get(RESP_META_HEADER).unwrap(), META_ORIGIN);
        let ser = resp.headers().get(RESP_USER_HEADERS).unwrap().to_str().unwrap();
        let hdrs = deserialize_headers(ser).unwrap();
        assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-origin") && v == b"yes"));
        let mut body = Vec::new();
        H2Reader::new(resp.into_body()).read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"hello-from-origin");
    }

    // 2. TCP stream via Cf-Cloudflared-Proxy-Src
    {
        let req = Request::builder()
            .method("POST")
            .uri(format!("http://{tcp_origin}/"))
            .header(TCP_SRC_HEADER, "10.0.0.1:12345")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = h2_client.send_request(req, false).unwrap();
        send.send_data(Bytes::from_static(b"h2-tcp-echo"), true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = Vec::new();
        H2Reader::new(resp.into_body()).read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"h2-tcp-echo");
    }

    // 3. Remote config update over H2
    {
        let payload = serde_json::json!({
            "version": 5,
            "config": {"ingress":[{"service":"http_status:418"}]}
        })
        .to_string();
        let req = Request::builder()
            .method("POST")
            .uri("https://h2.cftunnel.com/")
            .header(UPGRADE_HEADER, "update-configuration")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = h2_client.send_request(req, false).unwrap();
        send.send_data(Bytes::from(payload), true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = Vec::new();
        H2Reader::new(resp.into_body()).read_to_end(&mut body).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["lastAppliedVersion"], 5);
        assert!(v["err"].is_null());
    }

    // Graceful shutdown
    let _ = sd_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), sup).await.unwrap().unwrap().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ctl_task).await;
    assert!(saw_unregister.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_edge_auto_fallback_quic_to_h2() {
    let (ca_pem, cert_der, key_der) = generate_edge_cert();
    let tls = rustls::ServerConfig::builder_with_provider(cfd_ingress::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    // Bind TCP only (no UDP socket on this port -> QUIC fails/times out -> fallback to H2)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();

    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ev2 = events.clone();
    let (reg_tx, mut reg_rx) = watch::channel(false);
    let (sd_tx, sd_rx) = watch::channel(false);

    let observer = Arc::new(move |ev: Event| {
        let mut g = ev2.lock().unwrap();
        match ev {
            Event::FallbackToHttp2 => g.push("fallback".into()),
            Event::Registered { protocol: Protocol::Http2, .. } => {
                g.push("registered-h2".into());
                let _ = reg_tx.send(true);
            }
            _ => {}
        }
    });

    let tcfg = TunnelConfig {
        creds: test_creds(),
        protocol: ProtocolMode::Auto,
        ha: 1,
        edge_ip: IpVersion::V4,
        region: String::new(),
        grace: Duration::from_secs(2),
        retries: 1,
        max_edge_addr_retries: 1,
        edge_override: vec![edge_addr],
        cacert_pem: Some(ca_pem),
        version: "0.1.0".into(),
        router: Router::new(Ingress::default_503()),
        local_config: None,
        features: vec![],
        observer: Some(observer),
    };
    let sup = tokio::spawn(cfd_protocol::supervisor::run(tcfg, sd_rx));

    // Accept the fallback H2 connection
    let saw_l = Arc::new(AtomicBool::new(false));
    let saw_u = Arc::new(AtomicBool::new(false));
    let (tcp, _) = tokio::time::timeout(Duration::from_secs(12), listener.accept()).await.unwrap().unwrap();
    let tls_stream = acceptor.accept(tcp).await.unwrap();
    let (mut h2_client, h2_conn) = h2::client::handshake(tls_stream).await.unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let ctl_req = Request::builder()
        .method("POST")
        .uri("https://h2.cftunnel.com/")
        .header(UPGRADE_HEADER, "control-stream")
        .body(())
        .unwrap();
    let (ctl_resp_fut, ctl_send) = h2_client.send_request(ctl_req, false).unwrap();
    let ctl_resp = ctl_resp_fut.await.unwrap();
    tokio::spawn(serve_mock_control(H2Reader::new(ctl_resp.into_body()), H2Writer::new(ctl_send), saw_l, saw_u));

    tokio::time::timeout(Duration::from_secs(5), reg_rx.wait_for(|v| *v)).await.unwrap().unwrap();
    let _ = sd_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), sup).await.unwrap().unwrap().unwrap();

    let recorded = events.lock().unwrap().clone();
    assert!(recorded.iter().any(|s| s == "fallback"), "expected FallbackToHttp2, got {recorded:?}");
    assert!(recorded.iter().any(|s| s == "registered-h2"), "expected H2 registration, got {recorded:?}");
}
