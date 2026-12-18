//! Integration tests executing the `cloudflared-rust` binary directly.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cloudflared-rust"))
}

#[test]
fn cli_version_outputs() {
    let out = bin().arg("--version").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("cloudflared version 0.1.0"), "got: {s}");

    let out = bin().args(["version", "--short"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0.1.0");
}

#[test]
fn cli_ingress_validate_json_and_errors() {
    let ok = r#"{"ingress":[{"hostname":"app.test","service":"http://127.0.0.1:8080"},{"service":"http_status:404"}]}"#;
    let out = bin().args(["tunnel", "ingress", "validate", "--json", ok]).output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK"));

    let bad = r#"{"ingress":[{"hostname":"app.test","service":"http://127.0.0.1:8080"}]}"#;
    let out = bin().args(["tunnel", "ingress", "validate", "--json", bad]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Validation failed:"));
}

#[test]
fn cli_invalid_protocol_and_missing_creds() {
    let out = bin().args(["tunnel", "run", "--protocol", "bogus"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid protocol"), "got: {err}");

    let out = bin().args(["tunnel", "run"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("credentials") || err.contains("--token"), "got: {err}");
}

#[cfg(unix)]
#[test]
fn cli_sigterm_graceful_shutdown_during_stalled_edge() {
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // Accept TCP and stall forever (simulating an edge mid-TLS/H2 handshake).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _accept_thread = std::thread::spawn(move || {
        let _keep = listener.accept().ok();
        std::thread::sleep(Duration::from_secs(5));
    });

    // Valid 32-byte secret token.
    let tok = "eyJhIjoiYWNjdCIsInMiOiJCb2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjPSIsInQiOiIxYjRhYjBiMS0wZjVjLTRiN2UtOWEzZS0wYzRkMmY2YjdhMTEifQ==";
    let mut child = bin()
        .args(["tunnel", "run", "--token", tok, "--protocol", "http2", "--ha-connections", "1", "--edge", &addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Give the process time to connect and stall on TLS handshake.
    std::thread::sleep(Duration::from_millis(250));

    let t0 = Instant::now();
    let status = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(status.success());

    let deadline = Instant::now() + Duration::from_secs(2);
    let exit = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break Some(st);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let elapsed = t0.elapsed();
    let st = exit.expect("cloudflared-rust did not exit on SIGTERM within 2s");
    assert!(st.success(), "expected exit 0 on SIGTERM, got {st:?}");
    assert!(elapsed < Duration::from_secs(1), "SIGTERM shutdown took {elapsed:?}, expected < 1s");
}
