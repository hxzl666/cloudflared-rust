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
