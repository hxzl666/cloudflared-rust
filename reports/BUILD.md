# `cloudflared-rust` v0.1.0 Build Report (acct1)

## Progress Log
- [x] Stage 1: workspace + `cfd-rpc` (original Cap'n Proto codec, RPC framing, `tunnelrpc` / `quic_metadata_protocol` schemas) — 9 unit tests pass
- [x] Stage 2: `cfd-ingress` (config.yml subset, ingress validation/matching, HTTP/1.1 origin client, WebSocket framing, router, minimal logger) — 14 unit tests pass
- [x] Stage 3: `cfd-protocol` (credentials/token decoding, DNS SRV + DoT fallback, edge region balancing, TLS 1.3 + embedded Cloudflare Origin CAs, QUIC & inverted HTTP/2 transports, supervisor/fallback/backoff/shutdown) — 23 unit tests pass
- [x] Stage 4: `cfd-cli` binary (`cloudflared-rust` v0.1.0: `--version`/`version --short`, `tunnel --url` quick tunnel client, `tunnel run`, `tunnel ingress validate`, signal handling, optional `--metrics`) — 6 unit + 3 CLI integration tests pass
- [x] Stage 5: mock-edge tests (QUIC framing/RPC replay, inverted HTTP/2 end-to-end, `auto` QUIC->H2 fallback, remote config push, graceful `unregisterConnection` shutdown) — 4 tests pass (59 total across workspace)
- [x] Stage 6: 4-target release builds (`amd64` glibc+musl, `arm64` glibc+musl), packaging (`package/cloudflared-rust-v0.1.0-linux-release.tar.gz` + `SHA256SUMS`), E2E attempts, RSS comparison vs official `cloudflared`
- [x] Rework (post-VERIFY / E2E-SYDNEY): fixed P1-1 (`h2t.rs` out-of-range status panic), P1-2 (`capnp.rs` malformed message bounds/capacity/overflow panics), P2-1 (`creds.rs` multibyte UTF-8 UUID panic), P2-3 (`quic.rs` stream signature read timeout), P2-4 (`creds.rs` ≥ 32-byte secret check), P2-5 (`h2t.rs` dead code), and SIGTERM graceful shutdown stalls; added 7 regression tests (66 total pass); rebuilt all 4 targets and repackaged `v0.1.0`

---

## 1. What Was Implemented

Cargo workspace (`edition = "2024"`, version `0.1.0`, binary name `cloudflared-rust`) with 4 original crates:

- **`crates/cfd-rpc`**: Self-contained Cap'n Proto unpacked wire codec (`capnp.rs`) and Cap'n Proto RPC client/server (`rpc.rs`) implementing `RegistrationServer` (`registerConnection`, `unregisterConnection`, `updateLocalConfiguration`), `ConfigurationManager` (`updateConfiguration`), and QUIC data-stream `ConnectRequest`/`ConnectResponse` framing (`0x0A 0x36 0xCD 0x12 0xA1 0x3E` + `"01"`, RPC stream `0x52 0xBB 0x82 0x5C 0xDB 0x65`).
- **`crates/cfd-ingress`**:
  - `config.rs`: YAML/JSON `config.yml` subset parser (`tunnel`, `credentials-file`, `ingress`, `protocol`, `loglevel`, `ha-connections`, `originRequest`, `url`, `token`, `token-file`, `region`, `edge-ip-version`, `grace-period`, `retries`, `metrics`, `cacert`, `edge`), Go-style duration parser, and unknown top-level key warnings.
  - `ingress.rs`: Rule compiler & validator (exact hostname, leading `*.example.com` wildcard, IDNA/punycode, port stripping, unanchored `regex::Regex` path matching, `http://`/`https://`/`tcp://`/`http_status:` targets, mandatory last catch-all rule).
  - `http1.rs`, `ws.rs`, `tls.rs`, `proxy.rs`: HTTP/1.1 origin client, WebSocket framing & `tcp://` WS-to-TCP bridge, raw TCP origin forwarding, `Router` with atomic ingress replacement on remote `updateConfiguration`.
  - `log.rs`: Minimal RFC 3339 leveled stderr logger.
- **`crates/cfd-protocol`**:
  - `creds.rs`: Named tunnel credentials JSON (`AccountTag`, `TunnelSecret`, `TunnelID`, `Endpoint`) and base64 connector token (`a`, `s`, `t`, `e`) decoder producing 16-byte big-endian UUID + raw secret bytes.
  - `dns.rs` & `edge.rs`: SRV lookup (`_v2-origintunneld._tcp.argotunnel.com`, regional `<region>-` prefix) with DNS-over-TLS (`1.1.1.1:853`, SNI `cloudflare-dns.com`) fallback, region balancing, address rotation, and IPv6->IPv4 fallback window.
  - `tlscfg.rs`: TLS 1.3 config (`rustls` + `ring`) with embedded 3 Cloudflare Origin/Pull root CAs (`cloudflare_ca.pem`) + system roots (or `--cacert` override), SNI `quic.cftunnel.com` + ALPN `argotunnel` for QUIC, SNI `h2.cftunnel.com` (no ALPN) for HTTP/2.
  - `quic.rs`: `quinn` QUIC transport (Stream 0 control RPC, edge-initiated data & RPC streams, `ConnectResponse` error FIN vs mid-body `RST_STREAM`, bounded `max_concurrent_bidi_streams = 4096` to avoid `quinn-proto`'s `StreamsState::new` pre-allocation hang on `1 << 60`).
  - `h2t.rs`: Inverted HTTP/2 server over outbound TLS (`h2::server`), stream classification (`update-configuration`, `websocket`, `Cf-Cloudflared-Proxy-Src` TCP, `control-stream`, HTTP), `:authority` -> `Host` reconstruction, `cf-cloudflared-response-headers` base64 serialization, `cf-cloudflared-response-meta`, `101 -> 200` rewrite, and H2 remote config reply (`{"lastAppliedVersion":N,"err":...}`).
  - `supervisor.rs` & `backoff.rs`: HA connection supervisor (`connIndex = 0` first, `1..N-1` staggered by `1s`), `auto` QUIC->HTTP/2 fallback, jittered exponential backoff, `EDUPCONN` rotation, `RateLimitExceeded` slot stop, and graceful shutdown (`unregisterConnection` + in-flight drain up to `--grace-period`).
- **`crates/cfd-cli`**:
  - Binary `cloudflared-rust` (`args.rs`, `quick.rs`, `validate.rs`, `app.rs`): `--version`/`-v`/`-V`/`version --short`, `tunnel --url` (quick tunnel API `POST <quick-service>/tunnel` with IPv6->IPv4 fallback, 15s timeout, 1 MiB cap, `close_notify` tolerance), `tunnel run [TUNNEL]` (`--token`, `--token-file`, `--credentials-file`, `config.yml`), `tunnel ingress validate` (`--json`, `--config`, default paths, stdin), `SIGINT`/`SIGTERM` graceful shutdown, and optional `--metrics` (`/metrics`, `/ready`).

---

## 2. Test Results (Verbatim Counts)

Command: `CARGO_BUILD_JOBS=2 cargo test --workspace --offline` — **66 passed, 0 failed, 0 ignored**:

| Test Binary / Crate | Result |
|---|---|
| `cfd-cli` unit tests (`src/lib.rs`) | `test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s` |
| `cfd-cli` integration tests (`tests/cli_integration.rs`) | `test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s` |
| `cfd-ingress` unit tests (`src/lib.rs`) | `test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s` |
| `cfd-protocol` unit tests (`src/lib.rs`) | `test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s` |
| `cfd-protocol` mock-edge tests (`tests/mock_edge.rs`) | `test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.18s` |
| `cfd-rpc` unit tests (`src/lib.rs`) | `test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |

### Rework Fixes & Regression Tests (VERIFY.md + E2E-SYDNEY.md)
- **P1-1 (`crates/cfd-protocol/src/h2t.rs`):** `origin_response()` now validates status codes via `http::StatusCode::from_u16` (falling back to `502` on out-of-range codes such as `0`, `99`, `1000`, `u16::MAX`) and removes `.expect("valid response")`. Regression test: `h2t::tests::origin_response_out_of_range_status_falls_back_to_502`.
- **P1-2 (`crates/cfd-rpc/src/capnp.rs`):** Replaced all unchecked `self.segs[...]` indexing with `.get(...)`, validated double-far `c_seg` bounds, rejected negative composite-list counts and non-struct tags, capped list element counts at `MAX_LIST_ELEMENTS = 65_536` (preventing zero-stride OOM/capacity overflow), and used checked arithmetic throughout `from_bytes`, `read_message_after`, `word`, `follow`, `resolve_struct`, `data_bytes`, `byte_list`, `struct_list`, and `text_list`. Regression tests: `capnp::tests::malformed_double_far_bad_segment_returns_err`, `malformed_struct_list_negative_and_huge_counts_return_err`, `malformed_text_list_huge_count_returns_err`.
- **P2-1 & P2-4 (`crates/cfd-protocol/src/creds.rs`):** `parse_uuid()` now validates ASCII before slicing (fixing the multibyte UTF-8 panic) and `build()` enforces the SPEC §1.6 minimum 32-byte tunnel secret length. Regression tests: `creds::tests::parse_uuid_multibyte_does_not_panic`, `creds::tests::short_tunnel_secret_rejected`.
- **P2-3 (`crates/cfd-protocol/src/quic.rs`) & P2-5 (`crates/cfd-protocol/src/h2t.rs`):** Added a 5s timeout + shutdown select on the 6-byte QUIC stream signature read in `handle_stream()`, and removed the unused `method_head` binding in `h2t.rs`.
- **SIGTERM Graceful Shutdown (`app.rs`, `supervisor.rs`, `ctrl.rs`, `quic.rs`, `h2t.rs`):** Registered `SIGTERM` synchronously in `install_signal_handler()`, wired `shutdown` into `Edge::discover()`, QUIC/H2 connect/handshake/control-stream wait, `registerConnection`/`updateLocalConfiguration`, and edge-initiated QUIC RPC streams; scoped QUIC `inflight` tracking strictly to data streams; capped `unregisterConnection` RPC timeout at `grace.min(2s)` (was 30s) and post-close flush wait at `100ms` (was 500ms/300ms). Regression test: `cli_integration::cli_sigterm_graceful_shutdown_during_stalled_edge` (exits 0 in <1s).
- **Documented / Deferred P2s:**
  - **P2-2 (`hello_world` service):** Explicitly out of scope per SPEC §2.3.
  - **P2-6 (error wording & bad-token exit code 1 vs 255):** Minor formatting/exit-code difference not required by SPEC.

### CLI & `tunnel ingress validate` Parity vs Official `cloudflared` (`2026.10.7`)
- `--version` / `version --short`: format parity verified (`cloudflared version 0.1.0 (built cloudflared-rust)` / `0.1.0`).
- `tunnel ingress validate --json` corpus (10 valid + invalid cases covering exact host, wildcard+path regex, `tcp://`, missing catch-all, non-last catch-all, port in hostname, invalid wildcard, invalid regex, URL with path, invalid `http_status:99`): **10/10 exact exit-code matches** against `/home/hatch/workspace/cloudflared/cloudflared`.

> **Note on `mock_edge_quic_end_to_end`:** This VM sandbox rejects all UDP `sendto()` syscalls with `EPERM` (`Operation not permitted`), even on `127.0.0.1` loopback. Consequently, `mock_edge_quic_end_to_end` detects `EPERM` on loopback UDP and exits early with a skip notice, while `mock_edge_quic_framing_and_rpc_replay` unconditionally exercises the full QUIC control stream, QUIC data-stream framing (`ConnectRequest`/`ConnectResponse` HTTP 200, catch-all 404, raw TCP echo), and QUIC RPC stream (`updateConfiguration`) over in-memory duplex streams, and `mock_edge_auto_fallback_quic_to_h2` verifies `auto` QUIC failure -> HTTP/2 fallback end-to-end.

---

## 3. Release Builds & Packaging (All 4 Targets)

Profile: `opt-level = "s"`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.

| Target | Artifact Name (in tarball) | Size (bytes / MiB) | Linkage | SHA256 |
|---|---|---|---|---|
| `x86_64-unknown-linux-gnu` | `cloudflared-rust-linux-amd64-glibc` | `5,131,704` (4.9 MiB) | dynamically linked (glibc), stripped | `dfe17a9d0fb5c0290a3d43f62750754afbd8dab24378b266aaa6eeef84745946` |
| `x86_64-unknown-linux-musl` | `cloudflared-rust-linux-amd64-musl` | `5,234,144` (5.0 MiB) | static-pie linked (musl), stripped | `1997546eb499ab674335097b08a65471e5f7fb35d841a44d3349ea9029909549` |
| `aarch64-unknown-linux-gnu` | `cloudflared-rust-linux-arm64-glibc` | `4,603,352` (4.4 MiB) | dynamically linked (ARM64 glibc), stripped | `616599911e1dc709da31e19e66f4a7429e81c3f2a91b428a8a04d4490aecfb38` |
| `aarch64-unknown-linux-musl` | `cloudflared-rust-linux-arm64-musl` | `4,275,136` (4.1 MiB) | statically linked (ARM64 musl), stripped | `346345d7724664ef24c7817b968ce01e91ddb4361829dcec29943a2437e907fb` |

- **Official Go `cloudflared` (`2026.10.7` linux/amd64) size:** `40,274,445` bytes (39 MiB) — `cloudflared-rust` is **~7.8x smaller** (well under the SPEC 12 MiB target and 8 MiB stretch target).
- **Release Package:** `package/cloudflared-rust-v0.1.0-linux-release.tar.gz`
  - Size: `8,347,358` bytes (8.0 MiB)
  - SHA256 (`package/SHA256SUMS`): `366e4b949513cb5f892386a1bc2396f32f1fd97d2b2fb8f3f56ca7dbddfe8823`
  - Both `amd64-glibc` and `amd64-musl` binaries were smoke-tested (`--version`) on this host.

---

## 4. E2E Attempts (VM Egress Proxy)

No production tunnel or external host was touched. Local quick-tunnel E2E attempts from this VM against `https://api.trycloudflare.com/tunnel`:

1. `./target/x86_64-unknown-linux-gnu/release/cloudflared-rust tunnel --url http://127.0.0.1:8080`:
   - Output: `quick tunnel provisioning failed with status 403` (matches `reference/official-quick-http2.log`).
2. `./target/x86_64-unknown-linux-gnu/release/cloudflared-rust tunnel --url http://127.0.0.1:8080 --protocol http2`:
   - Output: `failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel": peer closed connection without sending TLS close_notify` (VM egress proxy dropped TLS connection).

---

## 5. RSS Measurement vs Official `cloudflared`

Measured identically on Linux x86_64 with a dummy base64 connector token, `--protocol http2`, `--ha-connections 4`, `--edge 127.0.0.1:19999` (no production tunnel), reading `/proc/<pid>/status` after 2s steady state:

| Binary | `VmRSS` | `VmHWM` | `VmSize` | Threads |
|---|---|---|---|---|
| `cloudflared-rust` (`v0.1.0`, amd64-glibc) | **5,592 kB (5.46 MiB)** | 5,592 kB | 279,212 kB | 5 |
| Official `cloudflared` (`2026.10.7`, Go) | **42,988 kB (41.98 MiB)** | 44,852 kB | 1,360,976 kB | 9 |

`cloudflared-rust` uses **~7.7x less RSS** than official `cloudflared` and is well within the SPEC `≤ 12 MB` idle RSS budget.

---

## 6. Unverified Items (Require Direct-Edge / Target Hardware)

1. **Live Cloudflare edge QUIC & HTTP/2 interop:** Blocked in this VM by egress proxy (403/EOF on `api.trycloudflare.com`) and sandbox UDP `EPERM`. Live `registerConnection`/`unregisterConnection` Cap'n Proto RPC interop, `quinn`+`rustls` TLS 1.3 handshake (`quic.cftunnel.com`, ALPN `argotunnel`), and inverted `h2::server` behavior under real Cloudflare edge traffic must be verified on an unproxied host (e.g., Sydney test host).
2. **Live Quick Tunnel & Named Tunnel E2E (SPEC G7b, G8):** Must be run on an unproxied host with real `trycloudflare.com` and test tunnel credentials.
3. **Live loopback UDP `mock_edge_quic_end_to_end`:** Auto-skipped in this VM due to sandbox `EPERM` on UDP `sendto()`; will run automatically on any host permitting loopback UDP.
4. **ARM64 binary execution:** Both `aarch64-unknown-linux-gnu` and `aarch64-unknown-linux-musl` compiled and linked cleanly (verified via `file`), but were not executed on ARM64 hardware/QEMU here.
5. **Loaded RSS under 100 concurrent live edge streams:** Idle RSS was measured (`5.46 MiB`); loaded RSS under live edge traffic remains to be measured on an unproxied host.
