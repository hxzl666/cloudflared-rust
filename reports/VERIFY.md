# cloudflared-rust v0.1.0 — Independent Re-Verification (acct3)

**Verdict: PASS** (gate requires P0=0 and P1=0)

| Severity | Previous | Current | Delta |
|---|---:|---:|---:|
| P0 | 0 | **0** | 0 |
| P1 | 2 | **0** | -2 (all resolved) |
| P2 | 6 | **2** | -4 (4 fixed, 2 deferred/out-of-scope) |

---

## 1. `cargo test --workspace --offline` (rerun by verifier)
Command: `CARGO_BUILD_JOBS=2 cargo test --workspace --offline` — **66 passed, 0 failed, 0 ignored**, matching `reports/BUILD.md`:
- `cfd-cli` unit (`src/lib.rs`): 6 passed
- `cfd-cli` integration (`tests/cli_integration.rs`): 4 passed (including `cli_sigterm_graceful_shutdown_during_stalled_edge`)
- `cfd-ingress` unit (`src/lib.rs`): 14 passed
- `cfd-protocol` unit (`src/lib.rs`): 26 passed (including `origin_response_out_of_range_status_falls_back_to_502`, `parse_uuid_multibyte_does_not_panic`, `short_tunnel_secret_rejected`)
- `cfd-protocol` mock-edge (`tests/mock_edge.rs`): 4 passed (note: `mock_edge_quic_end_to_end` still self-skips in this VM due to sandbox UDP `EPERM`; framing/RPC replay, inverted H2 E2E, and QUIC→H2 fallback execute in full)
- `cfd-rpc` unit (`src/lib.rs`): 12 passed (including `malformed_double_far_bad_segment_returns_err`, `malformed_struct_list_negative_and_huge_counts_return_err`, `malformed_text_list_huge_count_returns_err`)

---

## 2. Rework Fix & Regression Verification

### Resolved P1 Findings (2 → 0)
- **P1-1 (`crates/cfd-protocol/src/h2t.rs` `origin_response` panic on out-of-range HTTP status) — RESOLVED**
  - `origin_response()` now maps `101` → `200`, validates all other codes via `http::StatusCode::from_u16(code).unwrap_or(http::StatusCode::BAD_GATEWAY)`, and replaces `.expect("valid response")` with `.unwrap_or_else(|_| cloudflared_error_response())`.
  - Regression test `h2t::tests::origin_response_out_of_range_status_falls_back_to_502` directly covers the repro (`0`, `1`, `99`, `1000`, `u16::MAX` → `502` with `META_ORIGIN`, plus `200` and `101` → `200`).
- **P1-2 (`crates/cfd-rpc/src/capnp.rs` panics on malformed edge messages) — RESOLVED**
  - All `self.segs[...]` indexing replaced with `.get(...)`; double-far `c_seg` is bounds-checked (`c_seg >= self.segs.len()`).
  - `struct_list()` rejects non-struct tags (`tag & 3 != 0`), rejects negative counts (`raw_count < 0`), caps element count at `MAX_LIST_ELEMENTS = 65_536`, and uses `checked_mul` / `checked_add` for `count * stride`, `words * 8`, and segment bounds.
  - `text_list()`, `byte_list()`, `resolve_struct()`, `data_bytes()`, `word()`, `from_bytes()`, and `read_message_after()` all use `.get(...)` and checked arithmetic.
  - Regression tests `malformed_double_far_bad_segment_returns_err` (segment 7 on 1-segment message for `text`, `data`, `struct_list`, `text_list`), `malformed_struct_list_negative_and_huge_counts_return_err` (`-1` with stride 0, `0x1fff_ffff` with stride 0, overflow `count * stride`), and `malformed_text_list_huge_count_returns_err` directly cover the previous repros.

### Resolved P2 Findings (4 fixed)
- **P2-1 (`crates/cfd-protocol/src/creds.rs` multibyte UTF-8 panic in `parse_uuid`) — RESOLVED:** Validates `s.is_ascii() && s.len() <= 36` before slicing. Covered by `parse_uuid_multibyte_does_not_panic` (exact 29×`a` + `é` + `a` repro).
- **P2-3 (`crates/cfd-protocol/src/quic.rs` unbounded wait on 6-byte stream signature) — RESOLVED:** `handle_stream()` now wraps `recv.read_exact(&mut sig)` in `STREAM_SIG_TIMEOUT` (5s) + `shutdown.wait_for(|v| *v)`.
- **P2-4 (`crates/cfd-protocol/src/creds.rs` missing ≥ 32-byte secret check) — RESOLVED:** `build()` rejects secrets shorter than 32 bytes. Covered by `short_tunnel_secret_rejected`.
- **P2-5 (`crates/cfd-protocol/src/h2t.rs` dead code `method_head`) — RESOLVED:** Removed.

### SIGTERM Graceful Shutdown Spot-Check — PASS
- Code review confirms `SIGTERM` is registered synchronously in `install_signal_handler()` (`app.rs`), `shutdown` is wired into `Edge::discover()` (`supervisor.rs`), QUIC/H2 connect/handshake/control-stream waits (`quic.rs`, `h2t.rs`), `registerConnection` / `updateLocalConfiguration` (`ctrl.rs`), and edge-initiated QUIC RPC streams (`quic.rs`). `inflight` tracking on QUIC is now scoped strictly to data streams (idle RPC streams no longer block drain), `unregisterConnection` timeout is capped at `grace.min(2s).max(200ms)` (was 30s), and post-close flush wait is capped at `100ms`.
- Live spot-check on both rebuilt release amd64 binaries (`cloudflared-rust-linux-amd64-glibc` and `cloudflared-rust-linux-amd64-musl`) against a stalled local TCP edge:
  - `amd64-glibc`: `SIGTERM` → exit `0` in `0.003s`
  - `amd64-musl`: `SIGTERM` → exit `0` in `0.003s`
- Integration test `cli_sigterm_graceful_shutdown_during_stalled_edge` passes (`< 1s`, exit `0`).

### Remaining P2 Findings (2)
1. **`hello_world` service unsupported** (`crates/cfd-ingress/src/*`): Explicitly out of scope per SPEC §2.3, though official `cloudflared tunnel ingress validate` accepts it.
2. **Minor CLI error wording & bad-token exit code** (exits `1` vs official `255` for bad token; minor message text differences): Not required by SPEC.

---

## 3. Rebuilt Package Audit — PASS
- Outer checksum: `(cd package && sha256sum -c SHA256SUMS)` → `cloudflared-rust-v0.1.0-linux-release.tar.gz: OK`
  - Size: `8,347,358` bytes (matches `BUILD.md`)
  - SHA256: `366e4b949513cb5f892386a1bc2396f32f1fd97d2b2fb8f3f56ca7dbddfe8823` (matches `BUILD.md`)
- Extracted tarball (`cloudflared-rust-v0.1.0-linux-release/`) contains 4 stripped binaries + inner `SHA256SUMS`. All 4 inner hashes verify `OK` and match `BUILD.md`:

| Artifact | Size (bytes) | Linkage / Type | SHA256 |
|---|---:|---|---|
| `cloudflared-rust-linux-amd64-glibc` | 5,131,704 | ELF 64-bit x86-64 PIE, dynamic (glibc), stripped | `dfe17a9d0fb5c0290a3d43f62750754afbd8dab24378b266aaa6eeef84745946` |
| `cloudflared-rust-linux-amd64-musl` | 5,234,144 | ELF 64-bit x86-64 PIE, static-pie (musl), stripped | `1997546eb499ab674335097b08a65471e5f7fb35d841a44d3349ea9029909549` |
| `cloudflared-rust-linux-arm64-glibc` | 4,603,352 | ELF 64-bit ARM aarch64 PIE, dynamic (glibc), stripped | `616599911e1dc709da31e19e66f4a7429e81c3f2a91b428a8a04d4490aecfb38` |
| `cloudflared-rust-linux-arm64-musl` | 4,275,136 | ELF 64-bit ARM aarch64, static (musl), stripped | `346345d7724664ef24c7817b968ce01e91ddb4361829dcec29943a2437e907fb` |

- All 4 binaries are ≤ 5.0 MiB (well under the 12 MiB gate and 8 MiB stretch target).
- Smoke tests on both amd64 binaries: `--version` → `cloudflared version 0.1.0 (built cloudflared-rust)`; `version --short` → `0.1.0`.
- ARM64 binaries were checked via `file` and `sha256sum` only (no ARM64 emulator in this VM).

---

## 4. CLI / Config Parity (carried forward from initial verification)
- `tunnel ingress validate` matches official `cloudflared` (`2026.10.7`) on 9/10 corpus cases (only `hello_world` differs, out of scope per SPEC §2.3).
- `--help` covers all in-scope flags in SPEC §2.1.
- TLS verification, token/secret logging, QUIC/H2 framing, registration RPC, DNS parser, ingress matching, and resource caps remain clean.

---

## 5. RSS & Live E2E Status (per `reports/E2E-SYDNEY.md`)
- **Live QUIC Quick Tunnel E2E — PASS (coordinator, Sydney):** `cloudflared-rust-linux-amd64-musl` registered on `syd08` and served HTTP `/cfd-hello.txt` → `"hello-cfd-rust"` (`rc=0`) end-to-end.
- **RSS (coordinator, Sydney):** Rust `4,760 kB` (QUIC) / `4,284 kB` (HTTP/2) vs official `cloudflared` `40,100 kB` (~8.4× lower; well under the 12 MB gate).
- **Live HTTP/2 Quick Tunnel E2E — PARTIAL:** Registered on `syd08` with `protocol=http2`, but the trycloudflare hostname stayed `NXDOMAIN` (DoH Status 3) for >4 min so real-edge HTTP/2 data plane remains unproven (covered locally by `mock_edge_h2_end_to_end` and `mock_edge_auto_fallback_quic_to_h2`).
- Note: Re-testing live Sydney `SIGTERM` with the rebuilt binaries was not performed in this VM (no egress); local release-binary `SIGTERM` spot-checks passed in `0.003s`.
