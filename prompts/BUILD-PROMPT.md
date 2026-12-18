You are acct1, builder. Workspace: ~/workspace/cloudflared-rust/
Implement v0.1 per SPEC.md fully. Read SPEC.md first. Reference official/ and libcfd/ for protocol facts only; write original code, do not copy libcfd code.

Deliverables:
- Cargo workspace, binary name `cloudflared-rust`, version 0.1.0
- Named tunnel via --token and credentials file; quick tunnel; QUIC + HTTP/2 transports with fallback; Cap'n Proto registration; ingress hostname/path -> http, tcp, catch-all 404; config.yml subset; CLI per SPEC (tunnel run --token, tunnel --url, --version, tunnel ingress validate)
- Tests: unit + mock-edge replay where feasible; cargo test passes
- Build release amd64 glibc+musl, arm64 glibc+musl (cross; use rustup targets + appropriate linkers; if arm64 toolchain blocked, document exact blocker and still deliver amd64)
- Package package/cloudflared-rust-v0.1.0-linux-release.tar.gz + SHA256SUMS; report sizes/sha256, binary sizes
- reports/BUILD.md: what implemented, test results verbatim counts, E2E attempts (quick tunnel from this VM will likely 403 via proxy - record honestly; do NOT touch any production tunnel/serv00), RSS measurement vs official ~/workspace/cloudflared/cloudflared if measurable, unverified items
- CARGO_BUILD_JOBS=2, reuse target dir, do not cargo clean. Save progress to reports/BUILD.md as stages complete so interruption resumes.
- Commit to git in workspace (init if needed) at milestones.

English only. Work to completion; if a protocol piece blocks, implement best-effort + document, do not stop early.
