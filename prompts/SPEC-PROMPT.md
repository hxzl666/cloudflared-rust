You are acct1, spec author. Workspace: ~/workspace/cloudflared-rust/
Write SPEC.md only (no code yet). Goal: Rust cloudflared-compatible tunnel client v0.1, rust-anything method: record official behavior, replay, diff, gate.

Reference material in reference/: official/ = cloudflare/cloudflared (Apache-2.0 Go, read behavior + tunnelrpc/proto Cap'n Proto schemas), libcfd/ = existing Rust impl (reference only, do NOT copy code; note what protocol facts it confirms), official-quick*.log = recorded official CLI behavior (quick tunnel provisioning 403 via this VM egress proxy; edge network may need Sydney test host).

Scope v0.1:
- Named tunnel: connector token AND credentials file (tunnel credentials JSON: AccountTag/TunnelSecret/TunnelID)
- Quick tunnel: POST https://api.trycloudflare.com/tunnel, parse response, serve
- Edge transports: QUIC + HTTP/2 with fallback (protocol auto/quic/http2 flag)
- Cap'n Proto registration RPC as official (registerConnection etc from official schemas)
- Ingress: hostname/path -> http://localhost:port, tcp:// service, catch-all 404; config.yml subset (tunnel, credentials-file, ingress rules, protocol, loglevel)
- CLI: `tunnel run --token <T>`, `tunnel run` (config), `tunnel --url http://localhost:port`, `--version`/`version`, `tunnel ingress validate` if cheap
- Reconnect with backoff, multiple edge connections (default 4 like official, configurable), graceful shutdown
- Metrics endpoint optional (skip if time)

SPEC.md must contain:
1. Protocol inventory with file:line citations into reference/official (edge discovery SRV, TLS ALPN/SNI, QUIC stream framing, HTTP/2 CONNECT handling, Cap'n Proto schema list, auth payloads, quick tunnel API request/response shape)
2. CLI/config contract table vs official (exact flags in scope, out of scope list)
3. Architecture: crates, key deps (quinn/rustls, h2, capnp), memory budget (RSS target << official ~40MB binary; measure)
4. Record/replay gate: behavior tests list (CLI output diff, config parse diff vs official `ingress validate`, quick tunnel E2E, named tunnel if creds, ingress routing matrix, reconnect)
5. Risks/unknowns explicitly (edge protocol details that must be verified live)

English only. Save SPEC.md in workspace root. End with summary of open risks.
