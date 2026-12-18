# cloudflared-rust v0.1.0 build report (acct1)

## Progress log
- [x] Stage 1: workspace + `cfd-rpc` (own Cap'n Proto codec, RPC framing, tunnelrpc/quic-metadata schemas) — 9 unit tests pass
- [x] Stage 2: `cfd-ingress` (config, ingress validation/matching, HTTP/1.1 origin client, WS framing, router) — 14 unit tests pass
- [x] Stage 3: `cfd-protocol` (creds, DNS/SRV, edge discovery, QUIC, H2, supervisor) — 23 unit tests pass
- [x] Stage 4: `cfd-cli` binary (`cloudflared-rust`, quick tunnel client, `tunnel run`, `tunnel ingress validate`, `--version`, signals, metrics) — 6 unit + 3 CLI integration tests pass
- [x] Stage 5: mock-edge tests (QUIC framing/RPC replay, inverted H2 end-to-end, auto QUIC->H2 fallback, graceful shutdown) — 4 tests pass (59 total across workspace)
- [ ] Stage 6: release builds (4 targets), packaging, RSS
