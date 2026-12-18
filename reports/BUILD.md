# cloudflared-rust v0.1.0 build report (acct1)

## Progress log
- [x] Stage 1: workspace + `cfd-rpc` (own Cap'n Proto codec, RPC framing, tunnelrpc/quic-metadata schemas) — 9 unit tests pass
- [x] Stage 2: `cfd-ingress` (config, ingress validation/matching, HTTP/1.1 origin client, WS framing, router) — 14 unit tests pass
- [x] Stage 3: `cfd-protocol` (creds, DNS/SRV, edge discovery, QUIC, H2, supervisor) — 22 unit tests pass
- [x] Stage 4: `cfd-cli` binary (`cloudflared-rust`, quick tunnel client, `tunnel run`, `tunnel ingress validate`, `--version`, signals, metrics) — 6 unit tests pass
- [ ] Stage 5: mock-edge tests
- [ ] Stage 6: release builds (4 targets), packaging, RSS
