# Live E2E evidence (coordinator, Sydney 149.118.70.164 /tmp, 2026-12-19 01:11-01:23 CST)
- Rust amd64-musl quick tunnel QUIC: created wealth-prozac-importantly-sound.trycloudflare.com, Registered syd08, after DNS propagation curl /cfd-hello.txt -> "hello-cfd-rust" rc=0. PASS end-to-end.
- Official cloudflared same setup: filed-wit-its-incentive.trycloudflare.com also served hello-cfd-rust. RSS official 40100 kB vs rust 4760 kB (QUIC) / 4284 kB (http2).
- Rust --protocol http2: created dial-likelihood-touring-poster.trycloudflare.com, Registered syd08 protocol=http2, but hostname stayed NXDOMAIN (DoH Status 3) for >4 min, HTTP not proven for http2. QUIC hostnames also took ~3 min to resolve.
- SIGTERM did not stop rust processes within 1s (needed SIGKILL) - check graceful shutdown.
- Test processes cleaned up. Production tunnels/serv00 untouched.
