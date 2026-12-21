# cloudflared-rust

Rust rewrite of Cloudflare Tunnel client (`cloudflared`), wire-compatible
with the official Go implementation — QUIC (HTTP/2 fallback) transport,
Cap'n Proto RPC registration, named-tunnel and quick-tunnel support.

The goal is a drop-in, low-memory replacement for the official
`cloudflared` binary at the edge: same CLI/config surface, much smaller
RSS footprint (see [Verification](#verification)).

## Status

- Workspace `v0.1.0`, edition 2024, `rust-version = 1.85`
- Binary: `cloudflared-rust` (crate `crates/cfd-cli`)
- License: Apache-2.0

## Build

Requires Rust 1.85+.

```bash
cargo build --release
```

Release profile is tuned for size: `opt-level = "s"`, thin LTO,
`panic = "abort"`, stripped symbols (see workspace `Cargo.toml`).

Prebuilt targets verified to compile/link: `x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`,
`aarch64-unknown-linux-musl` (ARM binaries compile-checked with `file`;
not run on ARM hardware here).

## Usage

The CLI mirrors the official `cloudflared` command/flag layout
(flags may appear before or after subcommands, `--flag value` or
`--flag=value`):

```bash
# version
cloudflared-rust --version
cloudflared-rust version --short

# quick tunnel (auto protocol selection)
cloudflared-rust tunnel

# named tunnel
cloudflared-rust tunnel run <tunnel-name>
cloudflared-rust tunnel run --token <token>

# validate ingress config
cloudflared-rust tunnel ingress validate [--json '<json>']
```

Common flags follow the official tool: `--config`, `--protocol`
(`quic`/`http2`/`auto`), `--url`, `--hostname`, `--region`, `--credentials-file`,
`--token` / `--token-file`, `--no-autoupdate`, log level/transport options.

## Layout

```
Cargo.toml           workspace manifest (members: cfd-rpc, cfd-protocol, cfd-ingress, cfd-cli)
crates/
  cfd-rpc/           Cap'n Proto RPC framing + QUIC stream protocol
  cfd-protocol/      tunnel registration / protocol types
  cfd-ingress/       ingress config parsing, HTTP/WS/TCP proxying
  cfd-cli/           CLI binary (args, quick tunnel, run, validate)
SPEC.md              full technical specification (protocol inventory w/ official citations)
reports/             build / verification / E2E reports
package/             release packaging assets
prompts/             task prompts used to drive the rewrite stages
reference/           official Go reference material (not vendored code)
```

## Verification

- **Live edge E2E** (Sydney host): quick tunnel served traffic correctly;
  RSS official `40100 kB` vs rust `4760 kB` (QUIC) / `4284 kB` (http2).
  See `reports/E2E-SYDNEY.md`.
- **Idle RSS**: `5.46 MiB` measured. Loaded RSS under 100 concurrent live
  edge streams not yet measured on an unproxied host — see `reports/BUILD.md`.
- Integration/unit tests live in each crate (`crates/*/tests/`), e.g.
  `crates/cfd-cli/tests/cli_integration.rs`.

## Notes

- The reference Go implementation is `cloudflare/cloudflared` tag
  `2026.12.2` (in `reference/official/`); the `reference/libcfd/` Rust
  implementation was used only as a protocol cross-check (no code copied).
- Full parity spec, wire framing, transport parameters, and edge quirks
  are documented in `SPEC.md` with file:line citations into the official
  source.
