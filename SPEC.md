# `cloudflared-rust` v0.1 Technical Specification

**Status:** Draft (Specification Only — No Implementation Yet)  
**Target:** Rust `cloudflared`-compatible tunnel client (`v0.1`)  
**Methodology:** `rust-anything` — record official `cloudflared` behavior, build deterministic replay harnesses, diff outputs/wire frames, and gate merges on parity + memory/size budgets.

## Reference Baseline

| Reference | Source / Commit | Role |
|---|---|---|
| `reference/official/` | `cloudflare/cloudflared` tag `2026.12.2` (`73fc76d`, Apache-2.0) | Authoritative Go implementation, CLI/config behavior, and `.capnp` schemas |
| `reference/libcfd/` | Rust reference implementation (`4f7f333`) | Protocol cross-check & edge quirk confirmation only (**do not copy code**) |
| `reference/official-quick.log` | Recorded official CLI run (default QUIC) | Captures quick-tunnel banner and egress proxy timeout (`context deadline exceeded`) |
| `reference/official-quick-http2.log` | Recorded official CLI run (`--protocol http2`) | Captures quick-tunnel banner and VM egress proxy `status 403` error format |

> **Environment Note:** In this VM, outbound traffic traverses an egress proxy that blocks UDP/QUIC and causes `POST https://api.trycloudflare.com/tunnel` to time out or return HTTP `403` (`reference/official-quick.log:L3`, `reference/official-quick-http2.log:L3`). Live edge verification (quick tunnel and named tunnel E2E) must be executed from a host with direct edge connectivity (e.g., Sydney test host).

---

## 1. Protocol Inventory (with `reference/official` Citations)

All `file:line` citations below are relative to `reference/official/`.

### 1.1 Edge Discovery (DNS SRV & Region Balancing)

| Mechanism | Official Behavior | Citation |
|---|---|---|
| Default SRV query | `_v2-origintunneld._tcp.argotunnel.com` (`srvService = "v2-origintunneld"`, `srvProto = "tcp"`, `srvName = "argotunnel.com"`) | `edgediscovery/allregions/discovery.go:L16-L20`, `L116-L119` |
| Regional SRV query | `RegionalServiceName(region)` prepends `<region>-` when non-empty (e.g., `_us-v2-origintunneld._tcp.argotunnel.com`). Region comes from `--region` or `Credentials.Endpoint` (error if both set). | `edgediscovery/allregions/regions.go:L139-L145`, `cmd/cloudflared/tunnel/configuration.go:L202-L214` |
| DoT fallback | If system `LookupSRV` fails (and context not cancelled), falls back to DNS-over-TLS to `1.1.1.1:853` with SNI `cloudflare-dns.com`, timeout `15s`. | `edgediscovery/allregions/discovery.go:L24-L26`, `L99`, `L119-L138`, `L159-L176` |
| Target resolution | Each SRV target is resolved via `LookupIPAddr`; each IP produces an `EdgeAddr` with both TCP and UDP endpoints on `srv.Port` (7844) tagged with `V4`/`V6`. | `edgediscovery/allregions/discovery.go:L178-L199` |
| Region topology | Expects at least 2 SRV targets (`region1`, `region2`). Balances HA connections evenly across both regions (picks region with more available addresses; random tie-break). | `edgediscovery/allregions/regions.go:L23-L35`, `L89-L120`, `edgediscovery/allregions/address.go:L31-L38` |
| Address assignment & IPv6→IPv4 fallback | Per `connIndex`, reuses assigned address until `GetDifferentAddr(connIndex, hasConnectivityError)` rotates it. On IPv6 connectivity error when IPv4 addresses exist, switches region active set to IPv4 for `10m`. | `edgediscovery/edgediscovery.go:L77-L125`, `edgediscovery/allregions/region.go:L6`, `L21-L73`, `L108-L148` |

### 1.2 TLS Configuration (SNI, ALPN, Roots, Curves)

| Transport | SNI (`ServerName`) | ALPN (`NextProtos`) | Min TLS | Citation |
|---|---|---|---|---|
| **QUIC** | `quic.cftunnel.com` | `["argotunnel"]` | TLS 1.3 | `connection/protocol.go:L13-L19`, `L58-L72`, `cmd/cloudflared/tunnel/configuration.go:L164-L179` |
| **HTTP/2** | `h2.cftunnel.com` | *None* (`nil` — raw H2 server over TLS `net.Conn`) | TLS 1.3 | `connection/protocol.go:L13-L19`, `L58-L72`, `cmd/cloudflared/tunnel/configuration.go:L164-L179` |
| Pre-flight probe (out of scope v0.1) | `probe.cftunnel.com` | *None* | TLS 1.3 | `connection/protocol.go:L18`, `L75-L81` |

- **Root CAs:** If `--cacert` is set, uses only that PEM pool; otherwise combines system roots (`x509.SystemCertPool`) with 3 embedded Cloudflare root CAs (Origin SSL ECC CA, Origin SSL RSA CA, Origin Pull CA). (`tlsconfig/origin_ca.go:L77-L114`, `tlsconfig/cloudflare_ca.go:L9-L111`)
- **Key Exchange / Curves:** Official defaults to `PostQuantumPrefer` (`[X25519MLKEM768, P256]`) and supports `PostQuantumStrict` (`[X25519MLKEM768]`). Standard TLS 1.3 cipher suites. (`tlsconfig/origin_ca.go:L78-L81`, `crypto/curves.go:L25-L30`, `L43-L75`, `supervisor/tunnel.go:L523`, `L605`)
- **0-RTT:** Disabled on QUIC. (Confirmed by `reference/libcfd/research/quic.md`.)

### 1.3 QUIC Transport & Stream Wire Framing

#### Transport Parameters
- `HandshakeIdleTimeout = 5s`, `MaxIdleTimeout = 5s`, `KeepAlivePeriod = 1s` (`quic/constants.go:L5-L18`, `connection/quic_config.go:L20-L38`).
- `MaxIncomingStreams = 1 << 60`, `MaxIncomingUniStreams = 1 << 60` (`quic/constants.go:L12-L13`).
- `EnableDatagrams = true`; `DisablePathMTUDiscovery = false` (configurable); `MaxConnectionReceiveWindow = 30 MiB`; `MaxStreamReceiveWindow = 6 MiB`; `InitialPacketSize = 1232` (IPv4) / `1252` (IPv6) (`connection/quic_config.go:L20-L38`, `cmd/cloudflared/tunnel/cmd.go:L756-L776`).
- UDP socket reuses a per-`connIndex` ephemeral local port across reconnects (`connection/quic.go:L24-L95`).

#### Stream Demultiplexing & Framing
1. **Control Stream (Client-Initiated, Stream ID 0):**
   - Immediately after handshake, client opens the first bidirectional stream (`OpenStream()`). **No 6-byte magic signature** is sent on the control stream (`connection/quic_connection.go:L89-L96`, `L106-L121`, `L161-L164`).
   - Runs standard unpacked Cap'n Proto RPC stream framing (`rpc.StreamTransport`) directly on byte 0 (`tunnelrpc/registration_client.go:L36-L45`, `tunnelrpc/utils.go:L55-L61`, `L83-L85`).
2. **Edge-Initiated Bidirectional Streams (`acceptStream`):**
   - First 6 bytes identify the stream protocol (`tunnelrpc/quic/protocol.go:L10-L45`, `connection/quic_connection.go:L171-L202`):
     - **Data stream signature:** `0x0A 0x36 0xCD 0x12 0xA1 0x3E`
     - **RPC stream signature:** `0x52 0xBB 0x82 0x5C 0xDB 0x65`
3. **Edge-Initiated RPC Stream (`0x52 0xBB 0x82 0x5C 0xDB 0x65`):**
   - **No version bytes** follow the 6-byte signature.
   - Runs Cap'n Proto RPC server implementing `CloudflaredServer` (`SessionManager` + `ConfigurationManager`) (`tunnelrpc/quic/cloudflared_server.go:L45-L68`).
4. **Edge-Initiated Data Stream (`0x0A 0x36 0xCD 0x12 0xA1 0x3E`):**
   - **Request (edge → client):**
     1. 6-byte signature `0x0A 0x36 0xCD 0x12 0xA1 0x3E`
     2. 2-byte ASCII version `"01"` (`tunnelrpc/quic/protocol.go:L15-L17`, `L47-L66`)
     3. Unpacked Cap'n Proto message `ConnectRequest` (`tunnelrpc/proto/quic_metadata_protocol.capnp:L8-L23`): `dest` (URL for HTTP/WS, `host:port` for TCP), `type` (`http @0`, `websocket @1`, `tcp @2`), `metadata` (`List(Metadata{key, val})`).
     4. Raw request body / bidirectional TCP or WebSocket payload until stream FIN.
   - **Response (client → edge):**
     1. 6-byte signature `0x0A 0x36 0xCD 0x12 0xA1 0x3E` + 2-byte ASCII `"01"` (`tunnelrpc/quic/request_server_stream.go:L17-L58`)
     2. Unpacked Cap'n Proto message `ConnectResponse` (`tunnelrpc/proto/quic_metadata_protocol.capnp:L25-L28`): `error` (`Text`), `metadata` (`List(Metadata)`).
     3. Raw response body / bidirectional TCP or WebSocket payload.
   - **Metadata Conventions (`connection/quic_connection.go:L29-L40`, `L241-L288`, `L305-L316`, `L355-L383`):**
     - `http` / `websocket` request keys: `HttpMethod`, `HttpHost`, `HttpHeader:<HeaderName>`.
     - `http` / `websocket` response keys: `HttpStatus` (decimal ASCII), `HttpHeader:<HeaderName>` (one entry per header value). HTTP trailers are not supported over QUIC (`L301-L303`).
     - `tcp` request keys: `FlowID`, optional trace context (`cf-trace-id`). Ack writes `ConnectResponse{error: ""}`.
   - **Error Semantics:** Before `ConnectResponse` is sent, write `ConnectResponse{error: <msg>}` and FIN cleanly. After `ConnectResponse` is sent, abort with QUIC `RST_STREAM` (`CancelWrite(0)`) (`connection/quic_connection.go:L195-L201`, `L215-L227`).

### 1.4 HTTP/2 Transport & CONNECT / Stream Handling

- **Role Reversal:** Client dials outbound TCP+TLS to edge `addr.TCP` (port 7844, `dialTimeout = 15s`, `SNI = h2.cftunnel.com`, no ALPN), then runs as the **HTTP/2 server** (`MaxConcurrentStreams = math.MaxInt32`) while the Cloudflare edge acts as the HTTP/2 client (`supervisor/tunnel.go:L38`, `L522-L557`, `L572-L595`, `edgediscovery/dial.go:L13-L42`, `connection/http2.go:L63-L70`, `L81-L89`, `connection/connection.go:L29`).
- **Stream Classification (`connection/http2.go:L26-L32`, `L380-L423`):** Evaluated in order:
  1. `Cf-Cloudflared-Proxy-Connection-Upgrade: update-configuration` → **Remote config update** (JSON `{version, config}` request; JSON `{lastAppliedVersion, err}` response; `L172-L189`).
  2. `Cf-Cloudflared-Proxy-Connection-Upgrade: websocket` → **WebSocket** (strip header before forwarding; `L133`, `L412-L414`, `L425-L427`).
  3. Non-empty `Cf-Cloudflared-Proxy-Src` → **TCP stream** (classified by header, not HTTP `CONNECT` method; destination taken from `Host` / `:authority`, fallback `r.URL.Host`; `L141`, `L421-L423`, `L430-L438`).
  4. `Cf-Cloudflared-Proxy-Connection-Upgrade: control-stream` → **Control stream** (edge-initiated H2 stream; Cap'n Proto RPC runs raw over H2 request/response bodies with immediate flush after every write; `L123-L127`, `L209-L230`, `L357-L378`, `connection/connection.go:L152-L160`).
  5. Default → **HTTP request** (missing scheme/host defaults to `http` / `localhost:8080`; `L390-L406`).
- **Header Serialization & Control Metadata (`connection/header.go:L14-L28`, `L37-L112`, `connection/http2.go:L232-L279`, `L342-L347`):**
  - `cf-cloudflared-response-headers`: All non-control origin response headers (plus WS headers `sec-websocket-accept`, `connection`, `upgrade`; excluding `:`, `cf-int-`, `cf-cloudflared-`, `cf-proxy-`) serialized as `base64RawStd(name):base64RawStd(value)` joined by `;`. `Content-Length` is sent both natively and inside serialized headers.
  - `cf-cloudflared-response-meta`: `{"src":"origin"}` for origin responses; `{"src":"cloudflared"}` (HTTP `502`, empty body) for cloudflared errors; `{"src":"cloudflared","flow_rate_limited":true}` when rate limited.
  - HTTP `101 Switching Protocols` is rewritten to `200 OK` (HTTP/2 forbids 101; `connection/http2.go:L275-L279`).
  - **TCP Ack:** Writes status `200 OK` (rewritten from 101) with immediate flush (`connection/connection.go:L250-L267`).
  - **Trailers:** Supported via HTTP/2 trailer frames (`connection/http2.go:L232-L239`).

### 1.5 Cap'n Proto Schema Inventory & Registration RPC

Three `.capnp` files exist in `reference/official/tunnelrpc/proto/`:

| Schema File | Schema ID | Active Types / Interfaces | Notes |
|---|---|---|---|
| `tunnelrpc/proto/tunnelrpc.capnp` | `@0xdb8274f9144abc7e` (`L2`) | `ClientInfo` (`L113-L122`), `ConnectionOptions` (`L124-L135`), `ConnectionResponse` (`L137-L142`), `ConnectionError` (`L144-L149`), `ConnectionDetails` (`L151-L158`), `TunnelAuth` (`L160-L163`), **`RegistrationServer` `@0xf71695ec7fe85497`** (`L165-L169`: `registerConnection @0`, `unregisterConnection @1`, `updateLocalConfiguration @2`), `SessionManager` (`L176-L180`), `ConfigurationManager` (`L191-L193`: `updateConfiguration @0`), `CloudflaredServer` (`L195`) | `TunnelServer` (`L92-L102`) extends `RegistrationServer`; legacy `registerTunnel`/`authenticate`/`getServerInfo` are deprecated and unused. |
| `tunnelrpc/proto/quic_metadata_protocol.capnp` | `@0xb29021ef7421cc32` (`L2`) | `ConnectRequest` (`L8-L12`), `ConnectionType` (`L14-L18`), `Metadata` (`L20-L23`), `ConnectResponse` (`L25-L28`) | Used on QUIC data streams only. |
| `tunnelrpc/proto/go.capnp` | `@0xd12a1c51fedd6c88` (`L5`) | Go codegen annotations only (`L7-L27`) | Stripped or replaced for `capnpc-rust`. |

#### Registration RPC Sequence (`connection/control.go:L78-L150`, `tunnelrpc/pogs/registration_server.go:L135-L228`)
1. Bootstrap remote capability (targets `RegistrationServer` interface ID `0xf71695ec7fe85497`).
2. Call `registerConnection(auth: TunnelAuth, tunnelId: Data[16], connIndex: UInt8, options: ConnectionOptions) -> ConnectionResponse`:
   - `tunnelId`: raw 16-byte big-endian UUID (`tunnelrpc/pogs/registration_server.go:L149`).
   - `options.client`: `clientId` (random 16-byte connector UUID), `features` (active list: `postquantum`, `support_datagram_v3_2`, `support_tunnel_bootstrap` only when enabled; deprecated features stripped per `features/features.go:L5-L31`, `features/selector.go:L60-L77`), `version` (client version string), `arch` (`<os>_<arch>`, e.g. `linux_amd64`).
   - `options.originLocalIp`: raw IP bytes of local socket; `replaceExisting = false`; `compressionQuality = 0`; `numPreviousAttempts`.
3. Handle `ConnectionResponse.result` union:
   - `connectionDetails`: extract `uuid` (16 bytes), `locationName` (IATA colo code), `tunnelIsRemotelyManaged` (bool).
   - `error`: inspect `cause`, `shouldRetry`, `retryAfter` (ns). Special causes: `"EDUPCONN"` → rotate edge IP; `"RateLimitExceeded"` → permanent stop for slot (`connection/control.go:L96-L101`, `connection/errors.go:L12-L25`, `L57-L71`).
4. If `connIndex == 0 && !tunnelIsRemotelyManaged`: call `updateLocalConfiguration(config: JSON bytes)` (`connection/control.go:L112-L122`).
5. On graceful shutdown: call `unregisterConnection()` with `gracePeriod` timeout (`connection/control.go:L127-L150`).

### 1.6 Auth Payloads (Named Tunnels)

| Format | Schema & Wire Conversion | Citation |
|---|---|---|
| **Credentials JSON** (`--credentials-file` / `credentials-file:`) | `{"AccountTag": "<str>", "TunnelSecret": "<base64>", "TunnelID": "<uuid>", "Endpoint": "<opt-str>"}`. `TunnelSecret` is standard-base64 decoded to raw bytes (≥32 bytes) → `TunnelAuth.tunnelSecret`. `TunnelID` is parsed to 16 raw UUID bytes → `registerConnection.tunnelId`. `Endpoint` is lowercased. | `connection/connection.go:L71-L93`, `cmd/cloudflared/tunnel/subcommand_context.go:L103-L145`, `L247-L263` |
| **Connector Token** (`--token` / `TUNNEL_TOKEN`) | Standard-base64 encoded JSON: `{"a": "<AccountTag>", "s": "<base64 TunnelSecret>", "t": "<uuid TunnelID>", "e": "<opt Endpoint>"}`. Decoded via `base64.StdEncoding` → JSON → identical `Credentials` struct. | `connection/connection.go:L96-L130`, `cmd/cloudflared/tunnel/subcommands.go:L773-L816` |

### 1.7 Quick Tunnel API (`api.trycloudflare.com`)

| Property | Official Behavior | Citation |
|---|---|---|
| Endpoint & Method | `POST https://api.trycloudflare.com/tunnel` (base overridable via `--quick-service`) | `cmd/cloudflared/tunnel/cmd.go:L824-L829`, `cmd/cloudflared/tunnel/quick_tunnel.go:L145` |
| Request Headers | `Content-Type: application/json`, `User-Agent: cloudflared/<version>` | `cmd/cloudflared/tunnel/quick_tunnel.go:L149-L150`, `cmd/cloudflared/cliutil/build_info.go:L56-L58` |
| Request Body | Empty (`nil`) for standard quick tunnels (`{"auth_mode":"otp"}` only for `--allowed-mail`, out of scope v0.1) | `cmd/cloudflared/tunnel/quick_tunnel.go:L29`, `L38-L44`, `L144-L145` |
| Timeouts & Limits | `15s` TLS handshake / response header / total timeout; response body capped at `1 MiB` | `cmd/cloudflared/tunnel/quick_tunnel.go:L24`, `L32`, `L137-L143`, `L232-L241` |
| Response JSON | `{"success": bool, "result": {"id": "<uuid>", "name": "<str>", "hostname": "<str>", "account_tag": "<str>", "secret": "<base64>"}, "errors": [{"code": int, "message": "<str>"}]}` | `cmd/cloudflared/tunnel/quick_tunnel.go:L258-L283` |
| Error Handling | Non-2xx: parse `errors` if JSON → `quick tunnel provisioning failed with status <N>: [<code>] <msg>` else `quick tunnel provisioning failed with status <N>` (matches `reference/official-quick-http2.log:L3`). 2xx with `!success` or non-empty `errors` also fails. | `cmd/cloudflared/tunnel/quick_tunnel.go:L163-L175`, `L243-L256` |
| Tunnel Setup | Builds `Credentials{AccountTag, TunnelSecret, TunnelID}`, overrides `ha-connections = 1`, prints quick tunnel URL box, routes via catch-all rule from `--url` (not hostname-pinned to `result.hostname`). | `cmd/cloudflared/tunnel/quick_tunnel.go:L177-L229`, `ingress/ingress.go:L213-L290` |

### 1.8 Supervisor, HA Connections, Fallback, Reconnect & Graceful Shutdown

- **HA Connections:** Default `4` (`--ha-connections`), capped to available edge IPs (`1` for quick tunnels). Connection `0` connects first; once established, connections `1..N-1` start staggered by `1s` inheriting connection `0`'s winning protocol (`cmd/cloudflared/tunnel/cmd.go:L739-L743`, `supervisor/supervisor.go:L29`, `L97-L101`, `L437-L485`).
- **Protocol Fallback (`--protocol auto`):** Starts on `QUIC`. Per `connIndex`, after `max-edge-addr-retries` (`8`) dial errors, or on QUIC broken errors (`IdleTimeoutError`, `operation not permitted`), and provided no connection has succeeded on QUIC yet, falls back to `HTTP/2` and resets backoff (`connection/protocol.go:L36-L45`, `L102-L129`, `supervisor/tunnel.go:L156-L207`, `L287-L335`, `L361-L410`).
- **Reconnect Backoff:** Jittered exponential backoff, `retryForever = true`, `--retries` default `5`:
  - Per-connection: `base = 1s`, initial bound `2s`, max cap `32s` (`retry/backoffhandler.go:L11-L17`, `L153-L181`, `supervisor/supervisor.go:L441-L445`).
  - Supervisor-level: `base = 10s`, initial bound `20s`, max cap `320s` (`supervisor/supervisor.go:L27`, `L358`).
  - Backoff counter resets after a healthy grace period (`retry/backoffhandler.go:L117-L127`).
- **Graceful Shutdown (`SIGINT`/`SIGTERM`):** `--grace-period` default `30s`, max `3m` (`cmd/cloudflared/tunnel/cmd.go:L782-L788`, `connection/connection.go:L27`). Marks supervisor shutting down (no new retries), calls `unregisterConnection()` on each control stream, waits up to `gracePeriod` for in-flight streams to drain, then cancels/closes connections cleanly (`cmd/cloudflared/tunnel/cmd.go:L517-L559`, `connection/control.go:L127-L150`, `connection/quic_connection.go:L143-L157`, `connection/http2.go:L81-L100`).

### 1.9 Protocol Facts & Edge Quirks Confirmed by `reference/libcfd`

Cross-checking `reference/libcfd` (`research/*.md`, `CHANGELOG.md`) confirms the official wire protocol above and surfaces critical production edge quirks to design for from day one:
1. **H2 remote config reply schema (`libcfd/CHANGELOG.md:L9,L14`):** Edge expects `{"lastAppliedVersion":N,"err":null}` (not `latestAppliedVersion`), and stale/out-of-order config versions must be ignored.
2. **H2 `:authority` → `Host` (`libcfd/CHANGELOG.md:L15`):** Edge omits the `Host` header on H2 requests and sends `:authority` only; reconstruct `Host` for ingress matching and origin forwarding.
3. **H2 TCP classification & port (`libcfd/CHANGELOG.md:L13,L37`):** Treat empty `Cf-Cloudflared-Proxy-Src` as HTTP (not TCP), and preserve destination port on TCP streams.
4. **H2 TCP socket options & shutdown (`libcfd/CHANGELOG.md:L10-L12,L25,L43`):** Enable `TCP_NODELAY` and TCP keep-alive (`15s`/`15s`), preserve non-UTF-8 response header bytes when serializing, and flush pending H2 frames before dropping connection.
5. **QUIC stream FIN vs `RST_STREAM` (`libcfd/CHANGELOG.md:L16-L19,L68`):** Cleanly FIN after writing an error `ConnectResponse` (before ack), use `RST_STREAM` only for mid-body aborts after ack, send `CONNECTION_CLOSE` on drop, and enforce a `5s` timeout on edge-initiated RPC streams.
6. **Bidirectional WS/TCP pumps (`libcfd/CHANGELOG.md:L7,L24,L35`):** Drive read/write halves concurrently (error on one side closes the other) and bound total request-body drain time (e.g., `5s`) to prevent deadlocks.
7. **Quick tunnel API robustness (`libcfd/CHANGELOG.md:L20-L21,L33-L34`):** Try all resolved AAAA/A IPs (IPv6→IPv4 fallback) and tolerate servers closing TLS without `close_notify` after full body receipt.

---

## 2. CLI & Configuration Contract (v0.1 vs Official)

### 2.1 CLI Commands & Flags in Scope

| Command / Flag | Aliases / Env / YAML Key | Default | Official Citation | v0.1 Contract |
|---|---|---|---|---|
| `--version` / `version` | `-v`, `-V`; `version --short` (`-s`) | — | `cmd/cloudflared/main.go:L62-L79,L132-L151` | Print `cloudflared version <ver> (built <ts>)` (or `<ver>` with `--short`) |
| `tunnel run [TUNNEL]` | — | — | `cmd/cloudflared/tunnel/subcommands.go:L718-L824` | Run named tunnel via `--token`, `--token-file`, or `config.yml` + credentials file |
| `tunnel --url <URL>` | Env `TUNNEL_URL`, YAML `url` | `http://localhost:8080` | `cmd/cloudflared/tunnel/cmd.go:L254-L259,L930-L936` | Trigger quick tunnel (`POST /tunnel`, `ha-connections=1`, single catch-all rule) |
| `tunnel ingress validate` | `--json` / `-j` (Env `TUNNEL_INGRESS_VALIDATE_JSON`) | — | `cmd/cloudflared/tunnel/ingress_subcommands.go:L26-L142` | Validate config from `--json`, `--config`/default path, or stdin; print `OK` (exit 0) or `Validation failed: ...` (exit 1) |
| `--token <T>` | Env `TUNNEL_TOKEN`, YAML `token` | `""` | `subcommands.go:L127-L131` | Base64 connector token; takes precedence over `--token-file` and credentials file |
| `--token-file <PATH>` | Env `TUNNEL_TOKEN_FILE`, YAML `token-file` | `""` | `subcommands.go:L132-L136` | Read & trim connector token from file |
| `--credentials-file <PATH>` | `--cred-file`, Env `TUNNEL_CRED_FILE`, YAML `credentials-file` | auto `<tunnelID>.json` | `subcommands.go:L39-L40,L115-L121` | Path to named tunnel credentials JSON (`~` expanded) |
| `--config <PATH>` | — | `~/.cloudflared/config.yml` (+ standard search dirs) | `cmd/cloudflared/tunnel/cmd.go:L858-L863`, `config/configuration.go:L25-L36` | YAML config file path |
| `--protocol <P>` | `-p`, Env `TUNNEL_TRANSPORT_PROTOCOL`, YAML `protocol` | `auto` | `subcommands.go:L144-L151` | `auto` (QUIC with H2 fallback), `quic`, or `http2` |
| `--loglevel <L>` | Env `TUNNEL_LOGLEVEL`, YAML `loglevel` | `info` | `cliutil/logger.go:L27-L33` | `debug`, `info`, `warn`, `error`, `fatal` |
| `--ha-connections <N>` | YAML `ha-connections` | `4` (`1` for quick) | `cmd/cloudflared/tunnel/cmd.go:L739-L743` | Number of concurrent edge connections |
| `--edge-ip-version <V>` | Env `TUNNEL_EDGE_IP_VERSION`, YAML `edge-ip-version` | `auto` | `cmd/cloudflared/tunnel/cmd.go:L633-L639` | `auto`, `4`, or `6` |
| `--region <R>` | Env `TUNNEL_REGION`, YAML `region` | `""` | `cmd/cloudflared/tunnel/cmd.go:L628-L632` | Regional SRV prefix (conflicts with token/creds `Endpoint`) |
| `--grace-period <DUR>` | Env `TUNNEL_GRACE_PERIOD`, YAML `grace-period` | `30s` (max `3m`) | `cmd/cloudflared/tunnel/cmd.go:L782-L788` | Graceful shutdown drain timeout |
| `--retries <N>` | Env `TUNNEL_RETRIES`, YAML `retries` | `5` | `cmd/cloudflared/tunnel/cmd.go:L728-L738` | Backoff exponent cap |
| `--quick-service <URL>` | — | `https://api.trycloudflare.com` | `cmd/cloudflared/tunnel/cmd.go:L824-L829` | Overridable for local mock-API replay tests |
| `--metrics <ADDR>` *(Optional)* | Env `TUNNEL_METRICS`, YAML `metrics` | disabled in v0.1 unless enabled | `cmd/cloudflared/tunnel/cmd.go:L891-L903` | Optional Prometheus `/metrics` & `/ready` endpoint (skip if time-constrained) |

### 2.2 `config.yml` & Ingress Rules Contract (v0.1 Subset)

- **Top-level keys in scope:** `tunnel`, `credentials-file`, `ingress`, `protocol`, `loglevel`, `ha-connections`, `originRequest` (subset: `connectTimeout` default `30s`, `tlsTimeout` default `10s`, `noTLSVerify` default `false`, `httpHostHeader`, `originServerName`). Unknown top-level keys emit a warning in `tunnel ingress validate` (`config/configuration.go:L420-L430`).
- **Ingress rule matching (`ingress/ingress.go:L42-L99,L176-L187`, `ingress/rule.go:L55-L63`):**
  1. Strip port from request `Host` before matching.
  2. First match wins across `ingress` list.
  3. `hostname`: empty or `*` matches all; exact match; leading `*.example.com` matches any suffix `.example.com` (including multi-level subdomains); IDNA ASCII conversion supported.
  4. `path`: empty matches all; non-empty compiled as unanchored regex (`regex::Regex`, RE2/Go-compatible syntax).
- **Supported `service` targets in v0.1 (`ingress/ingress.go:L366-L427`):**
  - `http://<host>[:port]` and `https://<host>[:port]` (HTTP/1.1 + WebSocket upgrade proxying; URL must not contain a path component).
  - `tcp://<host>[:port]` (raw TCP tunnel stream; default port `7864` if omitted, `ingress/origin_service.go:L131-L146`).
  - `http_status:<code 100..999>` (e.g., `http_status:404`, `http_status:503`).
- **Validation rules (`ingress/ingress.go:L360-L510`):**
  - Non-empty rule list; **last rule MUST be a catch-all** (`(hostname == "" || hostname == "*") && path == ""`); **no earlier rule may be a catch-all**.
  - Hostname must not contain a port; at most one `*` and only at index 0.
  - `path` regex must compile; URL service must not include a path; `http_status:` code must be in `100..=999`.

### 2.3 Explicitly Out of Scope for v0.1

- Cloudflare Access JWT/OTP verification (`originRequest.access`, `--allowed-mail` protected quick tunnels, `quicktunnelauth/`).
- Tunnel management subcommands (`tunnel login`, `create`, `delete`, `list`, `route dns`, `token`, `cleanup`, `info`).
- WARP routing / private network CIDR routing (`warp-routing`, UDP/ICMP datagram v2/v3 proxy, `SessionManager.registerUdpSession`).
- `bastion`, `socks-proxy`, `unix:`/`unix+tls:`, `hello_world`, `ssh://`/`rdp://`/`smb://` special services.
- Client-side `cloudflared access tcp` / `access ssh` / `proxy-dns` / `tail` / `service install` / `update` (auto-updater).
- Post-quantum strict mode & Cloudflare bootstrap Worker dynamic SNI/CA fetching (v0.1 uses static SNIs `quic.cftunnel.com`/`h2.cftunnel.com` + embedded Cloudflare CAs + system roots; PQ curve support via `rustls` default if available).
- Full Prometheus metrics / diagnostic dump server (optional stretch only).

---

## 3. Architecture & Resource Budget

### 3.1 Workspace Crate Layout

```text
Cargo.toml (workspace, Rust 2024 edition)
crates/
├── cfd-rpc/        # Cap'n Proto codegen (tunnelrpc.capnp, quic_metadata_protocol.capnp) + RegistrationServer & CloudflaredServer RPC client/server
├── cfd-protocol/   # Edge discovery (SRV + DoT), TLS config (embedded CF CAs), QUIC & H2 edge transports, stream framing, supervisor/reconnect/backoff
├── cfd-ingress/    # config.yml parser, ingress rule compiler & validator, HTTP/WS/TCP/http_status origin forwarders
└── cfd-cli/        # Binary `cloudflared-rs` (CLI parsing via clap, quick tunnel client, logging, signal handling, optional metrics)
```

### 3.2 Key Dependencies

| Layer | Crates | Rationale |
|---|---|---|
| Async runtime & I/O | `tokio` (`rt-multi-thread`, `net`, `time`, `signal`, `io-util`), `bytes`, `socket2`, `futures-util` | Standard async networking; `socket2` for `TCP_NODELAY`, TCP keepalive, UDP socket reuse |
| QUIC & TLS | `quinn` (`0.11+`), `rustls` (`0.23+`, `ring` provider, TLS 1.3), `tokio-rustls`, `rustls-pki-types`, `rustls-native-certs` / `webpki-roots` | Pure-Rust QUIC v1 + TLS 1.3 without OpenSSL/BoringSSL bloat; embeds Cloudflare Origin CA PEMs |
| HTTP/2 & HTTP/1.1 | `h2` (`0.4+`), `hyper` (`1.x`), `hyper-util`, `http`, `http-body-util`, `tokio-tungstenite` (or raw HTTP Upgrade passthrough) | `h2::server` directly supports cloudflared's inverted H2-server-on-outbound-TLS architecture |
| Cap'n Proto | `capnp`, `capnp-rpc`, `capnpc` (build-dep) | Compiles official `.capnp` schemas (stripped of `go.capnp` annotations) for wire-exact RPC |
| DNS Discovery | `hickory-resolver` (SRV + DoT `1.1.1.1:853` fallback) | Native SRV lookup and TLS fallback without shelling out |
| Config, Ingress & CLI | `clap` (derive), `serde`, `serde_yaml_ng` (or `serde_yml`), `serde_json`, `regex`, `idna`, `url`, `base64`, `uuid`, `tracing`, `tracing-subscriber`, `thiserror` | Exact CLI/YAML/JSON parity and RE2-compatible path regexes |

### 3.3 Concurrency & Lifecycle Model

- **Supervisor Task:** Owns `EdgeDiscovery` (SRV + region state), `ProtocolSelector` (`auto`/`quic`/`http2`), and a `JoinSet` of `ha-connections` worker tasks (`connIndex = 0..N-1`). Launches `connIndex = 0` first; broadcasts winning protocol to `1..N-1` staggered by `1s`.
- **Per-Connection Task:** Dials QUIC or H2, spawns control-stream RPC loop (`registerConnection`, optional `updateLocalConfiguration`, awaits shutdown token → `unregisterConnection`), and spawns inbound stream dispatcher (`tokio::spawn` per stream, bounded by connection concurrency).
- **Origin Router:** Shared `Arc<ArcSwap<Ingress>>` (supports atomic replacement on remote `updateConfiguration` RPC without dropping in-flight requests) + pooled `hyper` HTTP client for HTTP origins + direct `tokio::net::TcpStream` for `tcp://` origins.
- **Shutdown Wiring:** `tokio::signal` (`SIGINT`/`SIGTERM`) cancels a `CancellationToken` (`graceful_shutdown`), triggering `unregisterConnection()` on all active connections and awaiting drain up to `--grace-period` before force-cancelling remaining tasks.

### 3.4 Binary Size & Memory (RSS) Budget

Official Go `cloudflared` (`2026.12.2` linux/amd64) is ~40 MB on disk and ~30–50 MB idle RSS due to Go runtime + GC heap + full feature set.

| Metric | Target (v0.1 Release Build) | Measurement Method |
|---|---|---|
| Stripped release binary (`lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`) | **≤ 12 MB** (stretch: ≤ 8 MB) | `ls -lh target/release/cloudflared-rs` |
| Idle RSS (4 HA QUIC or H2 connections, no active traffic) | **≤ 12 MB** | `grep VmRSS /proc/<pid>/status` after 60s steady state |
| Loaded RSS (100 concurrent HTTP/1.1 proxied streams) | **≤ 25 MB** | Peak `VmHWM` / `VmRSS` during load test |
| Cold startup to first edge dial | **≤ 50 ms** | Timestamp diff from process exec to first SYN/UDP packet |

---

## 4. Record / Replay Gate & Verification Matrix

Following the `rust-anything` workflow, every v0.1 milestone is gated on automated record/replay diffs against `reference/official` (where runnable) and a deterministic local mock-edge harness.

### 4.1 Gate Tests

| # | Test Suite | Method | Pass Criteria |
|---|---|---|---|
| **G1** | **CLI Output Diff** | Run official `cloudflared` vs `cloudflared-rs` for `--version`, `version`, `version --short`, missing tunnel arg error, invalid `--protocol` error | Matching stdout format, stderr error class, and exit codes (`0`, `1`, non-zero usage error) |
| **G2** | **Config & `ingress validate` Diff** | Replay corpus of ≥15 YAML/JSON configs against both official `tunnel ingress validate` and `cloudflared-rs tunnel ingress validate`: valid multi-rule, missing catch-all, non-last catch-all, port in hostname, invalid wildcard (`a.*.com`), invalid regex, URL with path, invalid `http_status:99`, unknown YAML keys warning, `--json` flag, stdin JSON | Exact exit code parity and matching pass/warn/fail classification on 100% of corpus |
| **G3** | **Auth & Token Decode Vectors** | Unit/golden tests decoding official-format `credentials.json` (`AccountTag`/`TunnelSecret`/`TunnelID`/`Endpoint`) and base64 `--token` (`a`/`s`/`t`/`e`) into Cap'n Proto `TunnelAuth` + 16-byte `tunnelId` | Byte-identical `TunnelAuth` and `tunnelId` wire encoding |
| **G4** | **Mock-Edge Protocol Replay (QUIC & H2)** | In-process mock Cloudflare edge server (TLS 1.3 + QUIC `argotunnel` + inverted H2 client) verifying: (a) `registerConnection` Cap'n Proto payload & `updateLocalConfiguration` on `connIndex=0`, (b) QUIC data stream 6-byte magic + `"01"` + `ConnectRequest`/`ConnectResponse`, (c) H2 `cf-cloudflared-response-headers` base64 encoding & `cf-cloudflared-response-meta`, (d) `101→200` rewrite, (e) remote `updateConfiguration` RPC | Zero protocol errors; byte-verified Cap'n Proto frames and H2 headers |
| **G5** | **Ingress Routing Matrix** | Through mock edge (both QUIC and H2), exercise: exact hostname, `*.example.com` (1-level & 2-level), `Host: example.com:443` port stripping, path regex, first-match precedence, `http://127.0.0.1:<port>` (GET/POST/streaming/WS), `tcp://127.0.0.1:<port>` echo, `http_status:404` catch-all, upstream-down `502` (`{"src":"cloudflared"}`) | 100% pass across both QUIC and H2 transports |
| **G6** | **Fallback, Reconnect & Graceful Shutdown** | Mock edge scenarios: (a) blackhole UDP → verify `auto` falls back from QUIC to H2, (b) `EDUPCONN` → verify edge IP rotation, (c) drop edge TCP/QUIC mid-run → verify exponential backoff & reconnect across 4 HA slots, (d) `SIGINT` with in-flight stream → verify `unregisterConnection()` RPC + drain within `--grace-period` + exit `0` | All 4 scenarios pass deterministically without hanging or leaking tasks |
| **G7** | **Quick Tunnel E2E** | (a) Local mock `--quick-service` replaying recorded 200 JSON, 403 error (`reference/official-quick-http2.log`), and timeout (`reference/official-quick.log`); (b) **Live E2E** on Sydney test host against real `https://api.trycloudflare.com/tunnel` + `curl https://<slug>.trycloudflare.com` | Local replay passes in CI; live Sydney curl returns `200 OK` from local origin over both QUIC and H2 |
| **G8** | **Named Tunnel Live E2E** *(Conditional on creds)* | On Sydney test host with test tunnel `--token` and `credentials.json`, verify 4 HA connections register cleanly (`locationName` logged) and serve HTTP + TCP ingress rules | 4/4 connections registered; HTTP & TCP traffic succeeds; clean `SIGTERM` unregister |
| **G9** | **Resource Budget Gate** | Measure release binary size and idle/loaded RSS on Linux x86_64 | Binary ≤ 12 MB, Idle RSS ≤ 12 MB, Loaded RSS ≤ 25 MB |

---

## 5. Risks, Unknowns & Live Verification Checklist

The following protocol and environmental details **cannot be fully proven from source inspection or local mocks alone** and must be verified live against Cloudflare's production edge (via the Sydney test host):

1. **VM Egress Proxy Blocks Direct Edge & Quick Tunnel API:** This VM's egress proxy causes `api.trycloudflare.com/tunnel` to time out or return `403` (`reference/official-quick*.log`) and blocks UDP/7844. All live E2E gates (G7b, G8) depend on access to an unproxied host (e.g., Sydney test host).
2. **`capnp-rpc` Wire Compatibility with Go `zombiezen.com/go/capnproto2`:** While Cap'n Proto RPC framing is standardized, subtle differences in `Bootstrap`/`Finish`/`Release` pipelining or capability table lifecycle between Rust `capnp-rpc` and Cloudflare's edge Go/Rust RPC server must be verified live on both QUIC stream 0 and H2 `control-stream`.
3. **QUIC Transport & TLS Interop with Cloudflare Edge (`quinn` + `rustls`):** Must verify live that `quinn` v0.11 + `rustls` v0.23 with SNI `quic.cftunnel.com`, ALPN `argotunnel`, `KeepAlivePeriod=1s`, `MaxIdleTimeout=5s`, and embedded Cloudflare Origin CAs completes handshake without rejection, and whether the edge requires post-quantum key exchange (`X25519MLKEM768`) or accepts `X25519`/`P256`.
4. **HTTP/2 Inverted Server Behavior Under Edge Load:** Cloudflare's edge acts as the H2 client on an outbound TLS connection without ALPN (`h2.cftunnel.com`). Must verify live `h2::server` settings (`MAX_CONCURRENT_STREAMS`, initial flow-control windows, PING/GOAWAY handling, idle stream resets, and H2 `control-stream` immediate flush) do not trigger premature edge disconnects.
5. **Remote Configuration Push (`updateConfiguration`) Semantics:** For remotely managed named tunnels (created via Cloudflare Zero Trust dashboard using `--token`), the edge pushes ingress configuration via `CloudflaredServer.updateConfiguration` (QUIC RPC stream) or `Cf-Cloudflared-Proxy-Connection-Upgrade: update-configuration` (H2). Live testing is required to confirm exact JSON payload parsing, version monotonicity, and the H2 response field name (`lastAppliedVersion` vs `latestAppliedVersion`).
6. **`ClientInfo.features` & `version` Acceptance:** Must verify live that sending an empty or minimal `features` list and a `cloudflared`-compatible `version` string is accepted by the edge without triggering unsupported-client rejections or unexpected datagram v3 negotiation.
7. **WebSocket & Raw TCP Framing Over Both Transports:** Live edge testing is required to confirm HTTP `101→200` upgrade behavior, `sec-websocket-accept` header serialization over H2, and bidirectional `tcp://` half-close/EOF propagation without deadlocks.

---

## Summary of Open Risks

| Priority | Risk | Mitigation / Live Verification Owner |
|---|---|---|
| **P0** | VM egress proxy blocks `api.trycloudflare.com` (`403`/timeout) and UDP/7844 | Run G7b/G8 live E2E tests on Sydney test host; use local mock-edge & `--quick-service` in VM CI |
| **P0** | `capnp-rpc` (Rust) vs Cloudflare edge RPC interop on `registerConnection` / `unregisterConnection` | Verify live handshake & frame dumps on first QUIC and H2 connection against Sydney host |
| **P0** | `quinn`+`rustls` TLS/QUIC parameters (ALPN `argotunnel`, SNI `quic.cftunnel.com`, CA pool, PQ curves) | Verify live QUIC handshake and `auto` → H2 fallback on Sydney host |
| **P1** | Inverted `h2::server` flow control, missing `Host` (`:authority` only), and H2 config-push reply key (`lastAppliedVersion`) | Cover in G4 mock-edge suite and verify live with `--protocol http2` on Sydney host |
| **P1** | Remotely managed `--token` tunnel config push format & version handling | Test live with a dashboard-managed named tunnel token in G8 |
| **P2** | WebSocket / TCP bidirectional half-close and drain deadlocks | Enforce concurrent read/write tasks with bounded drain timeout in G5/G6 |
