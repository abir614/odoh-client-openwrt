# odoh-client

A lightweight, **Rust-based** [Oblivious DNS over HTTPS (ODoH / RFC 9230)](https://www.rfc-editor.org/rfc/rfc9230) local DNS forwarder designed for **OpenWrt** routers.

## Features

- **Production-oriented TLS provider**:
  - TLS via Rustls and its first-party AWS-LC cryptography provider.
  - AWS-LC is built into the release binary; no OpenSSL runtime dependency is required.
  - Embedded Mozilla root CAs via `webpki-roots` (no `/etc/ssl/certs` required on OpenWrt).
  - MIPS targets require nightly Rust with `build-std` and a matching C/C++ cross-toolchain.
- **Minimal OpenWrt footprint**:
  - Single-threaded Tokio runtime (`current_thread`) for low RAM usage
  - Bounded in-flight DNS queries (default 16, maximum 256), TCP connections (maximum 16), UDP datagrams, HTTP headers/bodies, and idle TLS pools
  - Custom lightweight HTTP/1.1 keep-alive client (`MAX_IDLE_CONNS = 2` per proxy, `0` for hourly config fetches, no heavy `reqwest`/`hyper` dependency tree)
  - Release profile tuned for compact, fast native cryptography (`opt-level = 3`, LTO, `codegen-units = 1`, `panic = "abort"`, stripped)
- **ODoH config-discovery privacy limitation**:
  - By default, the client fetches the target's public ODoH configuration directly over HTTPS. The target therefore sees the client's IP during configuration refresh, although the request contains only public-key configuration and no DNS question.
  - For deployments where this metadata matters, supply configuration out-of-band with `--odoh-config-hex` (rotation then becomes an operator responsibility) or route the client through a separate VPN/privacy egress. The client does not currently implement a dedicated proxy for config discovery.

- **Explicit bootstrap DNS with a 5-min cache**:
  - Resolves only the relay and target endpoint hostnames over the configured bootstrap servers (`--bootstrap`), or uses static IP overrides (`--proxy-ip`, `--target-ip`).
  - Bootstrap lookups use ordinary UDP DNS and therefore reveal the relay/target hostnames to those bootstrap resolvers, but never send the DNS question being forwarded. The client now fails closed if bootstrap DNS is missing; it does not silently fall back to the system resolver, avoiding resolver loops and hidden DNS leaks.
- **End-to-end privacy**:
  - 128-byte block-aligned ODoH query padding by default (`--padding`, `0` to disable) hides domain-length hints from relays.
  - ODoH separates the relay (which sees the client IP but not the DNS question) from the target (which sees the DNS question but not the client IP). This protection depends on using independently operated relay and target services.
  - **The bundled [cloudflare-worker/worker.js](cloudflare-worker/worker.js) is legacy and must not be deployed for new production use**; it uses the old key-storage design. Use the maintained encrypted-KV Worker in [ODoH-KEY-GEN](https://github.com/abir614/ODoH-KEY-GEN) instead.
- **Automatic `ObliviousDoHConfigs` management**:
  - Fetches `/.well-known/odohconfigs` on startup and refreshes periodically (or on HTTP 401 / decryption failure).
  - Supports `--odoh-config-hex` for static target configs; static config and `--proxy-ip`/`--target-ip` overrides require exactly one configured upstream.
- **Local UDP & TCP DNS listener**:
  - Defaults to `127.0.0.1:5650` (add more `--listen` addresses for extra listener threads). Let `dnsmasq` handle DNS caching.
- **OpenWrt `procd` + UCI integration**:
  - Ready-to-use init script, UCI config, and package `Makefile` under `openwrt/`.
  - The service runs as the unprivileged `nobody:nogroup` account; the default loopback listener requires no elevated privileges.

> **TLS build note:** Rustls uses its first-party AWS-LC provider. AWS-LC supports MIPS Linux builds, but those targets require nightly Rust and a target C/C++ toolchain. The release workflow builds MIPS targets with `cross` and `-Z build-std=std,panic_abort`. A successful cross-build still needs runtime verification on the target router.

## Build

Requires Rust (`rustup` / `cargo`).

### Native build
```sh
cargo build --release
```

### Cross-compiling for OpenWrt (static musl)
```sh
# Examples: aarch64-unknown-linux-musl, armv7-unknown-linux-musleabihf,
#           mipsel-unknown-linux-musl, mips-unknown-linux-musl, x86_64-unknown-linux-musl
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```
See [.cargo/config.toml](.cargo/config.toml) for linker configuration hints.

For the big-endian ath79/MIPS target, install nightly Rust with `rust-src` and `cross` 0.2.5, then build with:

```sh
cross +nightly-2026-12-31 build --locked --release \
  --target mips-unknown-linux-musl \
  --no-default-features --features tls-aws-lc-rs \
  -Z build-std=std,panic_abort
```

MIPSel builds use the static-relocation workaround and target C compiler configured in the release workflow.

## Usage

With no `--upstream` flag, `odoh-client` defaults to **2 independently operated relay services** (`odoh-relay.edgecompute.app` on Fastly and `odoh-relay.numa.rs` on Hetzner), both forwarding to Cloudflare's ODoH target (`odoh.cloudflare-dns.com`).

You can pass `--upstream` (`-u`) as many times as you like for **round-robin load balancing with automatic failover**:

```sh
odoh-client \
  --listen 127.0.0.1:5650 \
  --upstream https://odoh-relay.numa.rs/relay,odoh.cloudflare-dns.com \
  --upstream https://odoh-relay.edgecompute.app/,odoh.cloudflare-dns.com \
  --bootstrap 1.1.1.2:53,9.9.9.11:53 \
  --verbose
```

For a custom Worker target, use the maintained encrypted-KV Worker and a relay that allows custom target hostnames, such as `https://odoh-relay.numa.rs/relay` (documented no per-request logs) or `https://odoh-relay.sh2o.link/proxy`. (`odoh-relay.edgecompute.app` only allows hardcoded public ODoH targets.)

Legacy single-upstream flags (`--proxy` + `--target-host`) are still supported. Run `odoh-client --help` for all options.

## OpenWrt Installation

1. Copy the compiled binary and OpenWrt files to your router:
   ```sh
   scp target/<triple>/release/odoh-client root@192.168.1.1:/usr/sbin/odoh-client
   scp openwrt/odoh-client.init root@192.168.1.1:/etc/init.d/odoh-client
   scp openwrt/odoh-client.config root@192.168.1.1:/etc/config/odoh-client
   ```
2. Edit `/etc/config/odoh-client` and set your **ODoH proxy** URL (for real privacy, use a proxy operated by a different entity than your target resolver). The sample OpenWrt config listens on `127.0.0.1:5300` to avoid colliding with local DoH bootstrap listeners; it uses `127.0.0.1:5650` and `127.0.0.1:5660` for bootstrap DNS. Those must be separate local DNS-forwarder ports, not dnsmasq or the ODoH listener itself, or you can create a resolver loop.
3. Enable and start the service:
   ```sh
   chmod +x /usr/sbin/odoh-client /etc/init.d/odoh-client
   /etc/init.d/odoh-client enable
   /etc/init.d/odoh-client start
   ```
4. Point `dnsmasq` at `odoh-client`:
   ```sh
   uci -q delete dhcp.@dnsmasq[0].server
   uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5300'
   uci set dhcp.@dnsmasq[0].noresolv='1'
   uci commit dhcp
   /etc/init.d/dnsmasq restart
   ```
5. Check logs:
   ```sh
   logread -e odoh-client
   ```

## Built-in updater

Run the updater manually as root on OpenWrt:

```sh
odoh-client update
```

**One-time bootstrap:** the already-published v0.1.5 archives predate this updater. Install the first rebuilt v0.1.5 maintenance archive manually once; subsequent same-version maintenance builds can be installed with this command.

The updater:
- Retrieves the approved update manifest from the latest GitHub Release asset first, then falls back to `raw.githubusercontent.com` and jsDelivr.
- Does not call the GitHub REST API and therefore does not consume its unauthenticated API request quota.
- Downloads the architecture-specific v0.1.5 (or later major) archive over HTTPS and checks its SHA-256 digest against the manifest before installation.
- Rejects downgrades, unexpected archive names, wrong ELF architectures, and unverified downloads.
- Stages the new binary on the same filesystem, atomically replaces `/usr/sbin/odoh-client`, retains the previous binary at `/usr/sbin/.odoh-client.previous`, and restarts the procd service. If restart fails, it restores the previous binary.

The updater requires OpenWrt's `uclient-fetch` (with certificate validation), `ca-bundle`, `tar`, and `sha256sum`. The package template declares `uclient-fetch` and `ca-bundle` as dependencies. For a manual installation, install them if missing with `opkg update && opkg install uclient-fetch ca-bundle`. It deliberately fails closed if the verified HTTPS fetch utility is unavailable; it does not fall back to a downloader with uncertain certificate handling. Run it from the installed `/usr/sbin/odoh-client` binary as root; it intentionally refuses to replace binaries from arbitrary paths.

**Version policy:** routine fixes rebuild and replace the assets attached to the existing `v0.1.5` release. They do not create a new version or tag. The manual release workflow offers only a maintenance rebuild or a new major version. The updater can therefore install a same-version maintenance binary when its digest differs, without treating it as a downgrade.

**Mirror and trust:** the manifest has a GitHub Release download URL, a GitHub Raw URL, and a jsDelivr mirror. Release binaries are downloaded from GitHub's release CDN, not from an unknown third-party binary proxy. SHA-256 protects against corruption or mismatched downloads; the manifest and binary still share the repository/release trust root, so this is not a detached cryptographic signature. Running `odoh-client update` contacts GitHub and may contact jsDelivr; those services can see the router's public egress IP. Update metadata and downloads are separate from ODoH and are not anonymized by the DNS relay.

## Architecture

- [src/main.rs](src/main.rs) — entry point, single-threaded Tokio runtime, SIGTERM/SIGINT shutdown
- [src/config.rs](src/config.rs) — zero-dependency CLI flag and URL parser
- [src/bootstrap.rs](src/bootstrap.rs) — pure-Rust UDP DNS A/AAAA bootstrap resolver
- [src/tls.rs](src/tls.rs) — Rustls connector using the AWS-LC provider and embedded `webpki-roots`
- [src/http.rs](src/http.rs) — lightweight HTTP/1.1 keep-alive client with chunked decoding and 5-min bootstrap DNS cache
- [src/odoh.rs](src/odoh.rs) — RFC 9230 ODoH config caching/refresh, block-aligned query padding, encryption/decryption
- [src/server.rs](src/server.rs) — local UDP & TCP DNS listeners with concurrency limiting, 30s TCP idle timeout, and `SERVFAIL` fallback
- [cloudflare-worker/worker.js](cloudflare-worker/worker.js) — deprecated legacy Worker retained for historical reference; do not deploy
