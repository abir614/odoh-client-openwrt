# odoh-client

A lightweight, **pure-Rust** [Oblivious DNS over HTTPS (ODoH / RFC 9230)](https://www.rfc-editor.org/rfc/rfc9230) local DNS forwarder designed for **OpenWrt** routers.

## Features

- **100% pure Rust by default** (no OpenSSL, no `ring` C/asm dependencies required):
  - ODoH / HPKE via [`odoh-rs`](https://crates.io/crates/odoh-rs)
  - TLS via `rustls` + `rustls-rustcrypto` (default `tls-rustcrypto` feature)
  - Embedded Mozilla root CAs via `webpki-roots` (no `/etc/ssl/certs` required on OpenWrt)
  - Optional `--no-default-features --features tls-ring` for production TLS where `ring` builds cleanly
- **Minimal OpenWrt footprint**:
  - Single-threaded Tokio runtime (`current_thread`) for low RAM usage
  - Custom lightweight HTTP/1.1 keep-alive client (`MAX_IDLE_CONNS = 4` per proxy, `0` for hourly config fetches, no heavy `reqwest`/`hyper` dependency tree)
  - Release profile tuned for pure-Rust crypto speed (`opt-level = 3`, LTO, `codegen-units = 1`, `panic = "abort"`, stripped)
- **Built-in bootstrap DNS resolver with 5-min cache**:
  - Resolves proxy and target hostnames directly over UDP (`--bootstrap`) or via static IP overrides (`--proxy-ip`, `--target-ip`), avoiding circular DNS dependencies and extra plain-DNS lookups on reconnects.
- **End-to-end privacy**:
  - 128-byte block-aligned ODoH query padding by default (`--padding`, `0` to disable) hides domain-length hints from relays.
  - Optional Cloudflare Worker target ([cloudflare-worker/worker.js](cloudflare-worker/worker.js)) supports both DoH and RFC 9230 ODoH with 128-byte block-aligned response padding and ECS stripping.
- **Automatic `ObliviousDoHConfigs` management**:
  - Fetches `/.well-known/odohconfigs` on startup and refreshes periodically (or on HTTP 401 / decryption failure).
  - Supports `--odoh-config-hex` for static target configs.
- **Local UDP & TCP DNS listener**:
  - Defaults to `127.0.0.1:5650` (add more `--listen` addresses for extra listener threads). Let `dnsmasq` handle DNS caching.
- **OpenWrt `procd` + UCI integration**:
  - Ready-to-use init script, UCI config, and package `Makefile` under `openwrt/`.

> **Note on TLS provider:** `rustls-rustcrypto` is currently marked experimental/alpha by its maintainers. It is the default here because it compiles cleanly as 100% pure Rust across OpenWrt musl targets with zero C toolchain dependencies. If your target supports `ring`, prefer building with:
> `cargo build --release --no-default-features --features tls-ring --target <target>`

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

## Usage

With no `--upstream` flag, `odoh-client` defaults to **2 independent load-balanced relay+target pairs** (`odoh-relay.edgecompute.app` and `odoh-relay.numa.rs` → `odoh.cloudflare-dns.com`).

You can pass `--upstream` (`-u`) as many times as you like for **round-robin load balancing with automatic failover**:

```sh
odoh-client \
  --listen 127.0.0.1:5650 \
  --upstream https://odoh-relay.numa.rs/relay,odoh.cloudflare-dns.com \
  --upstream https://odoh-relay.edgecompute.app/dns-query,odoh.cloudflare-dns.com \
  --bootstrap 1.1.1.1:53,9.9.9.10:53 \
  --verbose
```

For custom Worker targets (e.g. [cloudflare-worker/worker.js](cloudflare-worker/worker.js)), use relays that allow custom target hostnames such as `https://odoh-relay.numa.rs/relay` (documented no per-request logs) or `https://odoh-relay.sh2o.link/proxy`. (`odoh-relay.edgecompute.app` only allows hardcoded public ODoH targets.)

Legacy single-upstream flags (`--proxy` + `--target-host`) are still supported. Run `odoh-client --help` for all options.

## OpenWrt Installation

1. Copy the compiled binary and OpenWrt files to your router:
   ```sh
   scp target/<triple>/release/odoh-client root@192.168.1.1:/usr/sbin/odoh-client
   scp openwrt/odoh-client.init root@192.168.1.1:/etc/init.d/odoh-client
   scp openwrt/odoh-client.config root@192.168.1.1:/etc/config/odoh-client
   ```
2. Edit `/etc/config/odoh-client` and set your **ODoH proxy** URL (for real privacy, use a proxy operated by a different entity than your target resolver).
3. Enable and start the service:
   ```sh
   chmod +x /usr/sbin/odoh-client /etc/init.d/odoh-client
   /etc/init.d/odoh-client enable
   /etc/init.d/odoh-client start
   ```
4. Point `dnsmasq` at `odoh-client`:
   ```sh
   uci -q delete dhcp.@dnsmasq[0].server
   uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5650'
   uci set dhcp.@dnsmasq[0].noresolv='1'
   uci commit dhcp
   /etc/init.d/dnsmasq restart
   ```
5. Check logs:
   ```sh
   logread -e odoh-client
   ```

## Architecture

- [src/main.rs](src/main.rs) — entry point, single-threaded Tokio runtime, SIGTERM/SIGINT shutdown
- [src/config.rs](src/config.rs) — zero-dependency CLI flag and URL parser
- [src/bootstrap.rs](src/bootstrap.rs) — pure-Rust UDP DNS A/AAAA bootstrap resolver
- [src/tls.rs](src/tls.rs) — `rustls` connector (`tls-rustcrypto` default, optional `tls-ring`, `webpki-roots`)
- [src/http.rs](src/http.rs) — lightweight HTTP/1.1 keep-alive client with chunked decoding and 5-min bootstrap DNS cache
- [src/odoh.rs](src/odoh.rs) — RFC 9230 ODoH config caching/refresh, block-aligned query padding, encryption/decryption
- [src/server.rs](src/server.rs) — local UDP & TCP DNS listeners with concurrency limiting, 30s TCP idle timeout, and `SERVFAIL` fallback
- [cloudflare-worker/worker.js](cloudflare-worker/worker.js) — AmarDNS Cloudflare Worker supporting both DoH (RFC 8484) and ODoH target (RFC 9230)
