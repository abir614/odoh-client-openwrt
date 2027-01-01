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
  - Bounded in-flight DNS queries (default 16, maximum 32), an overall 15-second DNS query deadline (configurable), TCP connections (maximum 16), UDP datagrams, HTTP headers/bodies, and idle TLS pools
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
  - Fetches `/.well-known/odohconfigs` during startup warmup. There is no background refresh timer: after the configured cache age, the next DNS query triggers a refresh; HTTP 401 or response-decryption failure also triggers a forced refresh and one retry.
  - Supports `--odoh-config-hex` for static target configs; static config and `--proxy-ip`/`--target-ip` overrides require exactly one configured upstream.
- **Local UDP & TCP DNS listener**:
  - Defaults to `127.0.0.1:5300` (additional listeners must also be loopback-only). Non-loopback binds are rejected to prevent exposing an unauthenticated recursive proxy. Let `dnsmasq` handle DNS caching.
- **OpenWrt `procd` + UCI integration**:
  - Init script, UCI config, and a package Makefile template under `openwrt/`.
  - The package template expects a prebuilt binary at `openwrt/files/odoh-client`; copy the matching binary from a release archive there before building an `.ipk`.
  - The service runs as the unprivileged `nobody:nogroup` account; the default loopback listener requires no elevated privileges.

> **TLS build note:** Rustls uses its first-party AWS-LC provider. AWS-LC supports MIPS Linux builds, but those targets require nightly Rust and a target C/C++ toolchain. The release workflow builds MIPS targets with `cross` and `-Z build-std=std,panic_abort`.
>
> **MIPS runtime note:** The current MIPS cross-toolchain emits ELF32 O32 MIPS32r2 soft-float binaries dynamically linked to the OpenWrt musl runtime and `libgcc_s.so.1`. The ath79 big-endian binary expects `/lib/ld-musl-mips-sf.so.1`; the OpenWrt package template declares `libgcc` as a dependency. A successful cross-build still needs runtime verification on the target router.

## Build

Requires Rust (`rustup` / `cargo`) and a C/C++ toolchain for AWS-LC. Cross-compiling uses Docker and `cross` 0.2.5.

### Native build

```sh
cargo build --release
```

### Cross-compiling for OpenWrt (musl)

Install `cross`:

```sh
cargo install cross --version 0.2.5
```

For stable musl targets such as x86_64, aarch64, and armv7:

```sh
cross build --locked --release --target aarch64-unknown-linux-musl
```

For the big-endian ath79/MIPS target:

```sh
rustup toolchain install nightly-2027-01-01 --component rust-src
cross +nightly-2027-01-01 build --locked --release \
  --target mips-unknown-linux-musl \
  --no-default-features --features tls-aws-lc-rs \
  -Z build-std=std,panic_abort
```

For MIPSel, the release workflow applies the required static-relocation workaround:

```sh
RUSTFLAGS="-C relocation-model=static" \
CC_mipsel_unknown_linux_musl=mipsel-linux-muslsf-gcc \
AR_mipsel_unknown_linux_musl=mipsel-linux-muslsf-ar \
cross +nightly-2027-01-01 build --locked --release \
  --target mipsel-unknown-linux-musl \
  --no-default-features --features tls-aws-lc-rs \
  -Z build-std=std,panic_abort
```

See [.cargo/config.toml](.cargo/config.toml) for linker configuration hints. The release workflow uses the same pinned Rust and `cross` versions. A successful cross-build still needs runtime verification on the target router.
## Usage

With no `--upstream` flag, `odoh-client` defaults to **2 independently operated relay services** (`odoh-relay.edgecompute.app` on Fastly and `odoh-relay.numa.rs` on Hetzner), both forwarding to Cloudflare's ODoH target (`odoh.cloudflare-dns.com`).

You can pass `--upstream` (`-u`) as many times as you like for **round-robin load balancing with automatic failover**:

```sh
odoh-client \
  --listen 127.0.0.1:5300 \
  --upstream https://odoh-relay.numa.rs/relay,odoh.cloudflare-dns.com \
  --upstream https://odoh-relay.edgecompute.app/,odoh.cloudflare-dns.com \
  --bootstrap 1.1.1.2:53,9.9.9.11:53 \
  --verbose
```

For a custom Worker target, use the maintained encrypted-KV Worker and a relay that allows custom target hostnames, such as `https://odoh-relay.numa.rs/relay` (documented no per-request logs) or `https://odoh-relay.sh2o.link/proxy`. (`odoh-relay.edgecompute.app` only allows hardcoded public ODoH targets.)

Legacy single-upstream flags (`--proxy` + `--target-host`) are still supported. The per-operation `--timeout` defaults to 5000 ms; `--query-timeout` sets the overall deadline for a DNS query (default 15000 ms, maximum 120000 ms), including retries and failover. Run `odoh-client --help` for all options.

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

**One-time bootstrap:** v0.1.5 predates the built-in updater. If your router is still running v0.1.5, manually install v0.1.6 or a later release once; after that, use `odoh-client update` for subsequent releases.

**Listener-port migration:** releases through v0.1.7 use `127.0.0.1:5650` as the compiled default; this change makes `127.0.0.1:5300` the default. If your UCI config has no explicit `list listen` entry and `dnsmasq` forwards to `127.0.0.1#5650`, update that dnsmasq server entry to `127.0.0.1#5300` before restarting the new client. Explicit listener entries are preserved and continue to override the compiled default.

The updater:
- Retrieves the approved update manifest from the latest GitHub Release asset first, then falls back to `raw.githubusercontent.com` and jsDelivr.
- Does not call the GitHub REST API and therefore does not consume its unauthenticated API request quota.
- Downloads the update manifest and its detached Ed25519 signature from the same source, verifies the signature against the public key pinned in the client binary, and only then parses the manifest or downloads an archive.
- Checks the archive's SHA-256 digest against the authenticated manifest before installation.
- Rejects downgrades, unexpected archive names, wrong ELF architectures, and unverified downloads.
- Stages the new binary on the same filesystem, atomically replaces `/usr/sbin/odoh-client`, retains the previous binary at `/usr/sbin/.odoh-client.previous`, and restarts the procd service. If restart fails, it restores the previous binary.

The updater requires OpenWrt's `uclient-fetch` (with certificate validation), `ca-bundle`, `tar`, and `sha256sum`. The package template declares `uclient-fetch` and `ca-bundle` as dependencies. For a manual installation, install them if missing with `opkg update && opkg install uclient-fetch ca-bundle`. It deliberately fails closed if the verified HTTPS fetch utility is unavailable; it does not fall back to a downloader with uncertain certificate handling. Run it from the installed `/usr/sbin/odoh-client` binary as root; it intentionally refuses to replace binaries from arbitrary paths.

**Version policy:** each manual maintenance release increments the patch version from the latest semantic-version tag (for example, `v0.1.6` to `v0.1.7`); it does not replace an existing release. The updater installs newer signed releases, repairs a same-version installation if its executable digest differs, and skips replacement/restart only when both the installed version and executable digest match the published release.

**Update authenticity and trust:** each manifest is signed with Ed25519 in the manual GitHub Actions release workflow. The workflow verifies that the configured `ODOH_UPDATE_SIGNING_PRIVATE_KEY` secret matches the public key pinned in the client before signing. The updater requires a valid detached signature from the same source as the manifest before parsing it; SHA-256 then checks archive integrity against that authenticated manifest. GitHub Release, GitHub Raw, and jsDelivr metadata mirrors are supported. The signing private key must remain only in GitHub Actions Secrets and must never be committed or copied to a router. Rotating the signing key requires a client update that pins the replacement public key before switching the workflow secret. Running `odoh-client update` contacts GitHub and may contact jsDelivr; those services can see the router's public egress IP. Update metadata and downloads are separate from ODoH and are not anonymized by the DNS relay.

## Architecture

- [src/main.rs](src/main.rs) — entry point, single-threaded Tokio runtime, SIGTERM/SIGINT shutdown
- [src/config.rs](src/config.rs) — zero-dependency CLI flag and URL parser
- [src/bootstrap.rs](src/bootstrap.rs) — pure-Rust UDP DNS A/AAAA bootstrap resolver
- [src/tls.rs](src/tls.rs) — Rustls connector using the AWS-LC provider and embedded `webpki-roots`
- [src/http.rs](src/http.rs) — lightweight HTTP/1.1 keep-alive client with chunked decoding and 5-min bootstrap DNS cache
- [src/odoh.rs](src/odoh.rs) — RFC 9230 ODoH config caching/refresh, block-aligned query padding, encryption/decryption, and an overall deadline across upstream failover
- [src/server.rs](src/server.rs) — local UDP & TCP DNS listeners with concurrency limiting, 30s TCP idle timeout, and `SERVFAIL` fallback
- [cloudflare-worker/worker.js](cloudflare-worker/worker.js) — deprecated legacy Worker retained for historical reference; do not deploy
