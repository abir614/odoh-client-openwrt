use std::env;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Upstream {
    /// ODoH proxy/relay endpoint (HTTPS).
    pub proxy: Endpoint,
    /// ODoH target hostname (e.g., "odoh.cloudflare-dns.com").
    pub target_host: String,
    /// ODoH target port (for fetching `.well-known/odohconfigs`).
    pub target_port: u16,
    /// ODoH target DNS query path (default: "/dns-query").
    pub target_path: String,
    /// Path on target for fetching `ObliviousDoHConfigs` (default: "/.well-known/odohconfigs").
    pub target_config_path: String,
    /// Optional static IP override for this upstream's proxy.
    pub proxy_ip: Option<IpAddr>,
    /// Optional static IP override for this upstream's target.
    pub target_ip: Option<IpAddr>,
}

/// Default independently operated ODoH relays, both targeting Cloudflare ODoH (round-robin).
pub const DEFAULT_UPSTREAMS: &[(&str, &str)] = &[
    (
        "https://odoh-relay.edgecompute.app/",
        "odoh.cloudflare-dns.com",
    ),
    (
        "https://odoh-relay.numa.rs/relay",
        "odoh.cloudflare-dns.com",
    ),
];

/// Default local listen address (one dedicated thread per address; add more with `--listen`).
pub const DEFAULT_LISTEN: &[&str] = &["127.0.0.1:5300"];

const MAX_LISTENERS: usize = 4;
const MAX_UPSTREAMS: usize = 8;
// Keep worst-case per-query buffers and TLS state within small-router memory budgets.
const MAX_CONCURRENCY: usize = 32;
const MAX_PADDING: usize = 4096;
const MAX_BOOTSTRAP_SERVERS: usize = 8;
const MAX_STATIC_CONFIG_BYTES: usize = 128 * 1024;
const MAX_CONFIG_REFRESH_SECS: u64 = 7 * 24 * 60 * 60;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_QUERY_TIMEOUT_MS: u64 = 120_000;
const MAX_REQUEST_PATH_BYTES: usize = 2048;

#[derive(Debug, Clone)]
pub struct Config {
    /// Local addresses to listen on for UDP and TCP DNS queries (one thread per address).
    pub listen: Vec<SocketAddr>,
    /// One or more ODoH relay+target upstream combinations (round-robin load balanced).
    pub upstreams: Vec<Upstream>,
    /// Optional hex-encoded static `ObliviousDoHConfigs` (applies to single upstream; skips fetch).
    pub odoh_config_hex: Option<Vec<u8>>,
    /// Bootstrap DNS servers used to resolve proxy/target hostnames.
    pub bootstrap: Vec<SocketAddr>,
    /// Minimum cached-config age before the next DNS query triggers a refresh.
    pub config_refresh: Duration,
    /// Per-operation upstream HTTPS timeout.
    pub timeout: Duration,
    /// Overall deadline covering all upstream attempts for one DNS query.
    pub query_timeout: Duration,
    /// Block-aligned padding size (bytes) for ODoH queries (0 = disabled, default 128).
    pub padding: usize,
    /// Maximum concurrent in-flight DNS queries.
    pub max_concurrency: usize,
    /// Verbose debug logging to stderr.
    pub verbose: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            upstreams: Vec::new(),
            odoh_config_hex: None,
            bootstrap: Vec::new(),
            config_refresh: Duration::from_secs(3600),
            timeout: Duration::from_secs(5),
            query_timeout: Duration::from_secs(15),
            padding: 128,
            max_concurrency: 16,
            verbose: false,
        }
    }
}

impl Config {
    pub fn from_args() -> Result<Option<Self>, String> {
        let mut cfg = Config::default();
        let mut args = env::args().skip(1);

        // Legacy single-upstream flags (used if --proxy is provided).
        let mut single_proxy: Option<Endpoint> = None;
        let mut single_target_host = "odoh.cloudflare-dns.com".to_string();
        let mut single_target_port = 443u16;
        let mut single_target_path = "/dns-query".to_string();
        let mut target_config_path = "/.well-known/odohconfigs".to_string();
        let mut single_proxy_ip: Option<IpAddr> = None;
        let mut single_target_ip: Option<IpAddr> = None;

        while let Some(arg) = args.next() {
            if arg == "-h" || arg == "--help" {
                print_help();
                return Ok(None);
            }
            if arg == "-V" || arg == "--version" {
                println!("odoh-client {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            if arg == "-v" || arg == "--verbose" {
                cfg.verbose = true;
                continue;
            }

            let (flag, inline_val) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v.to_string())),
                None => (arg.as_str(), None),
            };

            let mut need_val = || -> Result<String, String> {
                match inline_val.clone() {
                    Some(v) => Ok(v),
                    None => args
                        .next()
                        .ok_or_else(|| format!("missing value for argument '{flag}'")),
                }
            };

            match flag {
                "-l" | "--listen" => {
                    let v = need_val()?;
                    for part in v.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        let addr: SocketAddr = part
                            .parse()
                            .map_err(|e| format!("invalid --listen address '{part}': {e}"))?;
                        cfg.listen.push(addr);
                    }
                }
                "-u" | "--upstream" => {
                    let v = need_val()?;
                    let upstream = parse_upstream(&v, &target_config_path)
                        .map_err(|e| format!("invalid --upstream '{v}': {e}"))?;
                    cfg.upstreams.push(upstream);
                }
                "-p" | "--proxy" => {
                    let v = need_val()?;
                    single_proxy = Some(
                        parse_https_url(&v)
                            .map_err(|e| format!("invalid --proxy URL '{v}': {e}"))?,
                    );
                }
                "-t" | "--target-host" => {
                    let v = need_val()?;
                    if v.contains('/') || v.contains(':') {
                        let ep = parse_https_url(&v)
                            .map_err(|e| format!("invalid --target-host '{v}': {e}"))?;
                        single_target_host = ep.host;
                        single_target_port = ep.port;
                        if ep.path != "/" {
                            single_target_path = ep.path;
                        }
                    } else {
                        single_target_host = v;
                    }
                }
                "--target-port" => {
                    let v = need_val()?;
                    single_target_port = v
                        .parse()
                        .map_err(|e| format!("invalid --target-port '{v}': {e}"))?;
                }
                "--target-path" => {
                    let v = need_val()?;
                    single_target_path = ensure_leading_slash(&v);
                }
                "--target-config-path" => {
                    let v = need_val()?;
                    target_config_path = ensure_leading_slash(&v);
                    for u in &mut cfg.upstreams {
                        u.target_config_path = target_config_path.clone();
                    }
                }
                "--odoh-config-hex" => {
                    let v = need_val()?;
                    if v.len() > MAX_STATIC_CONFIG_BYTES.saturating_mul(2) {
                        return Err(
                            "--odoh-config-hex exceeds the maximum encoded size".to_string()
                        );
                    }
                    cfg.odoh_config_hex = Some(
                        decode_hex(&v).map_err(|e| format!("invalid --odoh-config-hex: {e}"))?,
                    );
                }
                "-b" | "--bootstrap" => {
                    let v = need_val()?;
                    for part in v.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        let addr: SocketAddr = if let Ok(sa) = part.parse() {
                            sa
                        } else if let Ok(ip) = part.parse::<IpAddr>() {
                            SocketAddr::new(ip, 53)
                        } else {
                            return Err(format!("invalid --bootstrap entry '{part}'"));
                        };
                        cfg.bootstrap.push(addr);
                    }
                }
                "--proxy-ip" => {
                    let v = need_val()?;
                    single_proxy_ip = Some(
                        v.parse()
                            .map_err(|e| format!("invalid --proxy-ip '{v}': {e}"))?,
                    );
                }
                "--target-ip" => {
                    let v = need_val()?;
                    single_target_ip = Some(
                        v.parse()
                            .map_err(|e| format!("invalid --target-ip '{v}': {e}"))?,
                    );
                }
                "--config-refresh" => {
                    let v = need_val()?;
                    let secs: u64 = v
                        .parse()
                        .map_err(|e| format!("invalid --config-refresh '{v}': {e}"))?;
                    if secs > MAX_CONFIG_REFRESH_SECS {
                        return Err(format!(
                            "--config-refresh must not exceed {MAX_CONFIG_REFRESH_SECS} seconds"
                        ));
                    }
                    cfg.config_refresh = Duration::from_secs(secs.max(30));
                }
                "--timeout" => {
                    let v = need_val()?;
                    cfg.timeout = parse_timeout_ms(&v, "--timeout", MAX_TIMEOUT_MS)?;
                }
                "--query-timeout" => {
                    let v = need_val()?;
                    cfg.query_timeout =
                        parse_timeout_ms(&v, "--query-timeout", MAX_QUERY_TIMEOUT_MS)?;
                }
                "--padding" => {
                    let v = need_val()?;
                    let padding: usize = v
                        .parse()
                        .map_err(|e| format!("invalid --padding '{v}': {e}"))?;
                    if padding > MAX_PADDING {
                        return Err(format!("--padding must be between 0 and {MAX_PADDING}"));
                    }
                    cfg.padding = padding;
                }
                "--max-concurrency" => {
                    let v = need_val()?;
                    let n: usize = v
                        .parse()
                        .map_err(|e| format!("invalid --max-concurrency '{v}': {e}"))?;
                    if !(1..=MAX_CONCURRENCY).contains(&n) {
                        return Err(format!(
                            "--max-concurrency must be between 1 and {MAX_CONCURRENCY}"
                        ));
                    }
                    cfg.max_concurrency = n;
                }
                _ => {
                    return Err(format!("unknown argument '{arg}' (try --help)"));
                }
            }
        }

        // Append legacy single-upstream flags if --proxy was given.
        if let Some(proxy) = single_proxy {
            if single_target_host.is_empty() {
                return Err("missing --target-host".to_string());
            }
            cfg.upstreams.push(Upstream {
                proxy,
                target_host: single_target_host,
                target_port: single_target_port,
                target_path: single_target_path,
                target_config_path: target_config_path.clone(),
                proxy_ip: single_proxy_ip,
                target_ip: single_target_ip,
            });
        }

        // Default to 1 local listener thread (127.0.0.1:5300).
        if cfg.listen.is_empty() {
            for addr in DEFAULT_LISTEN {
                let socket_addr = addr
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid built-in listener address '{addr}': {e}"))?;
                cfg.listen.push(socket_addr);
            }
        }

        // Default to 2 independent load-balanced relay+target pairs if none specified.
        if cfg.upstreams.is_empty() {
            for &(proxy_url, target_host) in DEFAULT_UPSTREAMS {
                let proxy = parse_https_url(proxy_url)
                    .map_err(|e| format!("invalid default proxy '{proxy_url}': {e}"))?;
                cfg.upstreams.push(Upstream {
                    proxy,
                    target_host: target_host.to_string(),
                    target_port: 443,
                    target_path: "/dns-query".to_string(),
                    target_config_path: target_config_path.clone(),
                    proxy_ip: None,
                    target_ip: None,
                });
            }
        }

        if !valid_request_path(&target_config_path)
            || cfg.upstreams.iter().any(|u| {
                !valid_request_path(&u.proxy.path)
                    || !valid_request_path(&u.target_path)
                    || !valid_request_path(&u.target_config_path)
            })
        {
            return Err("configured HTTP endpoint paths must be absolute visible-ASCII paths without query strings or fragments".to_string());
        }

        if cfg.bootstrap.len() > MAX_BOOTSTRAP_SERVERS {
            return Err(format!(
                "at most {MAX_BOOTSTRAP_SERVERS} bootstrap DNS servers may be configured"
            ));
        }

        if cfg.listen.len() > MAX_LISTENERS {
            return Err(format!(
                "at most {MAX_LISTENERS} listeners may be configured"
            ));
        }
        // This daemon is designed to sit behind local dnsmasq. Binding to a
        // LAN/public interface would expose an unauthenticated recursive proxy.
        if cfg.listen.iter().any(|addr| !listener_is_loopback(addr)) {
            return Err(
                "DNS listeners must bind to loopback addresses only; use dnsmasq for LAN clients"
                    .to_string(),
            );
        }
        if cfg.upstreams.len() > MAX_UPSTREAMS {
            return Err(format!(
                "at most {MAX_UPSTREAMS} upstreams may be configured"
            ));
        }

        if cfg.upstreams.len() != 1
            && (single_proxy_ip.is_some()
                || single_target_ip.is_some()
                || cfg.odoh_config_hex.is_some())
        {
            return Err(
                "--proxy-ip, --target-ip, and --odoh-config-hex require exactly one upstream"
                    .to_string(),
            );
        }

        // If static IP overrides were provided with a single upstream, apply them.
        if cfg.upstreams.len() == 1 {
            if cfg.upstreams[0].proxy_ip.is_none() {
                cfg.upstreams[0].proxy_ip = single_proxy_ip;
            }
            if cfg.upstreams[0].target_ip.is_none() {
                cfg.upstreams[0].target_ip = single_target_ip;
            }
        }

        Ok(Some(cfg))
    }
}

fn parse_timeout_ms(value: &str, option: &str, maximum: u64) -> Result<Duration, String> {
    let ms: u64 = value
        .parse()
        .map_err(|e| format!("invalid {option} '{value}': {e}"))?;
    if ms > maximum {
        return Err(format!("{option} must not exceed {maximum} ms"));
    }
    Ok(Duration::from_millis(ms.max(250)))
}

/// Parses `<proxy_https_url>,<target_host[:port][/path]>` (also accepts `|` as separator).
fn parse_upstream(raw: &str, target_config_path: &str) -> Result<Upstream, String> {
    let (proxy_raw, target_raw) = raw
        .split_once(',')
        .or_else(|| raw.split_once('|'))
        .ok_or_else(|| "expected '<proxy_url>,<target_host[:port][/path]>'".to_string())?;

    let proxy = parse_https_url(proxy_raw.trim())?;
    let target_raw = target_raw.trim();
    if target_raw.is_empty() {
        return Err("empty target host".to_string());
    }
    let target_ep = parse_https_url(target_raw)?;

    Ok(Upstream {
        proxy,
        target_host: target_ep.host,
        target_port: target_ep.port,
        target_path: target_ep.path,
        target_config_path: target_config_path.to_string(),
        proxy_ip: None,
        target_ip: None,
    })
}

fn listener_is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

fn valid_request_path(path: &str) -> bool {
    path.len() <= MAX_REQUEST_PATH_BYTES
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'?' && b != b'#')
}

fn ensure_leading_slash(s: &str) -> String {
    if s.starts_with('/') {
        s.to_string()
    } else {
        format!("/{s}")
    }
}

/// Parses `https://host[:port][/path]` or bare `host[:port][/path]`.
pub fn parse_https_url(raw: &str) -> Result<Endpoint, String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("URL must not be empty or contain whitespace/control characters".to_string());
    }

    let without_scheme = if let Some(rest) = raw.strip_prefix("https://") {
        rest
    } else if raw.contains("://") {
        return Err("only https:// URLs are supported".to_string());
    } else {
        raw
    };

    let (authority, path) = match without_scheme.find('/') {
        Some(idx) => {
            let (authority, path) = without_scheme.split_at(idx);
            (authority, path)
        }
        None => (without_scheme, "/dns-query"),
    };

    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err("invalid URL authority".to_string());
    }
    if path.contains('?') || path.contains('#') {
        return Err(
            "URL query strings and fragments are not supported in endpoint paths".to_string(),
        );
    }
    if path.len() > MAX_REQUEST_PATH_BYTES
        || !path.starts_with('/')
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("endpoint path must be an absolute visible-ASCII path".to_string());
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "unclosed '[' in IPv6 host".to_string())?;
        let ipv6 = &rest[..end];
        ipv6.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address literal".to_string())?;
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|e| format!("invalid port '{p}': {e}"))?
        } else if after.is_empty() {
            443
        } else {
            return Err(format!("unexpected trailing characters '{after}'"));
        };
        (ipv6.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 literals must be enclosed in brackets".to_string());
        }
        let port = p
            .parse::<u16>()
            .map_err(|e| format!("invalid port '{p}': {e}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };

    if port == 0 {
        return Err("port must be between 1 and 65535".to_string());
    }
    if host.is_empty() || host.len() > 253 {
        return Err("invalid hostname length".to_string());
    }
    if host.parse::<IpAddr>().is_err() {
        let dns_host = host.strip_suffix('.').unwrap_or(&host);
        if dns_host.is_empty()
            || dns_host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(format!("invalid DNS hostname '{host}'"));
        }
    }

    Ok(Endpoint {
        host,
        port,
        path: path.to_string(),
    })
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    if cleaned.len() % 2 != 0 {
        return Err("hex string must have even length".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character '{}'", b as char)),
    }
}

fn print_help() {
    println!(
        "\
odoh-client {version} — Rust-based Oblivious DoH (RFC 9230) DNS forwarder for OpenWrt

USAGE:
    odoh-client [OPTIONS]
    odoh-client update             Check, verify, and install the approved build

COMMANDS:
    update                         Check and install the latest approved signed release (no-op if current)

UPSTREAMS (round-robin load balancing with automatic failover):
    -u, --upstream <PROXY,TARGET>  Repeatable relay+target pair, e.g.:
                                   https://relay.example.com/dns-query,odoh.cloudflare-dns.com
                                   If omitted (and --proxy not set), defaults to 2 built-in pairs:
                                     1) https://odoh-relay.edgecompute.app/,odoh.cloudflare-dns.com
                                     2) https://odoh-relay.numa.rs/relay,odoh.cloudflare-dns.com
    -p, --proxy <URL>              Legacy single-upstream proxy HTTPS URL
    -t, --target-host <HOST>       Legacy single-upstream target host [default: odoh.cloudflare-dns.com]
        --target-port <PORT>       Legacy single-upstream target port [default: 443]
        --target-path <PATH>       Legacy single-upstream target query path [default: /dns-query]

OPTIONS:
    -l, --listen <ADDR:PORT>       Local UDP/TCP listen address (repeatable or comma-separated;
                                   one thread per address) [default: 127.0.0.1:5300]
        --target-config-path <P>   Target config path [default: /.well-known/odohconfigs]
        --odoh-config-hex <HEX>    Static hex-encoded ObliviousDoHConfigs (single upstream only)
    -b, --bootstrap <IP[:PORT],..> Bootstrap DNS server(s) for resolving proxy/target hostnames
        --proxy-ip <IP>            Static IP override for proxy (single upstream only)
        --target-ip <IP>           Static IP override for target (single upstream only)
        --config-refresh <SECS>    ObliviousDoHConfigs refresh interval [default: 3600]
        --timeout <MS>             Per-operation HTTPS timeout in milliseconds [default: 5000]
        --query-timeout <MS>       Overall DNS query deadline, including failover [default: 15000]
        --padding <BYTES>          Block-aligned ODoH query padding (0 = off, max 4096) [default: 128]
        --max-concurrency <N>      Max concurrent DNS queries (1..=32) [default: 16]
    -v, --verbose                  Enable verbose logging to stderr
    -h, --help                     Print help information
    -V, --version                  Print version information
",
        version = env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_listener_uses_loopback_port_5300() {
        assert_eq!(DEFAULT_LISTEN, &["127.0.0.1:5300"]);
    }

    #[test]
    fn query_timeout_defaults_to_fifteen_seconds() {
        assert_eq!(Config::default().query_timeout, Duration::from_secs(15));
    }

    #[test]
    fn timeout_values_are_clamped_and_bounded() {
        assert_eq!(
            parse_timeout_ms("1", "--query-timeout", MAX_QUERY_TIMEOUT_MS).unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(
            parse_timeout_ms("120000", "--query-timeout", MAX_QUERY_TIMEOUT_MS).unwrap(),
            Duration::from_secs(120)
        );
        assert!(parse_timeout_ms("120001", "--query-timeout", MAX_QUERY_TIMEOUT_MS).is_err());
        assert!(parse_timeout_ms("invalid", "--query-timeout", MAX_QUERY_TIMEOUT_MS).is_err());
    }

    #[test]
    fn rejects_non_loopback_dns_listeners() {
        for value in ["0.0.0.0:5300", "192.168.1.1:5300", "[::]:5300"] {
            let addr = value.parse::<SocketAddr>().unwrap();
            assert!(!listener_is_loopback(&addr), "unexpected loopback: {value}");
        }
        for value in ["127.0.0.1:5300", "[::1]:5300"] {
            let addr = value.parse::<SocketAddr>().unwrap();
            assert!(listener_is_loopback(&addr), "expected loopback: {value}");
        }
    }

    #[test]
    fn parses_https_endpoints() {
        let ep = parse_https_url("https://example.com:8443/relay").unwrap();
        assert_eq!(ep.host, "example.com");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.path, "/relay");
    }

    #[test]
    fn parses_bracketed_ipv6_endpoint() {
        let ep = parse_https_url("https://[2001:db8::1]/dns-query").unwrap();
        assert_eq!(ep.host, "2001:db8::1");
        assert_eq!(ep.port, 443);
    }

    #[test]
    fn rejects_unsafe_or_invalid_endpoints() {
        for value in [
            "http://example.com/dns-query",
            "https://user@example.com/dns-query",
            "https://example.com:0/dns-query",
            "https://example.com:65536/dns-query",
            "https://example.com/a\r\nInjected: yes",
            "https://example.com/dns-query?x=1",
            "https://[not-ipv6]/dns-query",
            "https://bad..example/dns-query",
        ] {
            assert!(parse_https_url(value).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn decodes_hex_and_rejects_odd_length() {
        assert_eq!(decode_hex("00:ab CD").unwrap(), [0x00, 0xab, 0xcd]);
        assert!(decode_hex("abc").is_err());
    }
    #[test]
    fn request_paths_are_bounded_and_header_safe() {
        assert!(valid_request_path("/dns-query"));
        assert!(!valid_request_path("/dns-query?token=x"));
        assert!(!valid_request_path("/dns-query#fragment"));
        assert!(!valid_request_path("/bad\\r\\nHeader: value"));
        assert!(!valid_request_path(&format!(
            "/{}",
            "x".repeat(MAX_REQUEST_PATH_BYTES)
        )));
    }
}
