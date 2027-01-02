use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use odoh_rs::{
    compose, decrypt_response, encrypt_query, parse, ObliviousDoHConfigContents,
    ObliviousDoHMessage, ObliviousDoHMessagePlaintext,
};
use tokio::sync::{Mutex, RwLock};
use tokio::time::timeout;

use crate::config::{Config, Upstream};
use crate::http::{percent_encode, HttpsClient};
use crate::tls::build_tls_connector;

const ODOH_CONTENT_TYPE: &str = "application/oblivious-dns-message";
/// DNS wire messages use a 16-bit length field; this is the absolute message ceiling.
const MAX_DNS_MESSAGE_BYTES: usize = u16::MAX as usize;
const MIN_REFRESH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_STALE_CONFIG_AGE: Duration = Duration::from_secs(6 * 60 * 60);
const UNHEALTHY_COOLDOWN_SECS: u32 = 15;

struct CachedConfig {
    contents: crate::odoh_profile::SelectedConfig,
    fetched_at: Instant,
    generation: u32,
}

struct UpstreamClient {
    label: String,
    proxy_client: HttpsClient,
    target_client: HttpsClient,
    proxy_query_path: String,
    target_config_path: String,
    static_config: Option<crate::odoh_profile::SelectedConfig>,
    config_refresh: Duration,
    padding: usize,
    verbose: bool,
    cached: RwLock<Option<CachedConfig>>,
    config_generation: AtomicU32,
    refresh_failure: Mutex<Option<Instant>>,
    /// Monotonic seconds (relative to `OdohClient::started_at`) until which this upstream is skipped.
    /// Uses `AtomicU32` (not `AtomicU64`) so 32-bit MIPS (`ath79` / `ramips`) compiles cleanly.
    unhealthy_until_secs: AtomicU32,
}

pub struct OdohClient {
    upstreams: Vec<UpstreamClient>,
    next_idx: AtomicUsize,
    started_at: Instant,
    query_timeout: Duration,
    verbose: bool,
}

impl OdohClient {
    pub fn new(cfg: &Config) -> io::Result<Self> {
        let connector = build_tls_connector()?;
        let static_config = match &cfg.odoh_config_hex {
            Some(bytes) => Some(parse_odoh_config(bytes)?),
            None => None,
        };

        let mut upstreams = Vec::with_capacity(cfg.upstreams.len());
        for u in &cfg.upstreams {
            upstreams.push(UpstreamClient::new(
                u,
                cfg,
                connector.clone(),
                if cfg.upstreams.len() == 1 {
                    static_config.clone()
                } else {
                    None
                },
            ));
        }

        if upstreams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no ODoH upstreams configured",
            ));
        }

        Ok(Self {
            upstreams,
            next_idx: AtomicUsize::new(0),
            started_at: Instant::now(),
            query_timeout: cfg.query_timeout,
            verbose: cfg.verbose,
        })
    }

    fn now_secs(&self) -> u32 {
        self.started_at.elapsed().as_secs() as u32
    }

    /// Best-effort warmup of each configured upstream's `ObliviousDoHConfigs`.
    pub async fn warmup(&self) {
        for u in &self.upstreams {
            match u.get_config(false, None).await {
                Ok(_) => eprintln!("[odoh] ready: {}", u.label),
                Err(e) => eprintln!(
                    "[odoh] warning: {} initial config fetch failed ({e}); will retry on demand",
                    u.label
                ),
            }
        }
    }

    /// Resolves a wire-format DNS query using round-robin load balancing with automatic failover
    /// across all configured relay+target combinations.
    pub async fn resolve(&self, dns_query: &[u8]) -> io::Result<Vec<u8>> {
        validate_dns_query(dns_query)?;
        let deadline = tokio::time::Instant::now() + self.query_timeout;
        self.resolve_inner(dns_query, deadline).await
    }

    async fn resolve_inner(
        &self,
        dns_query: &[u8],
        deadline: tokio::time::Instant,
    ) -> io::Result<Vec<u8>> {
        let count = self.upstreams.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % count;
        let now = self.now_secs();

        // If at least one upstream is healthy, skip those already in cooldown.
        // If all are cooling down, probe them once in round-robin order. Each upstream
        // is attempted at most once per DNS query; newly failed entries are not retried
        // immediately in the same request.
        let has_healthy = self
            .upstreams
            .iter()
            .any(|u| u.unhealthy_until_secs.load(Ordering::Relaxed) <= now);
        let mut last_err: Option<io::Error> = None;
        for offset in 0..count {
            let idx = (start + offset) % count;
            let u = &self.upstreams[idx];
            let until = u.unhealthy_until_secs.load(Ordering::Relaxed);
            let is_unhealthy = until > now;

            if should_skip_unhealthy_upstream(is_unhealthy, has_healthy) {
                continue;
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(query_deadline_error(self.query_timeout));
            }

            let attempt = match with_query_deadline(remaining, u.resolve(dns_query)).await {
                Ok(result) => result,
                Err(_) => {
                    u.unhealthy_until_secs.store(
                        self.now_secs().saturating_add(UNHEALTHY_COOLDOWN_SECS),
                        Ordering::Relaxed,
                    );
                    if self.verbose {
                        eprintln!(
                            "[odoh] upstream {} exceeded the overall DNS query deadline",
                            u.label
                        );
                    }
                    return Err(query_deadline_error(self.query_timeout));
                }
            };

            match attempt {
                Ok(resp) => {
                    if until != 0 {
                        u.unhealthy_until_secs.store(0, Ordering::Relaxed);
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    u.unhealthy_until_secs.store(
                        self.now_secs().saturating_add(UNHEALTHY_COOLDOWN_SECS),
                        Ordering::Relaxed,
                    );
                    if self.verbose {
                        eprintln!("[odoh] upstream {} failed ({e}), failing over", u.label);
                    }
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::other("all ODoH upstreams failed")))
    }
}

impl UpstreamClient {
    fn new(
        u: &Upstream,
        cfg: &Config,
        connector: tokio_rustls::TlsConnector,
        static_config: Option<crate::odoh_profile::SelectedConfig>,
    ) -> Self {
        let label = format!(
            "https://{}:{}{} -> {}{}",
            u.proxy.host, u.proxy.port, u.proxy.path, u.target_host, u.target_path
        );

        let proxy_client = HttpsClient::new(
            u.proxy.host.clone(),
            u.proxy.port,
            u.proxy_ip,
            cfg.bootstrap.clone(),
            cfg.timeout,
            connector.clone(),
        );

        // Target config fetches only run once per `config_refresh` (default 1h), so don't hold idle TLS buffers.
        let target_client = HttpsClient::new(
            u.target_host.clone(),
            u.target_port,
            u.target_ip,
            cfg.bootstrap.clone(),
            cfg.timeout,
            connector,
        )
        .with_max_idle(0);

        let proxy_query_path = format!(
            "{}?targethost={}&targetpath={}",
            u.proxy.path,
            percent_encode(&u.target_host),
            percent_encode(&u.target_path),
        );

        Self {
            label,
            proxy_client,
            target_client,
            proxy_query_path,
            target_config_path: u.target_config_path.clone(),
            static_config,
            config_refresh: cfg.config_refresh,
            padding: cfg.padding,
            verbose: cfg.verbose,
            cached: RwLock::new(None),
            config_generation: AtomicU32::new(0),
            refresh_failure: Mutex::new(None),
            unhealthy_until_secs: AtomicU32::new(0),
        }
    }

    async fn resolve(&self, dns_query: &[u8]) -> io::Result<Vec<u8>> {
        let (config_contents, generation) = self.get_config(false, None).await?;
        match self.send_odoh_query(dns_query, &config_contents).await {
            Ok(resp) => Ok(resp),
            Err(QueryError::RefreshNeeded(msg)) if self.static_config.is_none() => {
                if self.verbose {
                    eprintln!("[odoh] {} {msg}; attempting config refresh", self.label);
                }
                let (refreshed, _) = self.get_config(true, Some(generation)).await?;
                self.send_odoh_query(dns_query, &refreshed)
                    .await
                    .map_err(|e| e.into_io())
            }
            Err(e) => Err(e.into_io()),
        }
    }

    async fn send_odoh_query(
        &self,
        dns_query: &[u8],
        selected_config: &crate::odoh_profile::SelectedConfig,
    ) -> Result<Vec<u8>, QueryError> {
        let config_contents = match selected_config.profile {
            crate::odoh_profile::CryptoProfile::X25519HkdfSha256Aes128Gcm => {
                parse_classical_config(&selected_config.contents).map_err(|e| {
                    QueryError::Fatal(format!("invalid selected classical ODoH config: {e}"))
                })?
            }
        };
        let pad_len = block_pad_len(dns_query.len(), self.padding);
        let query_plaintext = ObliviousDoHMessagePlaintext::new(dns_query, pad_len);
        let (query_enc, cli_secret) =
            encrypt_query(&query_plaintext, &config_contents, &mut rand::rng())
                .map_err(|e| QueryError::Fatal(format!("ODoH encrypt_query failed: {e}")))?;

        let query_bytes = compose(&query_enc)
            .map_err(|e| QueryError::Fatal(format!("ODoH compose query failed: {e}")))?;

        let resp = self
            .proxy_client
            .post(
                &self.proxy_query_path,
                ODOH_CONTENT_TYPE,
                ODOH_CONTENT_TYPE,
                &query_bytes,
            )
            .await
            .map_err(|e| QueryError::Fatal(format!("ODoH proxy request failed: {e}")))?;

        if resp.status == 401 {
            return Err(QueryError::RefreshNeeded(
                "proxy/target returned HTTP 401 (stale key?)".to_string(),
            ));
        }
        if resp.status != 200 {
            return Err(QueryError::Fatal(format!(
                "ODoH proxy returned HTTP {}",
                resp.status
            )));
        }

        let mut slice = resp.body.as_slice();
        let resp_enc: ObliviousDoHMessage = parse(&mut slice)
            .map_err(|e| QueryError::Fatal(format!("ODoH parse response failed: {e}")))?;
        if !slice.is_empty() {
            return Err(QueryError::Fatal(
                "ODoH response contains trailing bytes".to_string(),
            ));
        }

        let resp_dec = decrypt_response(&query_plaintext, &resp_enc, cli_secret)
            .map_err(|e| QueryError::RefreshNeeded(format!("ODoH decrypt_response failed: {e}")))?;

        let dns_response = resp_dec.into_msg().to_vec();
        validate_dns_response(dns_query, &dns_response)
            .map_err(|e| QueryError::Fatal(format!("invalid decrypted DNS response: {e}")))?;
        Ok(dns_response)
    }

    async fn get_config(
        &self,
        force_refresh: bool,
        observed_generation: Option<u32>,
    ) -> io::Result<(crate::odoh_profile::SelectedConfig, u32)> {
        if let Some(static_cfg) = &self.static_config {
            return Ok((static_cfg.clone(), 0));
        }

        {
            let guard = self.cached.read().await;
            if let Some(entry) = guard.as_ref() {
                if !force_refresh && entry.fetched_at.elapsed() < self.config_refresh {
                    return Ok((entry.contents.clone(), entry.generation));
                }
            }
        }

        // Serialize refreshes. Only failed fetches trigger backoff: a successful warmup
        // must never suppress an immediate forced refresh after a 401/key rotation.
        let mut guard = self.cached.write().await;
        if let Some(entry) = guard.as_ref() {
            if !force_refresh && entry.fetched_at.elapsed() < self.config_refresh {
                return Ok((entry.contents.clone(), entry.generation));
            }
            // If another request refreshed after this query used its key, reuse
            // that generation instead of serially fetching the same key again.
            if refresh_was_completed_by_another_request(observed_generation, entry.generation) {
                return Ok((entry.contents.clone(), entry.generation));
            }
        }

        let mut last_failure = self.refresh_failure.lock().await;
        if last_failure
            .as_ref()
            .is_some_and(|at| at.elapsed() < MIN_REFRESH_BACKOFF)
        {
            if let Some(entry) = guard.as_ref() {
                if entry.fetched_at.elapsed() <= stale_config_limit(self.config_refresh) {
                    return Ok((entry.contents.clone(), entry.generation));
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "ODoH config refresh is in backoff and no usable cached config is available",
            ));
        }

        // Record failures only after the fetch completes. If the enclosing DNS
        // deadline cancels this future, dropping the lock leaves backoff untouched.
        match self.fetch_remote_config().await {
            Ok(contents) => {
                record_refresh_result(&mut last_failure, true);
                let generation = self
                    .config_generation
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                *guard = Some(CachedConfig {
                    contents: contents.clone(),
                    fetched_at: Instant::now(),
                    generation,
                });
                if self.verbose {
                    eprintln!("[odoh] {} fetched fresh ObliviousDoHConfigs", self.label);
                }
                Ok((contents, generation))
            }
            Err(e) => {
                record_refresh_result(&mut last_failure, false);
                if let Some(entry) = guard.as_ref() {
                    if entry.fetched_at.elapsed() <= stale_config_limit(self.config_refresh) {
                        if self.verbose {
                            eprintln!(
                                "[odoh] {} config refresh failed ({e}), retaining last known config",
                                self.label
                            );
                        }
                        return Ok((entry.contents.clone(), entry.generation));
                    }
                }
                Err(e)
            }
        }
    }

    async fn fetch_remote_config(&self) -> io::Result<crate::odoh_profile::SelectedConfig> {
        let resp = self
            .target_client
            .get(&self.target_config_path, "application/octet-stream")
            .await
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to fetch {}: {e}", self.target_config_path),
                )
            })?;

        if resp.status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} returned HTTP {}", self.target_config_path, resp.status),
            ));
        }

        parse_odoh_config(&resp.body)
    }
}

fn validate_dns_query(query: &[u8]) -> io::Result<()> {
    if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&query.len()) {
        return Err(invalid_dns("DNS query length is invalid"));
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0x8000 != 0 {
        return Err(invalid_dns("DNS query has the response bit set"));
    }
    parse_dns_questions(query).map(|_| ())
}

fn validate_dns_response(query: &[u8], response: &[u8]) -> io::Result<()> {
    if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&response.len()) {
        return Err(invalid_dns("DNS response length is invalid"));
    }
    if response[..2] != query[..2] {
        return Err(invalid_dns("DNS transaction ID does not match the query"));
    }
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if response_flags & 0x8000 == 0 || (response_flags & 0x7800) != (query_flags & 0x7800) {
        return Err(invalid_dns("DNS response QR/opcode flags are invalid"));
    }
    let query_questions = parse_dns_questions(query)?;
    let response_questions = parse_dns_questions(response)?;
    if query_questions != response_questions {
        return Err(invalid_dns(
            "DNS response question section does not match the query",
        ));
    }
    Ok(())
}

fn invalid_dns(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Decode and normalize the DNS question section, including RFC 1035 compression pointers.
/// The returned name labels are ASCII-case-folded because DNS names are case-insensitive.
type DnsQuestion = (Vec<Vec<u8>>, u16, u16);

fn parse_dns_questions(packet: &[u8]) -> io::Result<Vec<DnsQuestion>> {
    if packet.len() < 12 {
        return Err(invalid_dns("DNS message is shorter than its header"));
    }
    let count = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    // A question needs at least a root label plus QTYPE/QCLASS (5 bytes).
    // Bound allocation by bytes actually present, not the untrusted QDCOUNT.
    let max_questions = packet.len().saturating_sub(12) / 5;
    let mut questions = Vec::with_capacity(count.min(max_questions));
    let mut offset = 12usize;
    for _ in 0..count {
        let (labels, consumed) = decode_dns_name(packet, offset)?;
        offset = consumed;
        let end = offset
            .checked_add(4)
            .ok_or_else(|| invalid_dns("DNS question offset overflow"))?;
        if end > packet.len() {
            return Err(invalid_dns("truncated DNS question type/class"));
        }
        let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        questions.push((labels, qtype, qclass));
        offset = end;
    }
    Ok(questions)
}

fn decode_dns_name(packet: &[u8], start: usize) -> io::Result<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut position = start;
    let mut consumed = None;
    let mut expanded_len = 1usize;
    let mut jumps = 0usize;
    loop {
        let length = *packet
            .get(position)
            .ok_or_else(|| invalid_dns("truncated DNS name"))?;
        if length & 0xc0 == 0xc0 {
            let second = *packet
                .get(position + 1)
                .ok_or_else(|| invalid_dns("truncated DNS compression pointer"))?;
            let pointer = (((length & 0x3f) as usize) << 8) | second as usize;
            if pointer >= position || pointer >= packet.len() {
                return Err(invalid_dns("invalid DNS compression pointer"));
            }
            consumed.get_or_insert(position + 2);
            jumps += 1;
            if jumps > 128 {
                return Err(invalid_dns("DNS compression pointer chain is too long"));
            }
            position = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(invalid_dns("reserved DNS label type"));
        }
        position += 1;
        if length == 0 {
            let end = consumed.unwrap_or(position);
            return Ok((labels, end));
        }
        let label_len = length as usize;
        expanded_len = expanded_len
            .checked_add(label_len + 1)
            .ok_or_else(|| invalid_dns("DNS name length overflow"))?;
        if expanded_len > 255 {
            return Err(invalid_dns("expanded DNS name exceeds 255 bytes"));
        }
        let end = position
            .checked_add(label_len)
            .ok_or_else(|| invalid_dns("DNS label offset overflow"))?;
        let label = packet
            .get(position..end)
            .ok_or_else(|| invalid_dns("truncated DNS label"))?;
        labels.push(label.iter().map(u8::to_ascii_lowercase).collect());
        position = end;
    }
}

async fn with_query_deadline<T>(
    deadline: Duration,
    future: impl Future<Output = io::Result<T>>,
) -> Result<io::Result<T>, tokio::time::error::Elapsed> {
    timeout(deadline, future).await
}

fn query_deadline_error(deadline: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "DNS query exceeded its overall {} ms deadline",
            deadline.as_millis()
        ),
    )
}

/// Skip an upstream in cooldown only while at least one other upstream is healthy.
/// If every upstream is cooling down, probe them in round-robin order for recovery.
fn should_skip_unhealthy_upstream(is_unhealthy: bool, has_healthy: bool) -> bool {
    has_healthy && is_unhealthy
}

fn refresh_was_completed_by_another_request(
    observed_generation: Option<u32>,
    current_generation: u32,
) -> bool {
    observed_generation.is_some_and(|observed| observed != current_generation)
}

fn record_refresh_result(last_failure: &mut Option<Instant>, succeeded: bool) {
    if succeeded {
        *last_failure = None;
    } else {
        *last_failure = Some(Instant::now());
    }
}

fn stale_config_limit(config_refresh: Duration) -> Duration {
    config_refresh.saturating_mul(2).min(MAX_STALE_CONFIG_AGE)
}

fn block_pad_len(dns_len: usize, block: usize) -> usize {
    if block == 0 {
        return 0;
    }
    // Account for the 4-byte ObliviousDoHMessagePlaintext framing (len_dns + len_pad).
    let total = dns_len.saturating_add(4);
    let rem = total % block;
    if rem == 0 {
        0
    } else {
        block - rem
    }
}

fn parse_odoh_config(bytes: &[u8]) -> io::Result<crate::odoh_profile::SelectedConfig> {
    crate::odoh_profile::select_config(bytes)
}

fn parse_classical_config(contents: &[u8]) -> io::Result<ObliviousDoHConfigContents> {
    let mut slice = contents;
    let config: ObliviousDoHConfigContents = parse(&mut slice).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RFC 9230 X25519 config contents: {e}"),
        )
    })?;
    if !slice.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RFC 9230 X25519 config contents contain trailing bytes",
        ));
    }
    Ok(config)
}

enum QueryError {
    RefreshNeeded(String),
    Fatal(String),
}

impl QueryError {
    fn into_io(self) -> io::Error {
        match self {
            QueryError::RefreshNeeded(msg) | QueryError::Fatal(msg) => io::Error::other(msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhealthy_upstream_is_skipped_when_an_alternative_is_healthy() {
        assert!(should_skip_unhealthy_upstream(true, true));
        assert!(!should_skip_unhealthy_upstream(false, true));
    }

    #[test]
    fn all_unhealthy_upstreams_are_probed_for_recovery() {
        assert!(!should_skip_unhealthy_upstream(true, false));
    }

    #[test]
    fn concurrent_key_refresh_reuses_newer_config_generation() {
        assert!(refresh_was_completed_by_another_request(Some(4), 5));
        assert!(!refresh_was_completed_by_another_request(Some(5), 5));
        assert!(!refresh_was_completed_by_another_request(None, 5));
    }

    #[test]
    fn successful_config_refresh_clears_failure_backoff() {
        let mut last_failure = Some(Instant::now());
        record_refresh_result(&mut last_failure, true);
        assert!(last_failure.is_none());
    }

    #[test]
    fn failed_config_refresh_starts_failure_backoff() {
        let mut last_failure = None;
        record_refresh_result(&mut last_failure, false);
        assert!(last_failure.is_some_and(|at| at.elapsed() < MIN_REFRESH_BACKOFF));
    }

    #[tokio::test]
    async fn overall_query_deadline_cancels_slow_upstream_work() {
        let started = Instant::now();
        let result = with_query_deadline(Duration::from_millis(10), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok::<(), io::Error>(())
        })
        .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn padding_aligns_complete_odoh_plaintext_to_block_size() {
        for dns_len in [0usize, 1, 12, 31, 124, 125, 512, 4096, 65535] {
            let padding = block_pad_len(dns_len, 128);
            assert_eq!((dns_len + 4 + padding) % 128, 0);
            assert!(padding < 128);
        }
    }

    #[test]
    fn zero_padding_disables_alignment() {
        assert_eq!(block_pad_len(12, 0), 0);
    }

    #[test]
    fn already_aligned_plaintext_needs_no_padding() {
        assert_eq!(block_pad_len(124, 128), 0);
    }

    #[test]
    fn stale_config_fallback_is_bounded() {
        assert_eq!(
            stale_config_limit(Duration::from_secs(3600)),
            Duration::from_secs(7200)
        );
        assert_eq!(
            stale_config_limit(Duration::from_secs(7 * 24 * 60 * 60)),
            MAX_STALE_CONFIG_AGE
        );
    }

    fn dns_query(name: &[u8]) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(name);
        query.extend_from_slice(&[0, 1, 0, 1]);
        query
    }

    fn dns_response_for(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] = 0x81;
        response[3] = 0x80;
        response
    }

    #[test]
    fn validates_decrypted_dns_response_identity_flags_and_question() {
        let question = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];
        let query = dns_query(&question);
        let mut response = dns_response_for(&query);
        assert!(validate_dns_query(&query).is_ok());
        assert!(validate_dns_response(&query, &response).is_ok());

        response[1] = 0x35;
        assert!(validate_dns_response(&query, &response).is_err());
        response[1] = 0x34;
        response[2] = 0x01;
        assert!(validate_dns_response(&query, &response).is_err());
        response = dns_response_for(&query);
        response[13] = b'E';
        assert!(validate_dns_response(&query, &response).is_ok());
        response[13] = b'y';
        assert!(validate_dns_response(&query, &response).is_err());
    }

    #[test]
    fn rejects_malformed_dns_query_and_question_sections() {
        let valid = dns_query(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        assert!(validate_dns_query(&valid).is_ok());

        let mut response_bit = valid.clone();
        response_bit[2] |= 0x80;
        assert!(validate_dns_query(&response_bit).is_err());

        let mut truncated = valid.clone();
        truncated.pop();
        assert!(validate_dns_query(&truncated).is_err());

        let mut bad_label = valid;
        bad_label[12] = 0x40;
        assert!(validate_dns_query(&bad_label).is_err());
    }

    #[test]
    fn response_question_must_match_query_type_and_class() {
        let query = dns_query(&[1, b'a', 0]);
        let mut response = dns_response_for(&query);
        response[query.len() - 4] = 0;
        response[query.len() - 3] = 28;
        assert!(validate_dns_response(&query, &response).is_err());
    }

    #[test]
    fn accepts_compressed_response_question_matching_query() {
        let first_name = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&first_name);
        query.extend_from_slice(&[0, 1, 0, 1]);
        query.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);

        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        assert!(validate_dns_query(&query).is_ok());
        assert!(validate_dns_response(&query, &response).is_ok());
    }
    #[test]
    fn dns_wire_message_size_limit_accepts_65535_and_rejects_65536() {
        let mut query = dns_query(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        query.resize(MAX_DNS_MESSAGE_BYTES, 0);
        assert_eq!(query.len(), 65535);
        assert!(validate_dns_query(&query).is_ok());

        let mut response = dns_response_for(&query);
        assert!(validate_dns_response(&query, &response).is_ok());

        query.push(0);
        assert_eq!(query.len(), 65536);
        assert_eq!(
            validate_dns_query(&query).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        response.push(0);
        assert_eq!(
            validate_dns_response(&dns_query(&[
                7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            ]), &response).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

}
