use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::bootstrap::resolve_host;
use crate::tls::server_name;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 128 * 1024;
const MAX_IDLE_CONNS: usize = 2;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Minimal pure-Rust HTTPS/1.1 client with a keep-alive connection pool and
/// short-lived bootstrap DNS cache (avoids plain-DNS leaks and RTT on reconnects).
pub struct HttpsClient {
    host: String,
    port: u16,
    override_ip: Option<IpAddr>,
    bootstrap: Vec<SocketAddr>,
    req_timeout: Duration,
    connector: TlsConnector,
    max_idle: usize,
    idle: Mutex<Vec<TlsStream<TcpStream>>>,
    dns_cache: RwLock<Option<(SocketAddr, Instant)>>,
}

impl HttpsClient {
    pub fn new(
        host: String,
        port: u16,
        override_ip: Option<IpAddr>,
        bootstrap: Vec<SocketAddr>,
        req_timeout: Duration,
        connector: TlsConnector,
    ) -> Self {
        Self {
            host,
            port,
            override_ip,
            bootstrap,
            req_timeout,
            connector,
            max_idle: MAX_IDLE_CONNS,
            idle: Mutex::new(Vec::new()),
            dns_cache: RwLock::new(None),
        }
    }

    pub fn with_max_idle(mut self, max_idle: usize) -> Self {
        self.max_idle = max_idle.min(MAX_IDLE_CONNS);
        self
    }

    pub async fn get(&self, path: &str, accept: &str) -> io::Result<HttpResponse> {
        let req = self.format_request("GET", path, accept, None, None);
        self.send_with_retry(&req).await
    }

    pub async fn post(
        &self,
        path: &str,
        content_type: &str,
        accept: &str,
        body: &[u8],
    ) -> io::Result<HttpResponse> {
        let req = self.format_request("POST", path, accept, Some(content_type), Some(body));
        self.send_with_retry(&req).await
    }

    fn format_request(
        &self,
        method: &str,
        path: &str,
        accept: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Vec<u8> {
        let authority = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let host_header = if self.port == 443 {
            authority
        } else {
            format!("{authority}:{}", self.port)
        };

        let conn_hdr = if self.max_idle == 0 {
            "close"
        } else {
            "keep-alive"
        };
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Accept: {accept}\r\n\
             Connection: {conn_hdr}\r\n"
        );
        if let Some(ct) = content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");

        let mut out = head.into_bytes();
        if let Some(b) = body {
            out.extend_from_slice(b);
        }
        out
    }

    async fn send_with_retry(&self, req: &[u8]) -> io::Result<HttpResponse> {
        // First try a pooled keep-alive connection if one is available.
        let pooled = self.idle.lock().await.pop();
        if let Some(mut stream) = pooled {
            match timeout(self.req_timeout, exchange(&mut stream, req)).await {
                Ok(Ok((resp, keep_alive))) => {
                    if keep_alive {
                        self.return_conn(stream).await;
                    }
                    return Ok(resp);
                }
                _ => {
                    // Connection was stale or timed out; retry once on a fresh connection.
                }
            }
        }

        let mut stream = self.connect().await?;
        let (resp, keep_alive) = timeout(self.req_timeout, exchange(&mut stream, req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS request timeout"))??;

        if keep_alive {
            self.return_conn(stream).await;
        }
        Ok(resp)
    }

    async fn resolve_cached(&self) -> io::Result<SocketAddr> {
        if let Some(ip) = self.override_ip {
            return Ok(SocketAddr::new(ip, self.port));
        }
        {
            let guard = self.dns_cache.read().await;
            if let Some((addr, at)) = *guard {
                if at.elapsed() < DNS_CACHE_TTL {
                    return Ok(addr);
                }
            }
        }
        let addr = resolve_host(
            &self.host,
            self.port,
            self.override_ip,
            &self.bootstrap,
            self.req_timeout,
        )
        .await?;
        *self.dns_cache.write().await = Some((addr, Instant::now()));
        Ok(addr)
    }

    async fn connect(&self) -> io::Result<TlsStream<TcpStream>> {
        let addr = self.resolve_cached().await?;

        let tcp = match timeout(self.req_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))
            .and_then(|r| r)
        {
            Ok(s) => s,
            Err(e) => {
                // Invalidate cached IP in case the upstream rotated addresses.
                *self.dns_cache.write().await = None;
                return Err(e);
            }
        };
        let _ = tcp.set_nodelay(true);

        let sni = server_name(&self.host)?;
        timeout(self.req_timeout, self.connector.connect(sni, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
    }

    async fn return_conn(&self, stream: TlsStream<TcpStream>) {
        if self.max_idle == 0 {
            return;
        }
        let mut pool = self.idle.lock().await;
        if pool.len() < self.max_idle {
            pool.push(stream);
        }
    }
}

async fn exchange<S>(
    stream: &mut S,
    req: &[u8],
) -> io::Result<(HttpResponse, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(req).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(idx) = find_bounded_header_end(&buf)? {
            break idx;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP headers"))?;

    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = parse_status_code(status_line)?;
    let is_http10 = status_line.starts_with("HTTP/1.0");

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut invalid_framing = false;
    let mut conn_close = is_http10;
    let mut conn_keep_alive = false;

    for line in lines {
        let (name, val) = line.split_once(':').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP header field")
        })?;
        let name = name.trim();
        let val = val.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP header field",
            ));
        }

        if name.eq_ignore_ascii_case("content-length") {
            match val.parse::<usize>() {
                Ok(len) if content_length.is_none() || content_length == Some(len) => {
                    content_length = Some(len);
                }
                _ => invalid_framing = true,
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.eq_ignore_ascii_case("chunked") && !chunked {
                chunked = true;
            } else {
                invalid_framing = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for token in val.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    conn_close = true;
                }
                if token.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }

    if invalid_framing || (chunked && content_length.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ambiguous or invalid HTTP message framing",
        ));
    }

    let mut body_buf = buf.split_off(header_end + 4);
    let mut keep_alive = !conn_close && (conn_keep_alive || !is_http10);

    let body = if chunked {
        let (body, reusable) = read_chunked_body(stream, &mut body_buf).await?;
        keep_alive &= reusable;
        body
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeds maximum size",
            ));
        }
        while body_buf.len() < len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP response body",
                ));
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        if body_buf.len() > len {
            // Extra bytes cannot belong to this response and must not enter the pool.
            keep_alive = false;
        }
        body_buf.truncate(len);
        body_buf
    } else {
        // Read until EOF (not reusable).
        keep_alive = false;
        loop {
            if body_buf.len() >= MAX_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response body exceeds maximum size",
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf
    };

    Ok((HttpResponse { status, body }, keep_alive))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    stream: &mut R,
    pending: &mut Vec<u8>,
) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();

    loop {
        let size_line = read_crlf_line(stream, pending, MAX_HEADER_BYTES).await?;
        let chunk_size = parse_chunk_size(&size_line)?;

        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
                let trailer = read_crlf_line(stream, pending, remaining).await?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP trailers too large",
                    ));
                }
                if trailer.is_empty() {
                    // This client never pipelines requests. Extra bytes make the
                    // connection non-reusable, so they are discarded on drop.
                    return Ok((out, pending.is_empty()));
                }
                if !valid_trailer_line(&trailer) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed HTTP trailer field",
                    ));
                }
            }
        }

        if out
            .len()
            .checked_add(chunk_size)
            .filter(|n| *n <= MAX_BODY_BYTES)
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked HTTP response exceeds maximum body size",
            ));
        }
        let required = chunk_size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        read_pending_bytes(stream, pending, required).await?;
        if &pending[chunk_size..required] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        out.extend_from_slice(&pending[..chunk_size]);
        pending.drain(..required);
    }
}

async fn read_crlf_line<R: AsyncRead + Unpin>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<Vec<u8>> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_crlf(pending) {
            if pos > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP line exceeds maximum size",
                ));
            }
            let line = pending[..pos].to_vec();
            pending.drain(..pos + 2);
            return Ok(line);
        }
        if pending.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP line exceeds maximum size",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunked HTTP response",
            ));
        }
        pending.extend_from_slice(&tmp[..n]);
    }
}

async fn read_pending_bytes<R: AsyncRead + Unpin>(
    stream: &mut R,
    pending: &mut Vec<u8>,
    required: usize,
) -> io::Result<()> {
    let mut tmp = [0u8; 2048];
    while pending.len() < required {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk payload",
            ));
        }
        pending.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

fn parse_chunk_size(line: &[u8]) -> io::Result<usize> {
    let line = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size line"))?;
    let size_text = line.split(';').next().unwrap_or("").trim();
    if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid chunk size",
        ));
    }
    usize::from_str_radix(size_text, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))
}

fn valid_trailer_line(line: &[u8]) -> bool {
    line.is_ascii() && line.contains(&b':') && !line.starts_with(b":")
}

fn find_bounded_header_end(buf: &[u8]) -> io::Result<Option<usize>> {
    if let Some(end) = find_header_end(buf) {
        if end > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers too large",
            ));
        }
        return Ok(Some(end));
    }
    if buf.len() > MAX_HEADER_BYTES + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response headers too large",
        ));
    }
    Ok(None)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_status_code(status_line: &str) -> io::Result<u16> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing HTTP version in status line",
        )
    })?;
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported HTTP version in status line",
        ));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    let code = code_str
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    if !(100..=599).contains(&code) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP status code outside valid range",
        ));
    }
    Ok(code)
}

/// Percent-encodes a URL query parameter value (RFC 3986 unreserved characters kept raw).
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(hex_upper(b >> 4));
                out.push(hex_upper(b & 0x0F));
            }
        }
    }
    out
}

fn hex_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunk_size_with_extension() {
        assert_eq!(parse_chunk_size(b"1a;ext=value").unwrap(), 26);
    }

    #[test]
    fn rejects_invalid_chunk_sizes() {
        assert!(parse_chunk_size(b"").is_err());
        assert!(parse_chunk_size(b"xyz").is_err());
        assert!(parse_chunk_size(b"-1").is_err());
    }

    #[test]
    fn validates_trailer_fields() {
        assert!(valid_trailer_line(b"X-Test: value"));
        assert!(!valid_trailer_line(b""));
        assert!(!valid_trailer_line(b"malformed"));
        assert!(!valid_trailer_line(b": invalid"));
    }

    #[test]
    fn bounded_header_search_rejects_headers_over_limit_even_when_terminator_arrives_in_same_read()
    {
        let mut oversized = vec![b'a'; MAX_HEADER_BYTES + 1];
        oversized.extend_from_slice(b"\r\n\r\n");
        assert!(find_bounded_header_end(&oversized).is_err());
        assert!(find_bounded_header_end(&vec![b'a'; MAX_HEADER_BYTES + 4]).is_err());

        let mut split_delimiter = vec![b'a'; MAX_HEADER_BYTES];
        split_delimiter.extend_from_slice(b"\r\n\r");
        assert_eq!(find_bounded_header_end(&split_delimiter).unwrap(), None);
        split_delimiter.push(b'\n');
        assert_eq!(
            find_bounded_header_end(&split_delimiter).unwrap(),
            Some(MAX_HEADER_BYTES)
        );

        assert_eq!(
            find_bounded_header_end(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(),
            Some(15)
        );
    }

    #[test]
    fn crlf_search_handles_split_delimiters() {
        assert_eq!(find_crlf(b"line\r\nrest"), Some(4));
        assert_eq!(find_crlf(b"line\r"), None);
    }

    #[tokio::test]
    async fn chunked_parser_consumes_split_trailers() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let writer_task = tokio::spawn(async move {
            writer.write_all(b"4\r").await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(b"\nWiki\r\n0\r\nX-Test:").await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(b" value\r\n\r\n").await.unwrap();
        });

        let (body, reusable) = read_chunked_body(&mut reader, &mut Vec::new())
            .await
            .unwrap();
        writer_task.await.unwrap();
        assert_eq!(body, b"Wiki");
        assert!(reusable);
    }

    #[tokio::test]
    async fn chunked_parser_marks_extra_bytes_non_reusable() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"0\r\n\r\nextra").await.unwrap();
        let (body, reusable) = read_chunked_body(&mut reader, &mut Vec::new())
            .await
            .unwrap();
        assert!(body.is_empty());
        assert!(!reusable);
    }

    #[tokio::test]
    async fn chunked_parser_rejects_oversized_chunks_before_reading_payload() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let size_line = format!("{:x}\r\n", MAX_BODY_BYTES + 1);
        writer.write_all(size_line.as_bytes()).await.unwrap();
        let err = read_chunked_body(&mut reader, &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn chunked_parser_rejects_malformed_trailers() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"0\r\nmalformed\r\n\r\n").await.unwrap();
        let err = read_chunked_body(&mut reader, &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn chunked_parser_rejects_bad_payload_delimiter() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"1\r\nx!!0\r\n\r\n").await.unwrap();
        let err = read_chunked_body(&mut reader, &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_unsupported_http_versions_and_status_codes() {
        assert!(parse_status_code("HTTP/2 200").is_err());
        assert!(parse_status_code("HTTP/1.1 99").is_err());
        assert!(parse_status_code("HTTP/1.1 600").is_err());
        assert_eq!(parse_status_code("HTTP/1.1 200 OK").unwrap(), 200);
    }
    async fn exchange_with_response(response: Vec<u8>) -> io::Result<(HttpResponse, bool)> {
        let (mut client, mut peer) = tokio::io::duplex(MAX_BODY_BYTES + MAX_HEADER_BYTES + 64);
        let writer = tokio::spawn(async move {
            peer.write_all(&response).await?;
            io::Result::Ok(())
        });
        let result = exchange(&mut client, b"GET / HTTP/1.1\r\nHost: example\r\n\r\n").await;
        writer.await.expect("response writer task panicked")?;
        result
    }

    #[tokio::test]
    async fn exchange_accepts_exact_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nWiki".to_vec();
        let (parsed, reusable) = exchange_with_response(response).await.unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"Wiki");
        assert!(reusable);
    }

    #[tokio::test]
    async fn exchange_rejects_connection_reset_before_headers() {
        let (mut client, peer) = tokio::io::duplex(64);
        drop(peer);
        let error = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn exchange_rejects_truncated_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nWiki".to_vec();
        let error = exchange_with_response(response).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn exchange_rejects_malformed_status_and_ambiguous_framing() {
        let malformed = b"HTTP/1.1 nope\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert_eq!(
            exchange_with_response(malformed).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let ambiguous = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na".to_vec();
        assert_eq!(
            exchange_with_response(ambiguous).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn exchange_rejects_oversized_content_length_before_body_allocation() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        )
        .into_bytes();
        assert_eq!(
            exchange_with_response(response).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn exchange_rejects_chunked_body_over_limit() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            MAX_BODY_BYTES + 1
        )
        .into_bytes();
        assert_eq!(
            exchange_with_response(response).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn idle_pool_limit_cannot_exceed_the_global_bound() {
        assert_eq!(MAX_IDLE_CONNS, 2);
        assert_eq!(0usize.min(MAX_IDLE_CONNS), 0);
        assert_eq!(1usize.min(MAX_IDLE_CONNS), 1);
        assert_eq!(usize::MAX.min(MAX_IDLE_CONNS), MAX_IDLE_CONNS);
    }

}
