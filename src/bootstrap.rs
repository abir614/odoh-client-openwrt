use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

const BOOTSTRAP_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Resolves `host` to an `IpAddr` using (in order):
/// 1. Static override (`override_ip`)
/// 2. IP literal parse
/// 3. Configured bootstrap UDP DNS servers (A then AAAA)
///
/// If no bootstrap server is configured, hostname resolution fails closed rather than
/// falling back to the system resolver and potentially leaking DNS or creating a loop.
pub async fn resolve_host(
    host: &str,
    port: u16,
    override_ip: Option<IpAddr>,
    bootstrap: &[SocketAddr],
    req_timeout: Duration,
) -> io::Result<SocketAddr> {
    if let Some(ip) = override_ip {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    if !bootstrap.is_empty() {
        let per_query_timeout = req_timeout.min(BOOTSTRAP_QUERY_TIMEOUT);
        let mut last_err = None;
        for &server in bootstrap {
            // Prefer IPv4 A record, fall back to AAAA.
            for qtype in [1u16, 28u16] {
                match query_udp_dns(server, host, qtype, per_query_timeout).await {
                    Ok(Some(ip)) => return Ok(SocketAddr::new(ip, port)),
                    Ok(None) => continue,
                    Err(e) => {
                        let skip_aaaa = matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::NetworkUnreachable
                                | io::ErrorKind::HostUnreachable
                                | io::ErrorKind::ConnectionRefused
                        );
                        last_err = Some(e);
                        // Don't double-wait on AAAA if this server is unreachable or timed out.
                        if skip_aaaa {
                            break;
                        }
                    }
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("bootstrap DNS returned no A/AAAA records for {host}"),
            )
        }));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("no bootstrap DNS servers configured; refusing system DNS fallback for {host}"),
    ))
}

async fn query_udp_dns(
    server: SocketAddr,
    host: &str,
    qtype: u16,
    req_timeout: Duration,
) -> io::Result<Option<IpAddr>> {
    let txid: u16 = rand::random();
    let pkt = build_dns_query(txid, host, qtype)?;

    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };

    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(server).await?;
    sock.send(&pkt).await?;

    let mut buf = [0u8; 1500];
    let n = timeout(req_timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bootstrap DNS timeout"))??;

    parse_dns_answer(&buf[..n], txid, qtype, host)
}

fn build_dns_query(txid: u16, host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Recursion Desired (RD=1)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid DNS label in '{host}'"),
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN class
    Ok(pkt)
}

fn parse_dns_answer(
    pkt: &[u8],
    expected_txid: u16,
    want_qtype: u16,
    expected_host: &str,
) -> io::Result<Option<IpAddr>> {
    if pkt.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS packet",
        ));
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched DNS transaction ID",
        ));
    }

    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bootstrap DNS packet is not a standard response",
        ));
    }
    if flags & 0x0200 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated bootstrap DNS response",
        ));
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 || ancount > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected bootstrap DNS section counts",
        ));
    }

    let (question_name, mut pos) = decode_dns_name(pkt, 12)?;
    if !question_name.eq_ignore_ascii_case(expected_host.trim_end_matches('.')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bootstrap DNS question name mismatch",
        ));
    }
    if pos + 4 > pkt.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS question",
        ));
    }
    let question_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let question_class = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    if question_type != want_qtype || question_class != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bootstrap DNS question type/class mismatch",
        ));
    }
    pos += 4;

    if flags & 0x000f != 0 {
        return Ok(None);
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer header",
            ));
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;

        if pos
            .checked_add(rdlen)
            .filter(|end| *end <= pkt.len())
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS rdata",
            ));
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rclass == 1 && rtype == want_qtype {
            if want_qtype == 1 && rdata.len() == 4 {
                return Ok(Some(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ))));
            }
            if want_qtype == 28 && rdata.len() == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                return Ok(Some(IpAddr::V6(Ipv6Addr::from(octets))));
            }
        }
    }

    Ok(None)
}

fn decode_dns_name(pkt: &[u8], start: usize) -> io::Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut consumed = None;
    let mut jumps = 0usize;
    let mut wire_len = 1usize;

    loop {
        if pos >= pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS name",
            ));
        }
        let len = pkt[pos];
        if len == 0 {
            let end = consumed.unwrap_or(pos + 1);
            return Ok((labels.join("."), end));
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DNS compression pointer",
                ));
            }
            let target = (((len & 0x3f) as usize) << 8) | pkt[pos + 1] as usize;
            if target >= pos || target >= pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS compression pointer is not a valid backward reference",
                ));
            }
            if consumed.is_none() {
                consumed = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS name compression loop",
                ));
            }
            pos = target;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS label length",
            ));
        }
        pos += 1;
        let end = pos
            .checked_add(len as usize)
            .filter(|end| *end <= pkt.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated DNS label"))?;
        wire_len = wire_len.saturating_add(len as usize + 1);
        if wire_len > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS name exceeds maximum wire length",
            ));
        }
        let label = &pkt[pos..end];
        if !label.is_ascii() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-ASCII bootstrap DNS label",
            ));
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos = end;
    }
}

fn skip_dns_name(pkt: &[u8], pos: usize) -> io::Result<usize> {
    decode_dns_name(pkt, pos).map(|(_, end)| end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(host: &str, qtype: u16) -> Vec<u8> {
        let query = build_dns_query(0x1234, host, qtype).unwrap();
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        pkt.extend_from_slice(&query[12..]);
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        if qtype == 1 {
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&[1, 2, 3, 4]);
        } else {
            pkt.extend_from_slice(&16u16.to_be_bytes());
            pkt.extend_from_slice(&[0; 16]);
        }
        pkt
    }

    #[test]
    fn accepts_matching_bootstrap_dns_answer() {
        let pkt = response("example.com", 1);
        assert_eq!(
            parse_dns_answer(&pkt, 0x1234, 1, "example.com").unwrap(),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
    }

    #[test]
    fn rejects_question_name_mismatch() {
        let pkt = response("example.com", 1);
        assert!(parse_dns_answer(&pkt, 0x1234, 1, "other.example").is_err());
    }

    #[test]
    fn rejects_wrong_transaction_id_and_truncated_flag() {
        let pkt = response("example.com", 1);
        assert!(parse_dns_answer(&pkt, 0x9999, 1, "example.com").is_err());
        let mut truncated = pkt;
        truncated[2] |= 0x02;
        assert!(parse_dns_answer(&truncated, 0x1234, 1, "example.com").is_err());
    }

    #[test]
    fn rejects_compression_pointer_outside_packet() {
        assert!(decode_dns_name(&[0xc0, 0xff], 0).is_err());
    }
}
