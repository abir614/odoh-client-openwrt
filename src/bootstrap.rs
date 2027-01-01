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
/// 4. System resolver (`tokio::net::lookup_host`)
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

    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("system DNS returned no addresses for {host}"),
        )
    })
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

    parse_dns_answer(&buf[..n], txid, qtype)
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

fn parse_dns_answer(pkt: &[u8], expected_txid: u16, want_qtype: u16) -> io::Result<Option<IpAddr>> {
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
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Ok(None);
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
        pos += 4; // QTYPE + QCLASS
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

        if pos + rdlen > pkt.len() {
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

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> io::Result<usize> {
    let mut jumps = 0u8;
    loop {
        if pos >= pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS name",
            ));
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer ends the name at this 2-byte field.
            if pos + 2 > pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DNS compression pointer",
                ));
            }
            jumps += 1;
            if jumps > 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS name compression loop",
                ));
            }
            return Ok(pos + 2);
        }
        pos += 1 + len as usize;
    }
}
