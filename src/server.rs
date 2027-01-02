use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::odoh::OdohClient;

const MAX_UDP_QUERY: usize = 4096;
const MAX_TCP_QUERY: usize = 65535;
const DNS_HEADER_LEN: usize = 12;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn run_udp_server(
    listen: SocketAddr,
    client: Arc<OdohClient>,
    permits: Arc<Semaphore>,
    verbose: bool,
) -> io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(listen).await?);
    eprintln!("[server] listening on udp://{listen}");

    let mut buf = vec![0u8; MAX_UDP_QUERY + 1];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        if !udp_query_length_allowed(len) {
            if verbose && len > MAX_UDP_QUERY {
                eprintln!("[udp] oversized DNS datagram from {peer} dropped");
            }
            continue;
        }
        let query = buf[..len].to_vec();

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            if verbose {
                eprintln!("[udp] max query concurrency reached, returning SERVFAIL to {peer}");
            }
            if let Some(sf) = build_servfail(&query) {
                let _ = socket.send_to(&sf, peer).await;
            }
            continue;
        };

        let sock = socket.clone();
        let cli = client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match cli.resolve(&query).await {
                Ok(resp) => {
                    if let Err(e) = sock.send_to(&resp, peer).await {
                        if verbose {
                            eprintln!("[udp] send_to {peer} failed: {e}");
                        }
                    }
                }
                Err(e) => {
                    if verbose {
                        eprintln!("[udp] query from {peer} failed: {e}");
                    }
                    if let Some(sf) = build_servfail(&query) {
                        let _ = sock.send_to(&sf, peer).await;
                    }
                }
            }
        });
    }
}

pub async fn run_tcp_server(
    listen: SocketAddr,
    client: Arc<OdohClient>,
    query_permits: Arc<Semaphore>,
    connection_permits: Arc<Semaphore>,
    verbose: bool,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    eprintln!("[server] listening on tcp://{listen}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);

        let Ok(connection_permit) = connection_permits.clone().try_acquire_owned() else {
            if verbose {
                eprintln!("[tcp] maximum TCP connections reached, dropping {peer}");
            }
            continue;
        };

        let cli = client.clone();
        let query_budget = query_permits.clone();
        tokio::spawn(async move {
            let _connection_permit = connection_permit;
            if let Err(e) = handle_tcp_conn(stream, cli, query_budget).await {
                if verbose {
                    eprintln!("[tcp] {peer}: {e}");
                }
            }
        });
    }
}

async fn handle_tcp_conn(
    mut stream: TcpStream,
    client: Arc<OdohClient>,
    query_permits: Arc<Semaphore>,
) -> io::Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()),
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if !tcp_query_length_allowed(msg_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TCP DNS message length",
            ));
        }

        let mut query = vec![0u8; msg_len];
        timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS read timeout"))??;

        // The connection budget is held for the socket lifetime; the query budget
        // is held only while resolving and writing one DNS response.
        let Ok(_query_permit) = query_permits.clone().try_acquire_owned() else {
            if let Some(sf) = build_servfail(&query) {
                write_tcp_response(&mut stream, &sf).await?;
            }
            continue;
        };

        let resp = match client.resolve(&query).await {
            Ok(r) => r,
            Err(_) => match build_servfail(&query) {
                Some(sf) => sf,
                None => return Ok(()),
            },
        };

        write_tcp_response(&mut stream, &resp).await?;
    }
}

async fn write_tcp_response(stream: &mut TcpStream, resp: &[u8]) -> io::Result<()> {
    if resp.len() > MAX_TCP_QUERY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response exceeds TCP limit",
        ));
    }
    timeout(TCP_WRITE_TIMEOUT, async {
        stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
        stream.write_all(resp).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS write timeout"))?
}


fn udp_query_length_allowed(len: usize) -> bool {
    (DNS_HEADER_LEN..=MAX_UDP_QUERY).contains(&len)
}

fn tcp_query_length_allowed(len: usize) -> bool {
    (DNS_HEADER_LEN..=MAX_TCP_QUERY).contains(&len)
}

fn build_servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let q_end = find_questions_end(query, qdcount).unwrap_or(DNS_HEADER_LEN);
    let actual_qdcount = if q_end > DNS_HEADER_LEN {
        [query[4], query[5]]
    } else {
        [0, 0]
    };

    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[0..2]);
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = 0x8000
        | (query_flags & 0x7800) // preserve opcode
        | (query_flags & 0x0100) // preserve RD
        | 0x0080 // RA
        | 0x0002 // SERVFAIL
        | (query_flags & 0x0010); // preserve CD
    resp.extend_from_slice(&response_flags.to_be_bytes());
    resp.extend_from_slice(&actual_qdcount);
    resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    if q_end > DNS_HEADER_LEN {
        resp.extend_from_slice(&query[DNS_HEADER_LEN..q_end]);
    }
    Some(resp)
}

fn find_questions_end(pkt: &[u8], qdcount: usize) -> Option<usize> {
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        loop {
            if pos >= pkt.len() {
                return None;
            }
            let len = pkt[pos];
            if len == 0 {
                pos += 1;
                break;
            }
            if len & 0xC0 == 0xC0 {
                if pos + 2 > pkt.len() {
                    return None;
                }
                let pointer = (((len & 0x3F) as usize) << 8) | pkt[pos + 1] as usize;
                if pointer >= pos || pointer >= pkt.len() {
                    return None;
                }
                pos += 2;
                break;
            }
            if len & 0xC0 != 0 || len > 63 {
                return None;
            }
            let next = pos.checked_add(1 + len as usize)?;
            if next > pkt.len() {
                return None;
            }
            pos = next;
        }
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4;
    }
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_with_question() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    #[test]
    fn servfail_preserves_question_and_id() {
        let q = query_with_question();
        let r = build_servfail(&q).unwrap();
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[3] & 0x0f, 2);
        assert_eq!(&r[4..6], &[0, 1]);
        assert_eq!(&r[12..], &q[12..]);
    }

    #[test]
    fn malformed_question_is_not_copied() {
        let mut q = query_with_question();
        q.truncate(15);
        let r = build_servfail(&q).unwrap();
        assert_eq!(&r[4..6], &[0, 0]);
        assert_eq!(r.len(), DNS_HEADER_LEN);
    }

    #[test]
    fn compression_pointer_question_may_reference_prior_question() {
        let mut q = vec![0; DNS_HEADER_LEN];
        q[4..6].copy_from_slice(&2u16.to_be_bytes());
        q.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        q.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(find_questions_end(&q, 2), Some(q.len()));
    }

    #[test]
    fn compression_pointer_self_reference_is_rejected() {
        let mut q = vec![0; DNS_HEADER_LEN];
        q[4..6].copy_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(find_questions_end(&q, 1), None);
    }

    #[test]
    fn servfail_preserves_opcode_rd_and_cd() {
        let mut q = query_with_question();
        q[2] = 0x09; // opcode 1 plus RD
        q[3] = 0x10; // CD
        let r = build_servfail(&q).unwrap();
        let flags = u16::from_be_bytes([r[2], r[3]]);
        assert_eq!(flags & 0x7800, 0x0800);
        assert_eq!(flags & 0x0100, 0x0100);
        assert_eq!(flags & 0x0010, 0x0010);
        assert_eq!(flags & 0x0080, 0x0080);
        assert_eq!(flags & 0x000f, 2);
    }
    #[test]
    fn udp_and_tcp_dns_message_limits_are_explicit() {
        assert!(udp_query_length_allowed(DNS_HEADER_LEN));
        assert!(udp_query_length_allowed(MAX_UDP_QUERY));
        assert!(!udp_query_length_allowed(DNS_HEADER_LEN - 1));
        assert!(!udp_query_length_allowed(MAX_UDP_QUERY + 1));

        assert!(tcp_query_length_allowed(DNS_HEADER_LEN));
        assert!(tcp_query_length_allowed(MAX_TCP_QUERY));
        assert!(!tcp_query_length_allowed(DNS_HEADER_LEN - 1));
        assert!(!tcp_query_length_allowed(MAX_TCP_QUERY + 1));
    }

    #[test]
    fn query_concurrency_budget_is_strictly_bounded() {
        let budget = Arc::new(Semaphore::new(16));
        let mut permits = Vec::new();
        for _ in 0..16 {
            permits.push(budget.clone().try_acquire_owned().unwrap());
        }
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(permits.pop());
        assert!(budget.clone().try_acquire_owned().is_ok());
    }

}
