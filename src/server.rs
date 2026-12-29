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

/// Runs the local UDP DNS listener until the task is aborted or an unrecoverable error occurs.
pub async fn run_udp_server(
    listen: SocketAddr,
    client: Arc<OdohClient>,
    permits: Arc<Semaphore>,
    verbose: bool,
) -> io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(listen).await?);
    eprintln!("[server] listening on udp://{listen}");

    let mut buf = vec![0u8; MAX_UDP_QUERY];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        if len < DNS_HEADER_LEN {
            continue;
        }
        let query = buf[..len].to_vec();

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            if verbose {
                eprintln!("[udp] max concurrency reached, returning SERVFAIL to {peer}");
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

/// Runs the local TCP DNS listener until the task is aborted or an unrecoverable error occurs.
pub async fn run_tcp_server(
    listen: SocketAddr,
    client: Arc<OdohClient>,
    permits: Arc<Semaphore>,
    verbose: bool,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    eprintln!("[server] listening on tcp://{listen}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            if verbose {
                eprintln!("[tcp] max concurrency reached, dropping {peer}");
            }
            continue;
        };

        let cli = client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_tcp_conn(stream, cli).await {
                if verbose {
                    eprintln!("[tcp] {peer}: {e}");
                }
            }
        });
    }
}

async fn handle_tcp_conn(mut stream: TcpStream, client: Arc<OdohClient>) -> io::Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()), // close idle TCP connection and release permit
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < DNS_HEADER_LEN || msg_len > MAX_TCP_QUERY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TCP DNS message length",
            ));
        }

        let mut query = vec![0u8; msg_len];
        timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS read timeout"))??;

        let resp = match client.resolve(&query).await {
            Ok(r) => r,
            Err(_) => match build_servfail(&query) {
                Some(sf) => sf,
                None => return Ok(()),
            },
        };

        if resp.len() > MAX_TCP_QUERY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS response exceeds TCP limit",
            ));
        }

        let resp_len = (resp.len() as u16).to_be_bytes();
        stream.write_all(&resp_len).await?;
        stream.write_all(&resp).await?;
        stream.flush().await?;
    }
}

/// Constructs a minimal DNS SERVFAIL response preserving the query ID and question section only
/// (without copying trailing additional/EDNS0 records while ARCOUNT is zeroed).
fn build_servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let q_end = find_questions_end(query, qdcount).unwrap_or(DNS_HEADER_LEN);
    let actual_qdcount = if q_end > DNS_HEADER_LEN {
        query[4..6].to_vec()
    } else {
        vec![0, 0]
    };

    let mut resp = Vec::with_capacity(q_end);
    // Copy transaction ID
    resp.extend_from_slice(&query[0..2]);
    // QR=1 (response), copy RD bit from query, set RA=1 and RCODE=2 (SERVFAIL)
    let rd = query[2] & 0x01;
    resp.push(0x80 | rd);
    resp.push(0x82);
    // Preserve QDCOUNT only if we successfully parsed the question section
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
                pos += 2;
                break;
            }
            pos += 1 + len as usize;
        }
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4; // QTYPE + QCLASS
    }
    Some(pos)
}
