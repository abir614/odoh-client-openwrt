#![forbid(unsafe_code)]

mod bootstrap;
mod config;
mod http;
mod odoh;
mod odoh_profile;
#[cfg(all(test, feature = "pq-xwing-prototype"))]
mod pq_odoh;
#[cfg(all(test, feature = "pq-xwing-prototype"))]
mod pq_xwing;
mod server;
mod tls;
mod update;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tokio::sync::{watch, Semaphore};

use crate::config::Config;
use crate::odoh::OdohClient;
use crate::server::{run_tcp_server, run_udp_server};

const MAX_TCP_CONNECTIONS: usize = 16;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("update") {
        if args.next().is_some() {
            eprintln!("usage: odoh-client update");
            return ExitCode::FAILURE;
        }
        return ExitCode::from(update::run() as u8);
    }

    let cfg = match Config::from_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let client = match OdohClient::new(&cfg) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "[odoh-client] listeners={} upstreams={} (round-robin load balancing)",
        cfg.listen
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        cfg.upstreams.len()
    );
    for (i, u) in cfg.upstreams.iter().enumerate() {
        eprintln!(
            "[odoh-client]   #{} proxy=https://{}:{}{} -> target={}{}",
            i + 1,
            u.proxy.host,
            u.proxy.port,
            u.proxy.path,
            u.target_host,
            u.target_path
        );
    }

    // One shared budget bounds in-flight DNS work across UDP and TCP.
    let query_permits = Arc::new(Semaphore::new(cfg.max_concurrency));
    // Idle TCP clients must not consume the DNS-query budget.
    let connection_permits = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let verbose = cfg.verbose;

    // Warm up upstream configs once before opening listeners.
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(async {
            // Warmup is best-effort: never let sequential target-config discovery
            // delay opening the local DNS listeners beyond the query budget.
            match tokio::time::timeout(cfg.query_timeout, client.warmup()).await {
                Ok(()) => {}
                Err(_) => eprintln!(
                    "[odoh-client] upstream warmup exceeded {} ms; starting listeners and retrying config discovery on demand",
                    cfg.query_timeout.as_millis()
                ),
            }
        }),
        Err(e) => eprintln!("[odoh-client] warning: warmup runtime unavailable: {e}"),
    }

    let mut handles: Vec<thread::JoinHandle<std::io::Result<()>>> =
        Vec::with_capacity(cfg.listen.len());
    for (idx, addr) in cfg.listen.iter().copied().enumerate() {
        let cli = client.clone();
        let query_budget = query_permits.clone();
        let connection_budget = connection_permits.clone();
        let rx = shutdown_rx.clone();
        let handle = match thread::Builder::new()
            .name(format!("listener-{idx}"))
            .spawn(move || {
                run_listener_thread(addr, cli, query_budget, connection_budget, rx, verbose)
            }) {
            Ok(handle) => handle,
            Err(e) => {
                eprintln!("[odoh-client] failed to spawn listener thread: {e}");
                let _ = shutdown_tx.send(true);
                for handle in handles {
                    let _ = handle.join();
                }
                return ExitCode::FAILURE;
            }
        };
        handles.push(handle);
    }

    let mut had_err = false;
    let received_signal = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => match rt.block_on(wait_for_signal_or_listener_exit(&handles)) {
            Ok(received_signal) => received_signal,
            Err(e) => {
                eprintln!("[odoh-client] failed to monitor shutdown signals: {e}");
                had_err = true;
                false
            }
        },
        Err(e) => {
            eprintln!("[odoh-client] failed to create signal runtime: {e}");
            had_err = true;
            false
        }
    };
    if received_signal {
        eprintln!("[odoh-client] received shutdown signal, exiting");
    } else {
        eprintln!("[odoh-client] listener exited unexpectedly; shutting down");
        had_err = true;
    }
    let _ = shutdown_tx.send(true);
    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                eprintln!("error: {e}");
                had_err = true;
            }
            Err(_) => {
                eprintln!("error: listener thread panicked");
                had_err = true;
            }
        }
    }

    if had_err {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn run_listener_thread(
    listen: SocketAddr,
    client: Arc<OdohClient>,
    query_permits: Arc<Semaphore>,
    connection_permits: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
    verbose: bool,
) -> std::io::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        tokio::select! {
            res = run_udp_server(listen, client.clone(), query_permits.clone(), verbose) => res,
            res = run_tcp_server(
                listen,
                client,
                query_permits,
                connection_permits,
                verbose,
            ) => res,
            _ = wait_shutdown(shutdown_rx) => Ok(()),
        }
    })
}

#[cfg(unix)]
async fn wait_for_signal_or_listener_exit(
    handles: &[thread::JoinHandle<std::io::Result<()>>],
) -> std::io::Result<bool> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut poll = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                return Ok(true);
            }
            _ = sigterm.recv() => return Ok(true),
            _ = poll.tick() => {
                if handles.iter().any(|handle| handle.is_finished()) {
                    return Ok(false);
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal_or_listener_exit(
    handles: &[thread::JoinHandle<std::io::Result<()>>],
) -> std::io::Result<bool> {
    let mut poll = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                return Ok(true);
            }
            _ = poll.tick() => {
                if handles.iter().any(thread::JoinHandle::is_finished) {
                    return Ok(false);
                }
            }
        }
    }
}
