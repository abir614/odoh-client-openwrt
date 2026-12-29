mod bootstrap;
mod config;
mod http;
mod odoh;
mod server;
mod tls;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use tokio::sync::{watch, Semaphore};

use crate::config::Config;
use crate::odoh::OdohClient;
use crate::server::{run_tcp_server, run_udp_server};

fn main() -> ExitCode {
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

    let permits = Arc::new(Semaphore::new(cfg.max_concurrency));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let verbose = cfg.verbose;

    // Warm up upstream configs once on the main thread before opening listener threads.
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        rt.block_on(client.warmup());
    }

    // Spawn one dedicated thread per listen address (e.g. 127.0.0.1:5650 and 127.0.0.1:5660).
    let mut handles = Vec::with_capacity(cfg.listen.len());
    for (idx, addr) in cfg.listen.iter().copied().enumerate() {
        let cli = client.clone();
        let perm = permits.clone();
        let rx = shutdown_rx.clone();
        let handle = thread::Builder::new()
            .name(format!("listener-{idx}"))
            .spawn(move || run_listener_thread(addr, cli, perm, rx, verbose))
            .expect("failed to spawn listener thread");
        handles.push(handle);
    }

    // Wait for SIGTERM/SIGINT on the main thread, then notify all listener threads.
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        rt.block_on(wait_for_signal());
    }
    eprintln!("[odoh-client] received shutdown signal, exiting");
    let _ = shutdown_tx.send(true);

    let mut had_err = false;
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
    permits: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
    verbose: bool,
) -> std::io::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        tokio::select! {
            res = run_udp_server(listen, client.clone(), permits.clone(), verbose) => res,
            res = run_tcp_server(listen, client, permits, verbose) => res,
            _ = wait_shutdown(shutdown_rx) => Ok(()),
        }
    })
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
