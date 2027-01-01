use std::io;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Builds a `TlsConnector` backed by pure-Rust cryptography (`rustls-rustcrypto`)
/// by default, or `ring` when built with `--no-default-features --features tls-ring`.
/// Uses embedded Mozilla root CAs from `webpki-roots` so OpenWrt doesn't need
/// `/etc/ssl/certs` installed.
pub fn build_tls_connector() -> io::Result<TlsConnector> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[cfg(feature = "tls-rustcrypto")]
    let provider = Arc::new(rustls_rustcrypto::provider());

    #[cfg(all(not(feature = "tls-rustcrypto"), feature = "tls-ring"))]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    #[cfg(not(any(feature = "tls-rustcrypto", feature = "tls-ring")))]
    compile_error!("Enable either `tls-rustcrypto` (default, pure Rust) or `tls-ring`.");

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(config)))
}

pub fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS host '{host}': {e}"),
        )
    })
}
