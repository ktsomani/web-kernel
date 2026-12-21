//! The TLS client configuration shared by the clients that open their own
//! connections: the inspector's and the deep crawler's.

use std::sync::{Arc, OnceLock};

use tokio_rustls::rustls::{self, ClientConfig};

/// HTTP/1.1 over TLS, checked against the operating system's trust store.
pub(crate) fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            // The same provider and verifier reqwest uses for the crawler.
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
                .map_err(|e| e.to_string())?;
            let mut cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous() // a custom verifier, not "no verification"
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Arc::new(cfg))
        })
        .clone()
}
