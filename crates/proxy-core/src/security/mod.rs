pub(crate) mod reality;
pub(crate) mod tls;

pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
