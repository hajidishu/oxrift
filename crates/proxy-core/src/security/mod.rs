mod certificate_pin;
mod fingerprint;
pub(crate) use fingerprint::Profile;
mod live_certificate;
pub(crate) mod quic;
pub(crate) mod reality;
pub(crate) mod shadowtls;
mod shaped_io;
pub(crate) mod switchable;
pub(crate) mod tls;
mod trust_anchor_ids;

pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub use live_certificate::{Certificate, LiveCertificate};
pub use tls::with_alpn;
