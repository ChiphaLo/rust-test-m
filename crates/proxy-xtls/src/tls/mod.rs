//! A controllable TLS client (see `client`), uTLS ClientHello parrots
//! (`spec`), and certificate checks with mihomo's semantics (`verify`).

pub mod client;
pub mod crypto;
pub mod der;
pub mod ech;
pub mod keys;
pub mod spec;
pub(crate) mod specs;
pub mod tls12;
pub mod verify;

pub use client::{handshake, ClientOptions, Hooks, NoHooks, ServerHelloInfo, TlsInfo, TlsStream};
pub use spec::{get_fingerprint, Fingerprint, Hello, HelloOptions, UtlsAlpn};
pub use verify::{CertPolicy, ClientCert};
