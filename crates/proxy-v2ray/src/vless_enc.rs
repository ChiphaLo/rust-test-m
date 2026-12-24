//! VLESS `encryption` (mlkem768x25519plus, transport/vless/encryption).
use std::io;

use proxy_core::{BoxStream, OptError, OptResult};

pub struct ClientInstance {}

impl ClientInstance {
    pub async fn handshake(&self, c: BoxStream) -> io::Result<BoxStream> {
        Ok(c)
    }
}

/// `encryption.NewClient`
pub fn new_client(encryption: &str) -> OptResult<Option<ClientInstance>> {
    match encryption {
        "" | "none" => Ok(None),
        other => Err(OptError(format!("invaild vless encryption value: {other}"))),
    }
}
