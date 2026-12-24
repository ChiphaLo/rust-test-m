//! xhttp transport (placeholder, filled in below).
use std::io;
use proxy_core::BoxStream;

pub struct XhttpClient {}

impl XhttpClient {
    pub async fn dial(&self) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "xhttp not implemented"))
    }
}

pub fn build_vless_transport(_o: &proxy_core::Opts<'_>, _st: &crate::stack::StackOptions, _x365: bool) -> proxy_core::OptResult<super::Transport> {
    Err(proxy_core::OptError("xhttp not implemented".into()))
}
