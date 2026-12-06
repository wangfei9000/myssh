//! Thin networking crate trimmed from rustdesk `hbb_common`.
//!
//! Kept: TCP framed stream + Encrypt/kx, bytes_codec, TCP-only [`Stream`],
//! Direct UDP, socket_client subset.
//! Dropped: websocket, webrtc, config, proxy/SOCKS, rendezvous protos.

pub mod bytes_codec;
pub mod socket_client;
pub mod stream;
pub mod tcp;
pub mod udp;

pub use stream::Stream;

pub type ResultType<F, E = anyhow::Error> = anyhow::Result<F, E>;

#[inline]
pub fn timeout<T: std::future::Future>(ms: u64, future: T) -> tokio::time::Timeout<T> {
    tokio::time::timeout(std::time::Duration::from_millis(ms), future)
}

#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err(anyhow::anyhow!($($arg)*))
    };
}
