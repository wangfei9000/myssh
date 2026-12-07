//! Trimmed from hbb_common `socket_client.rs` — TCP Direct + UDP Direct only
//! (no WebSocket / WebRTC / SOCKS / proxy / Config).

use crate::{tcp, tcp::FramedStream, timeout, udp::FramedSocket, ResultType, Stream};
use anyhow::Context;
use std::net::SocketAddr;
use tokio::net::ToSocketAddrs;

#[inline]
pub fn is_ipv6_str(id: &str) -> bool {
    // Match hbb_common's regex intent: hex groups with `:`, optional `[addr]:port`.
    let bare = if let Some(inner) = id.strip_prefix('[') {
        match inner.find(']') {
            Some(end) => &inner[..end],
            None => return false,
        }
    } else {
        id
    };
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    if bare.contains(':') && !bare.contains('.') {
        let parts: Vec<&str> = bare.split(':').collect();
        parts.len() >= 2
            && parts
                .iter()
                .all(|p| p.is_empty() || u16::from_str_radix(p, 16).is_ok())
    } else {
        false
    }
}

#[inline]
pub fn check_port<T: std::string::ToString>(host: T, port: i32) -> String {
    let host = host.to_string();
    if is_ipv6_str(&host) {
        if host.starts_with('[') {
            return host;
        }
        return format!("[{host}]:{port}");
    }
    if !host.contains(':') {
        return format!("{host}:{port}");
    }
    host
}

/// TCP-only connect (no WS / WebRTC / SOCKS).
pub async fn connect_tcp<T: ToSocketAddrs + std::fmt::Display>(
    target: T,
    ms_timeout: u64,
) -> ResultType<Stream> {
    Ok(Stream::Tcp(
        FramedStream::new(target, None, ms_timeout).await?,
    ))
}

async fn resolve_target(target: &str) -> ResultType<SocketAddr> {
    tokio::net::lookup_host(target)
        .await?
        .next()
        .context(format!("Failed to look up host for {target}"))
}

/// Prefer an address that answers TCP; fall back to resolver order.
async fn test_target(target: &str) -> ResultType<SocketAddr> {
    if let Ok(Ok(s)) = timeout(1000, tokio::net::TcpStream::connect(target)).await {
        if let Ok(addr) = s.peer_addr() {
            return Ok(addr);
        }
    }
    resolve_target(target).await
}

/// Direct UDP only (no SOCKS). Returns peer `SocketAddr` instead of tokio-socks `TargetAddr`.
#[inline]
pub async fn new_udp_for(
    target: &str,
    _ms_timeout: u64,
) -> ResultType<(FramedSocket, SocketAddr)> {
    let peer_addr = test_target(target).await?;
    let local = tcp::any_listen_addr(peer_addr.is_ipv4());
    Ok((FramedSocket::new(local).await?, peer_addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_port() {
        assert_eq!(check_port("[1:2]:12", 32), "[1:2]:12");
        assert_eq!(check_port("1:2", 32), "[1:2]:32");
        assert_eq!(check_port("z1:2", 32), "z1:2");
        assert_eq!(check_port("1.1.1.1", 32), "1.1.1.1:32");
        assert_eq!(check_port("1.1.1.1:32", 32), "1.1.1.1:32");
        assert_eq!(check_port("test.com:32", 0), "test.com:32");
    }
}
