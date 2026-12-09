//! Trimmed from hbb_common `socket_client.rs` — TCP Direct + UDP Direct only
//! (no WebSocket / WebRTC / SOCKS / proxy / Config).

use crate::{tcp, tcp::FramedStream, timeout, udp::FramedSocket, ResultType, Stream};
use anyhow::Context;
use std::net::SocketAddr;
use tokio::net::ToSocketAddrs;

/// 判断字符串是否为 IPv6 地址形式（支持裸地址或 `[addr]:port` 写法）。
#[inline]
pub fn is_ipv6_str(id: &str) -> bool {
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

/// 若 `host` 未显式携带端口，则自动补全默认端口 `port`（兼容 IPv6 方括号格式）。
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

/// 建立直连 TCP `Stream`（带连接超时）。
pub async fn connect_tcp<T: ToSocketAddrs + std::fmt::Display>(
    target: T,
    ms_timeout: u64,
) -> ResultType<Stream> {
    Ok(Stream::Tcp(
        FramedStream::new(target, None, ms_timeout).await?,
    ))
}

/// DNS 解析目标地址并取首个可用 `SocketAddr`。
async fn resolve_target(target: &str) -> ResultType<SocketAddr> {
    tokio::net::lookup_host(target)
        .await?
        .next()
        .context(format!("Failed to look up host for {target}"))
}

/// 探测目标可达地址：优先选取 1s 内能连通 TCP 的 IPv4/IPv6 地址，否则回落 DNS 默认顺序。
async fn test_target(target: &str) -> ResultType<SocketAddr> {
    if let Ok(Ok(s)) = timeout(1000, tokio::net::TcpStream::connect(target)).await {
        if let Ok(addr) = s.peer_addr() {
            return Ok(addr);
        }
    }
    resolve_target(target).await
}

/// 解析目标地址并按其地址族（IPv4/IPv6）绑定对应的本地直连 UDP Socket。
///
/// 这里刻意先用 [`test_target`] 做一次短 TCP 探测，而不是直接取 DNS 首条结果：
/// 当域名同时解析出 AAAA 与 A 记录、而本机 IPv6 实际不通时，直接采用首条地址
/// 会让后续 UDP 注册静默失败；探测能在 1s 内挑出真正可达的地址族。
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
