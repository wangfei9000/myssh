//! Shared SSH session helpers.

use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ssh2::Session;

/// TCP 建连超时。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// SSH 握手 + 认证阶段的超时（认证完成后会清零，避免干扰交互式会话）。
const HANDSHAKE_TIMEOUT_MS: u32 = 15_000;

/// TCP 连接 `addr` 后做 SSH 握手与密码认证，返回已认证的 `Session`。
pub fn connect_session(addr: &str, username: &str, password: &str) -> Result<Session> {
    // 建立底层同步 TCP 连接（peer 模式下连接的是本地 127.0.0.1:<随机端口>）。
    // 必须带超时：隧道半通时会 TCP connect 成功但对端永不下发 banner，
    // 无超时会让 spawn_blocking 线程永久阻塞。
    let tcp = connect_tcp_with_timeout(addr)?;
    // 不设置短 SO_RCVTIMEO：macOS 上超时会以 EAGAIN (os error 35) 暴露给 libssh2，
    // 容易被误判并中断正常的交互式会话。
    // 关闭 Nagle 算法，降低单字符交互按键的延迟。
    tcp.set_nodelay(true)?;

    // 绑定 TCP 流到 libssh2 会话，依次完成 SSH 协议握手与密码认证
    let mut sess = Session::new()?;
    sess.set_tcp_stream(tcp);
    // 握手与认证阶段设超时，防止对端不响应时无限等待
    sess.set_timeout(HANDSHAKE_TIMEOUT_MS);
    sess.handshake().context("ssh handshake")?;
    sess.userauth_password(username, password)
        .context("ssh password auth")?;
    if !sess.authenticated() {
        bail!("SSH authentication failed");
    }
    // 交互阶段不再设超时：非阻塞 + select 自行控制节奏
    sess.set_timeout(0);
    Ok(sess)
}

/// 带超时的 TCP 建连：逐个地址尝试，全部失败时把各自的错误一并报告。
fn connect_tcp_with_timeout(addr: &str) -> Result<TcpStream> {
    let mut failures: Vec<String> = Vec::new();
    for sock_addr in addr
        .to_socket_addrs()
        .with_context(|| format!("resolve {addr}"))?
    {
        match TcpStream::connect_timeout(&sock_addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => failures.push(format!("{sock_addr}: {e}")),
        }
    }
    if failures.is_empty() {
        bail!("`{addr}` resolved to no address");
    }
    bail!("tcp {addr} failed: {}", failures.join("; "))
}

/// 非阻塞读写下可忽略的短暂错误（WouldBlock / EAGAIN，含 Linux 11 与 macOS 35）。
pub fn is_again(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || matches!(err.raw_os_error(), Some(11) | Some(35)) // EAGAIN Linux / macOS
}

/// libssh2 在底层 TCP 断开时返回的错误消息里出现的固定文本。
///
/// `ssh2` crate 只把 EAGAIN / TIMEOUT 映射成专门的 `ErrorKind`，其余 socket 层错误
/// （`LIBSSH2_ERROR_SOCKET_DISCONNECT -13`、`SOCKET_RECV -43`、`SOCKET_SEND -7`、
/// `CHANNEL_CLOSED`、`CHANNEL_EOF_SENT`）一律落到 `ErrorKind::Other`，因此只能靠文本识别。
const DISCONNECT_MARKERS: [&str; 8] = [
    "transport read",              // channel.c: ssh2_transport_read 失败
    "transport write",             // 写入方向同上
    "socket disconnected",         // LIBSSH2_ERROR_SOCKET_DISCONNECT
    "error receiving on socket",   // LIBSSH2_ERROR_SOCKET_RECV
    "socket send failure",         // LIBSSH2_ERROR_SOCKET_SEND
    "closed channel",              // LIBSSH2_ERROR_CHANNEL_CLOSED
    "eof sent",                    // LIBSSH2_ERROR_CHANNEL_EOF_SENT
    "banner recv failure",         // 对端在建连阶段直接断开
];

/// 判断错误是否表示「对端或底层连接已经结束」。
///
/// 远端 sshd 退出时会先发 `CHANNEL_EOF` 再关闭 TCP。本地有时会在观察到
/// `channel.eof()` 之前先从 libssh2 拿到 socket 层错误——这属于正常结束的竞态，
/// 不应冒泡成进程错误（否则每次 `exit` 都可能打印 `Error: transport read` 并返回非 0）。
pub fn is_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::NotConnected
    ) || {
        let msg = err.to_string().to_ascii_lowercase();
        DISCONNECT_MARKERS
            .iter()
            .any(|m| msg.contains(&m.to_ascii_lowercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Error;

    #[test]
    fn eagain_is_again_not_disconnect() {
        for code in [11, 35] {
            let e = Error::from_raw_os_error(code);
            assert!(is_again(&e), "errno {code} should be EAGAIN");
            assert!(!is_disconnect(&e), "errno {code} must not look like disconnect");
        }
        let e = Error::new(ErrorKind::WouldBlock, "again");
        assert!(is_again(&e));
        assert!(!is_disconnect(&e));
    }

    #[test]
    fn socket_kinds_are_disconnect() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
            ErrorKind::NotConnected,
        ] {
            let e = Error::new(kind, "boom");
            assert!(is_disconnect(&e), "{kind:?} should be a disconnect");
            assert!(!is_again(&e), "{kind:?} is not retryable");
        }
    }

    #[test]
    fn libssh2_transport_messages_are_disconnect() {
        // ssh2 crate 把这类错误映射为 ErrorKind::Other，只能靠文本识别
        for msg in [
            "[Session(-13)] transport read",
            "[Session(-13)] transport write",
            "[Session(-43)] socket disconnected",
            "[Session(-7)] socket send failure",
            "[Session(-1)] error receiving on socket",
            "[Session(-27)] eof sent",
        ] {
            let e = Error::other(msg);
            assert!(is_disconnect(&e), "`{msg}` should be a disconnect");
        }
    }

    #[test]
    fn unrelated_other_errors_are_not_disconnect() {
        let e = Error::other("some real problem");
        assert!(!is_disconnect(&e));
    }
}
