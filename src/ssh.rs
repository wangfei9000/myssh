//! Shared SSH session helpers.

use std::io::ErrorKind;
use std::net::TcpStream;

use anyhow::{bail, Context, Result};
use ssh2::Session;

/// TCP 连接 `addr` 后做 SSH 握手与密码认证，返回已认证的 `Session`。
pub fn connect_session(addr: &str, username: &str, password: &str) -> Result<Session> {
    // 建立底层同步 TCP 连接（peer 模式下连接的是本地 127.0.0.1:<随机端口>）
    let tcp = TcpStream::connect(addr).with_context(|| format!("tcp {addr}"))?;
    // 不设置短 SO_RCVTIMEO：macOS 上超时会以 EAGAIN (os error 35) 暴露给 libssh2，
    // 容易被误判并中断正常的交互式会话。
    // 关闭 Nagle 算法，降低单字符交互按键的延迟。
    tcp.set_nodelay(true)?;

    // 绑定 TCP 流到 libssh2 会话，依次完成 SSH 协议握手与密码认证
    let mut sess = Session::new()?;
    sess.set_tcp_stream(tcp);
    sess.handshake()?;
    sess.userauth_password(username, password)?;
    if !sess.authenticated() {
        bail!("SSH authentication failed");
    }
    Ok(sess)
}

/// 非阻塞读写下可忽略的短暂错误（WouldBlock / EAGAIN，含 Linux 11 与 macOS 35）。
pub fn is_again(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || matches!(err.raw_os_error(), Some(11) | Some(35)) // EAGAIN Linux / macOS
}
