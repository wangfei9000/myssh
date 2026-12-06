//! Shared SSH session helpers.

use std::io::ErrorKind;
use std::net::TcpStream;

use anyhow::{bail, Context, Result};
use ssh2::Session;

pub fn connect_session(addr: &str, username: &str, password: &str) -> Result<Session> {
    let tcp = TcpStream::connect(addr).with_context(|| format!("tcp {addr}"))?;
    // No short SO_RCVTIMEO: on macOS a timed-out recv surfaces as EAGAIN (os error 35).
    tcp.set_nodelay(true)?;

    let mut sess = Session::new()?;
    sess.set_tcp_stream(tcp);
    sess.handshake()?;
    sess.userauth_password(username, password)?;
    if !sess.authenticated() {
        bail!("SSH authentication failed");
    }
    Ok(sess)
}

pub fn is_again(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || matches!(err.raw_os_error(), Some(11) | Some(35)) // EAGAIN Linux / macOS
}
