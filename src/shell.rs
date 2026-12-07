//! Interactive SSH shell over an already-authenticated session address.

use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ssh2::Session;

use crate::ssh::{connect_session, is_again};

/// 连上 `addr` 后进入交互式 SSH shell（阻塞，应在 `spawn_blocking` 中调用）。
pub fn interactive_shell(addr: &str, username: &str, password: &str) -> Result<()> {
    let sess = connect_session(addr, username, password)?;
    run_shell(sess)
}

/// 申请 PTY、开 shell，在 raw 模式下双向泵 stdin/stdout ↔ SSH channel。
fn run_shell(sess: Session) -> Result<()> {
    let (cols, rows) = tty_size();
    let mut channel = sess.channel_session()?;
    channel
        .request_pty(
            "xterm-256color",
            None,
            Some((cols as u32, rows as u32, 0, 0)),
        )
        .context("pty")?;
    channel.shell().context("shell")?;
    sess.set_blocking(false);

    let _raw = RawMode::enter()?;
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut in_buf = [0u8; 4096];
    let mut out_buf = [0u8; 4096];

    loop {
        match channel.read(&mut out_buf) {
            Ok(0) => {
                if channel.eof() {
                    break;
                }
            }
            Ok(n) => {
                stdout.write_all(&out_buf[..n])?;
                let _ = stdout.flush();
            }
            Err(ref e) if is_again(e) => {}
            Err(e) => return Err(e.into()),
        }

        if stdin_ready(5)? {
            match stdin.read(&mut in_buf) {
                Ok(0) => {
                    let _ = channel.send_eof();
                    break;
                }
                Ok(n) => {
                    let mut off = 0;
                    while off < n {
                        match channel.write(&in_buf[off..n]) {
                            Ok(0) => break,
                            Ok(w) => off += w,
                            Err(ref e) if is_again(e) => {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                Err(ref e) if is_again(e) => {}
                Err(e) => return Err(e.into()),
            }
        }

        if channel.eof() {
            break;
        }
    }

    sess.set_blocking(true);
    let _ = channel.close();
    let _ = channel.wait_close();
    Ok(())
}

struct RawMode {
    fd: i32,
    original: libc::termios,
    original_flags: i32,
    active: bool,
}

impl RawMode {
    /// 将 stdin 设为 raw；非 TTY 时 no-op。Drop 时恢复。
    fn enter() -> Result<Self> {
        let fd = libc::STDIN_FILENO;
        let original_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if unsafe { libc::isatty(fd) } == 0 {
            return Ok(Self {
                fd,
                original: unsafe { std::mem::zeroed() },
                original_flags,
                active: false,
            });
        }
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            bail!("tcgetattr");
        }
        let mut raw = original;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            bail!("tcsetattr");
        }
        Ok(Self {
            fd,
            original,
            original_flags,
            active: true,
        })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
        if self.original_flags >= 0 {
            unsafe {
                libc::fcntl(self.fd, libc::F_SETFL, self.original_flags);
            }
        }
    }
}

/// 当前终端列×行；失败则回落 80×24。
fn tty_size() -> (u32, u32) {
    let mut ws = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 {
            return (ws.ws_col as u32, ws.ws_row as u32);
        }
    }
    (80, 24)
}

/// `select` 等待 stdin 可读，超时返回 `false`。
fn stdin_ready(timeout_ms: i64) -> Result<bool> {
    let mut fds = unsafe { std::mem::zeroed::<libc::fd_set>() };
    unsafe {
        libc::FD_ZERO(&mut fds);
        libc::FD_SET(libc::STDIN_FILENO, &mut fds);
    }
    let mut tv = libc::timeval {
        tv_sec: (timeout_ms / 1000) as libc::time_t,
        tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
    };
    let n = unsafe {
        libc::select(
            libc::STDIN_FILENO + 1,
            &mut fds,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut tv,
        )
    };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        if is_again(&err) {
            return Ok(false);
        }
        return Err(err.into());
    }
    Ok(n > 0)
}
