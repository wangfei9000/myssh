//! Interactive SSH shell over an already-authenticated session address.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ssh2::Session;

use crate::ssh::{connect_session, is_again, is_disconnect};

/// 空闲时两次 stdin 轮询之间的最大间隔（毫秒）。
///
/// 有数据流动时间隔立刻回落到 1ms，保证按键/回显低延迟；完全空闲时逐级放大到
/// 15ms，把从 200 次/秒的空转唤醒降到约 66 次/秒。
///
/// 代价：完全空闲时远端新输出的发现最多延迟 15ms。交互式 shell 通常是
/// 「输入 → 输出」的请求响应模式，该延迟远小于任何真实网络 RTT，因此可忽略。
const IDLE_POLL_MAX_MS: i64 = 15;

/// `SIGWINCH` 置位标记：终端窗口尺寸变化时由信号处理器置 true。
static WINDOW_CHANGED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigwinch(_sig: libc::c_int) {
    // 信号处理器内只做原子写入，满足 async-signal-safe 要求
    WINDOW_CHANGED.store(true, Ordering::Relaxed);
}

/// 注册 `SIGWINCH`：失败不致命，只是窗口缩放不会同步到远端。
fn install_winch_handler() {
    unsafe {
        libc::signal(
            libc::SIGWINCH,
            on_sigwinch as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
    }
}

/// 连上 `addr` 后进入交互式 SSH shell（阻塞，应在 `spawn_blocking` 中调用）。
pub fn interactive_shell(addr: &str, username: &str, password: &str) -> Result<()> {
    let sess = connect_session(addr, username, password)?;
    run_shell(sess)
}

/// 申请 PTY、开 shell，在 raw 模式下双向泵 stdin/stdout ↔ SSH channel。
fn run_shell(sess: Session) -> Result<()> {
    // 获取本地终端窗口尺寸，用于在远端申请匹配大小的伪终端（PTY）
    let (mut cols, mut rows) = tty_size();
    let mut channel = sess.channel_session()?;
    // 申请 xterm-256color 伪终端，支持彩色输出、光标控制及 vim/top 等全屏程序
    channel
        .request_pty("xterm-256color", None, Some((cols, rows, 0, 0)))
        .context("pty")?;
    // 在该 channel 上启动远端交互式登录 shell
    channel.shell().context("shell")?;
    // 切换为非阻塞模式：单线程循环需同时处理远端输出与本地输入，避免读 channel 卡死
    sess.set_blocking(false);
    // 窗口缩放时把本地 cols/rows 同步给远端 PTY（vim/top 等全屏程序依赖它）
    install_winch_handler();

    // 进入终端 raw 模式（关闭回显、行缓冲与 Ctrl-C 信号拦截，逐字节直传远端）
    // 下划线命名 `_raw` 保留守卫直到函数返回，触发 Drop 自动恢复原终端状态
    let _raw = RawMode::enter()?;
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut in_buf = [0u8; 4096];
    let mut out_buf = [0u8; 4096];

    // 远端退出时 sshd 先发 EOF 再关 TCP；本地可能在观察到 `eof()` 之前先拿到
    // libssh2 的 socket 层错误。这类错误等同「会话已结束」，按正常退出处理。
    // `aborted` 标记会话是否在未观察到 EOF 的情况下被断开，用于决定是否还要
    // 走一次可能阻塞的优雅关闭。
    // 自适应轮询间隔：有数据时 1ms（按键低延迟），持续空闲时放大到 IDLE_POLL_MAX_MS
    let mut poll_ms = 1i64;
    let mut aborted = false;
    'session: loop {
        // 是否有数据流动（用于决定下一轮是保持低延迟还是加大空闲间隔）
        let mut active = false;

        // 1. 远端 → 本地：非阻塞读取 SSH 输出并立刻刷新到 stdout
        match channel.read(&mut out_buf) {
            Ok(0) => {
                if channel.eof() {
                    break;
                }
            }
            Ok(n) => {
                active = true;
                stdout.write_all(&out_buf[..n])?;
                let _ = stdout.flush();
            }
            // 当前暂无远端输出（WouldBlock / EAGAIN），直接跳过
            Err(ref e) if is_again(e) => {}
            // 连接已被对端关闭：输出已读完，正常退出而不是报错。
            // 远端 `exit` 与隧道异常断开在 libssh2 层无法可靠区分（两者都可能
            // 在 EOF 消息被处理前先暴露 socket 错误），因此统一按会话结束处理。
            Err(ref e) if is_disconnect(e) => {
                log::debug!("session ended: {e}");
                aborted = !channel.eof();
                break;
            }
            Err(e) => return Err(e.into()),
        }

        // 2. 本地 → 远端：用 select 等待 stdin，超时随空闲程度自适应
        if stdin_ready(poll_ms)? {
            match stdin.read(&mut in_buf) {
                Ok(0) => {
                    // 本地 stdin 到达 EOF，通知远端关闭输入流并结束会话
                    let _ = channel.send_eof();
                    break;
                }
                Ok(n) => {
                    active = true;
                    // 非阻塞写可能只发送部分字节或遇到 EAGAIN，需循环直到全部写入完成
                    let mut off = 0;
                    while off < n {
                        match channel.write(&in_buf[off..n]) {
                            Ok(0) => break,
                            Ok(w) => off += w,
                            Err(ref e) if is_again(e) => {
                                // 发送缓冲区暂满，短暂退避 2ms 后重试
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            // 写不进去说明会话已断，停止泵数据
                            Err(ref e) if is_disconnect(e) => {
                                log::debug!("session write ended: {e}");
                                aborted = true;
                                break 'session;
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                Err(ref e) if is_again(e) => {}
                Err(e) => return Err(e.into()),
            }
        }

        // 3. 终端窗口被缩放：把新的 cols/rows 同步给远端 PTY，
        //    否则 vim/top 之类全屏程序会按旧尺寸绘制，出现错位或截断。
        if WINDOW_CHANGED.swap(false, Ordering::Relaxed) {
            let (new_cols, new_rows) = tty_size();
            if (new_cols, new_rows) != (cols, rows) {
                let _ = channel.request_pty_size(new_cols, new_rows, None, None);
                cols = new_cols;
                rows = new_rows;
            }
            active = true;
        }

        // 4. 自适应空闲退避：这一轮有任何活动就回到 1ms，否则逐步放大间隔
        poll_ms = if active {
            1
        } else {
            (poll_ms * 2).min(IDLE_POLL_MAX_MS)
        };

        // 远端 shell 已退出（发送 EOF）时跳出循环
        if channel.eof() {
            break;
        }
    }

    // 优雅关闭 channel 并等待远端确认。
    // 会话已被异常断开时，切回阻塞模式会让 `wait_close` 卡在一个没有响应的
    // socket 上，因此只在会话正常结束（已见到 EOF）时才做这一步。
    if aborted {
        let _ = channel.close();
    } else {
        sess.set_blocking(true);
        let _ = channel.close();
        let _ = channel.wait_close();
    }
    Ok(())
}

/// 终端 raw 模式 RAII 守卫：进入时保存原始属性，Drop 时自动恢复。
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
        // 保存 stdin 原始文件描述符标志，便于退出时还原
        let original_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // 非交互式终端（例如管道或文件重定向输入）无需切换 raw 模式
        if unsafe { libc::isatty(fd) } == 0 {
            return Ok(Self {
                fd,
                original: unsafe { std::mem::zeroed() },
                original_flags,
                active: false,
            });
        }
        // 读取当前终端属性并备份
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            bail!("tcgetattr");
        }
        // 基于原属性构造 raw 配置（禁用规范行缓冲、本地回显及特殊信号字符处理）并立即生效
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
        // 无论正常退出还是中途报错返回，都还原终端属性，避免退出后本地终端无回显或错乱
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
    // 通过 ioctl(TIOCGWINSZ) 向内核查询当前 stdout 终端窗口的列数和行数
    unsafe {
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 {
            return (ws.ws_col as u32, ws.ws_row as u32);
        }
    }
    (80, 24)
}

/// `select` 等待 stdin 可读，超时返回 `false`。
fn stdin_ready(timeout_ms: i64) -> Result<bool> {
    // 初始化读事件集合，只监听 STDIN_FILENO
    let mut fds = unsafe { std::mem::zeroed::<libc::fd_set>() };
    unsafe {
        libc::FD_ZERO(&mut fds);
        libc::FD_SET(libc::STDIN_FILENO, &mut fds);
    }
    let mut tv = libc::timeval {
        tv_sec: (timeout_ms / 1000) as libc::time_t,
        tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
    };
    // 阻塞最多 timeout_ms 毫秒等待 stdin 就绪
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
        // 被系统信号中断（EINTR）等短暂情况视为本轮无输入，继续主循环
        if is_again(&err) {
            return Ok(false);
        }
        return Err(err.into());
    }
    Ok(n > 0)
}
