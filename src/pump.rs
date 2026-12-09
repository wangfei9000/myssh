//! 本地 TCP ↔ RustDesk 中继流的双向字节泵。
//!
//! 控制端（`client`）与被控端（`agent`）共用这一份实现，保证两侧的半关闭语义完全一致：
//!
//! - 任一方向读到 EOF 只表示「这个方向没有更多数据」，**不拆整条隧道**；
//!   HTTP 客户端 `shutdown(SHUT_WR)` 之后仍能读到完整响应。
//! - 远端 EOF 时关闭本地写端，让本地客户端看到 EOF；本地仍可能继续上行。
//! - 绝不对中继流发 FIN：`PORT_FORWARD` 是 hbbr 上两条 TCP 的裸字节桥接，
//!   对 hbbr 连接 shutdown 会让它拆掉整条桥，反方向数据会全部丢失（实测 174B → 0B）。

use anyhow::Result;
use futures::{SinkExt, StreamExt};
use rd_net::Stream;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::codec::{BytesCodec, Framed};

/// 一次转发的字节统计。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ForwardStats {
    /// 本地 → 远端（上传）。
    pub up: u64,
    /// 远端 → 本地（下载）。
    pub down: u64,
}

impl ForwardStats {
    /// 人类可读的一行摘要。
    pub fn summary(&self) -> String {
        format!("up={} down={}", human_bytes(self.up), human_bytes(self.down))
    }
}

/// 字节数转可读单位（KB / MB / GB）。
fn human_bytes(n: u64) -> String {
    const KB: f64 = 1024.0;
    let f = n as f64;
    if f < KB {
        format!("{n}B")
    } else if f < KB * KB {
        format!("{:.1}KB", f / KB)
    } else if f < KB * KB * KB {
        format!("{:.1}MB", f / (KB * KB))
    } else {
        format!("{:.2}GB", f / (KB * KB * KB))
    }
}

/// 双向泵数据，直到两个方向都结束。
///
/// `local` 是本地（或目标）TCP 连接，`remote` 是中继流。两侧语义对称，
/// 因此 agent 侧把「到 sshd 的 TCP」当 `local`、「到 hbbr 的中继流」当 `remote` 即可。
pub(crate) async fn forward(
    mut local: Framed<TcpStream, BytesCodec>,
    mut remote: Stream,
) -> Result<ForwardStats> {
    let mut stats = ForwardStats::default();
    let mut local_open = true;
    let mut remote_open = true;
    // 远端结束后只关一次本地写端，避免每轮循环重复 shutdown
    let mut local_write_shut = false;

    while local_open || remote_open {
        // 同时监听两端可读事件，哪端有数据就原样搬运到另一端
        tokio::select! {
            res = local.next(), if local_open => {
                match res {
                    Some(Ok(bytes)) => {
                        stats.up += bytes.len() as u64;
                        if let Err(e) = remote.send_bytes(bytes.into()).await {
                            log::debug!("upstream write ended: {e}");
                            local_open = false;
                            remote_open = false;
                        }
                    }
                    // 本地读端结束（含半关闭）：只结束本方向，另一方向继续搬运。
                    //
                    // 注意：这里**不能**向中继流发 FIN。PORT_FORWARD 是 hbbr 上两条
                    // TCP 的裸字节桥接，对 hbbr 连接 shutdown 会让它拆掉整条桥，
                    // 反方向响应会全部丢失。
                    Some(Err(e)) => {
                        log::debug!("local read ended: {e}");
                        local_open = false;
                    }
                    None => local_open = false,
                }
            }
            res = remote.next(), if remote_open => {
                match res {
                    Some(Ok(bytes)) => {
                        stats.down += bytes.len() as u64;
                        if let Err(e) = local.send(bytes.freeze()).await {
                            log::debug!("local write ended: {e}");
                            local_open = false;
                            remote_open = false;
                        }
                    }
                    Some(Err(e)) => {
                        log::debug!("remote read ended: {e}");
                        remote_open = false;
                    }
                    None => remote_open = false,
                }
                if !remote_open && local_open && !local_write_shut {
                    // 远端不再发数据：关掉本地写端让客户端看到 EOF，
                    // 但本地仍可能有未读完的数据，所以不结束另一方向。
                    // 每次 send 已经 flush，这里直接 shutdown 即可。
                    let _ = local.get_mut().shutdown().await;
                    local_write_shut = true;
                }
            }
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(1023), "1023B");
        assert_eq!(human_bytes(1024), "1.0KB");
        assert_eq!(human_bytes(1536), "1.5KB");
        assert_eq!(human_bytes(1024 * 1024), "1.0MB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.00GB");
    }

    #[test]
    fn stats_summary_is_readable() {
        let s = ForwardStats {
            up: 1024,
            down: 2 * 1024 * 1024,
        };
        assert_eq!(s.summary(), "up=1.0KB down=2.0MB");
    }

    /// 回归测试：本地端发完请求后半关闭（`shutdown(SHUT_WR)`），
    /// 反方向仍必须把响应完整送回来。
    ///
    /// 早期实现（agent 侧）在本地 EOF 时直接拆桥，这里会读到 0 字节而不是 `response`。
    #[tokio::test]
    async fn half_close_keeps_reverse_direction_alive() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 模拟中继流对端（hbbr 桥接的另一侧）
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_accept = tokio::spawn(async move { relay_listener.accept().await.unwrap().0 });
        let mut stream = rd_net::socket_client::connect_tcp(relay_addr.to_string(), 2_000)
            .await
            .unwrap();
        // 真实路径在登录成功后调用 set_raw()：关闭 RustDesk 帧头，改为裸字节透传
        stream.set_raw();
        let mut relay_peer = relay_accept.await.unwrap();

        // 模拟本地客户端连接
        let local_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        let mut local_client = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        let (local_srv, _) = local_listener.accept().await.unwrap();

        let pump_task = tokio::spawn(async move {
            forward(Framed::new(local_srv, BytesCodec::new()), stream).await
        });

        // 客户端发出请求后立即半关闭写端，但继续等待响应
        local_client.write_all(b"request").await.unwrap();
        local_client.shutdown().await.unwrap();

        // 请求必须到达远端
        let mut buf = [0u8; 16];
        let n = relay_peer.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"request");

        // 远端回响应后关闭：这条路径正是过去会被提前拆桥、响应归零的地方
        relay_peer.write_all(b"response").await.unwrap();
        relay_peer.shutdown().await.unwrap();

        let mut resp = Vec::new();
        local_client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"response", "反向响应不应在本地半关闭后丢失");

        let stats = pump_task.await.unwrap().unwrap();
        assert_eq!(stats.up, 7);
        assert_eq!(stats.down, 8);
    }
}
