//! 端口映射：在本地监听若干端口，每条连接经 PORT_FORWARD 隧道转发到被控端目标。
//!
//! 一期为「每连接一条中继」：每条本地连接独立完成一次
//! PunchHole → hbbr 中继 → SignedId → LoginRequest 握手，随后进入原始字节透传。
//! 因此新连接首包会多约 2 个 RTT，这是本方案的固有取舍。

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::codec::{BytesCodec, Framed};

use crate::client::{self, Target, TunnelOpts};
use crate::config::ForwardRule;
use crate::pump::ForwardStats;

/// 上游连接方式：一期实现 `peer`（经 hbbs/hbbr）与 `direct`（直连）。
#[derive(Clone, Debug)]
pub(crate) enum Connector {
    /// 经 RustDesk 信令 + 中继到达被控端 Agent。
    Peer(TunnelOpts),
    /// 直连目标（与 `mode = "direct"` 对齐，等价普通本地端口转发）。
    Direct,
}

/// 单条规则运行期状态。
struct RuleRuntime {
    rule: ForwardRule,
    sem: Arc<Semaphore>,
    /// 并发上限，仅用于日志。
    limit: usize,
}

/// 已完成绑定、尚未开始 accept 的映射集合。
///
/// 拆成「绑定」与「服务」两段是为了让调用方在**启动阶段**就能感知端口冲突：
/// 任一规则绑定失败即整体失败，不会出现"部分端口已监听"的中间状态。
pub(crate) struct Forwards {
    listeners: Vec<(TcpListener, RuleRuntime)>,
}

/// 绑定全部规则的监听端口（fail-fast），并打印映射表。
pub(crate) async fn bind_all(rules: Vec<ForwardRule>, concurrency: usize) -> Result<Forwards> {
    if rules.is_empty() {
        bail!("no [[forward]] rule to serve");
    }
    if concurrency == 0 {
        bail!("forward_concurrency must be >= 1");
    }
    let mut listeners = Vec::with_capacity(rules.len());
    for rule in rules {
        let listener = TcpListener::bind(rule.listen)
            .await
            .with_context(|| format!("bind {} (rule {})", rule.listen, rule.label()))?;
        // 用内核返回的真实地址（`local_port = 0` 时即为实际端口）
        let actual = listener.local_addr()?;
        let rt = RuleRuntime {
            rule: ForwardRule {
                listen: actual,
                ..rule
            },
            sem: Arc::new(Semaphore::new(concurrency)),
            limit: concurrency,
        };
        listeners.push((listener, rt));
    }

    // 绑定完成后才打印，使 `local_port = 0` 显示内核实际分配的端口
    let bound: Vec<ForwardRule> = listeners.iter().map(|(_, rt)| rt.rule.clone()).collect();
    crate::print_forward_table(&bound);
    for r in &bound {
        log::info!(
            "forward {} listening on {} -> {} (agent side, max {concurrency} conns)",
            r.label(),
            r.listen,
            r.target()
        );
    }
    Ok(Forwards { listeners })
}

impl Forwards {
    /// 启动每规则一个 accept 循环并常驻，直到 Ctrl-C 或某个监听任务异常退出。
    pub(crate) async fn serve(self, connector: Connector, connect_timeout_ms: u64) -> Result<()> {
        if self.listeners.is_empty() {
            bail!("no listener to serve");
        }
        // 用 JoinSet 管理监听任务：既能感知单个任务异常退出，也能在退出时统一 abort
        let mut set = tokio::task::JoinSet::new();
        for (listener, rt) in self.listeners {
            let connector = connector.clone();
            set.spawn(accept_loop(
                listener,
                rt,
                connector,
                connect_timeout_ms,
            ));
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                log::info!("ctrl-c received; stopping port forwards");
            }
            // 任一监听任务结束（正常不可能，通常是 panic）就整体停止，
            // 避免一个端口已经没人 accept 了、进程却还在假装服务。
            Some(res) = set.join_next() => match res {
                Ok(()) => log::warn!("a forward listener ended; stopping all port forwards"),
                Err(e) => log::error!("a forward listener failed: {e}; stopping all port forwards"),
            },
        }
        set.abort_all();
        // 等被 abort 的任务真正收尾，避免日志与进程退出顺序错乱
        while set.join_next().await.is_some() {}
        Ok(())
    }
}

/// 单个规则的 accept 循环：为每条连接派生独立任务，用信号量限流。
async fn accept_loop(
    listener: TcpListener,
    rt: RuleRuntime,
    connector: Connector,
    connect_timeout_ms: u64,
) {
    let mut throttle = Throttle::new(Duration::from_secs(5));
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // accept 失败通常是 fd 耗尽等瞬时问题，退避后继续
                if throttle.allow() {
                    log::error!("rule {} accept failed: {e}", rt.rule.label());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        // 超出并发上限：立刻断开，避免把本地连接排队成不可见的长延迟
        let permit = match rt.sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                if throttle.allow() {
                    log::warn!(
                        "rule {} rejecting {peer}: {} active connections already at limit {}",
                        rt.rule.label(),
                        rt.limit.saturating_sub(rt.sem.available_permits()),
                        rt.limit
                    );
                }
                drop(sock);
                continue;
            }
        };
        let rule = rt.rule.clone();
        let connector = connector.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let started = Instant::now();
            match serve_one(sock, &rule, &connector, connect_timeout_ms).await {
                Ok(stats) => log::info!(
                    "rule={} peer={peer} duration={:.1}s {}",
                    rule.label(),
                    started.elapsed().as_secs_f64(),
                    stats.summary()
                ),
                Err(e) => log::warn!(
                    "rule={} peer={peer} -> {} failed after {:.1}s: {e:#}",
                    rule.label(),
                    rule.target(),
                    started.elapsed().as_secs_f64()
                ),
            }
        });
    }
}

/// 处理一条已接受的本地连接：建隧道 → 登录 → 双向转发。
async fn serve_one(
    sock: TcpStream,
    rule: &ForwardRule,
    connector: &Connector,
    connect_timeout_ms: u64,
) -> Result<ForwardStats> {
    let target = Target {
        host: rule.remote_host.clone(),
        port: rule.remote_port,
    };
    match connector {
        Connector::Direct => serve_direct(sock, &target, connect_timeout_ms).await,
        Connector::Peer(tunnel) => {
            // 本地交互式连接关闭 Nagle，降低首包与按键延迟
            let _ = sock.set_nodelay(true);
            let mut framed = Framed::new(sock, BytesCodec::new());
            let stream = tokio::time::timeout(
                Duration::from_millis(connect_timeout_ms),
                client::connect_and_login(tunnel, &target, connect_timeout_ms, &mut framed),
            )
            .await
            .map_err(|_| anyhow::anyhow!("tunnel/login timeout after {connect_timeout_ms}ms"))??;
            client::run_forward(framed, stream).await
        }
    }
}

/// `mode = "direct"`：纯本地 TCP 转发，不涉及 hbbs/hbbr。
async fn serve_direct(
    local: TcpStream,
    target: &Target,
    connect_timeout_ms: u64,
) -> Result<ForwardStats> {
    let addr = format!("{}:{}", target.host, target.port);
    let remote = tokio::time::timeout(
        Duration::from_millis(connect_timeout_ms),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect {addr} timeout"))?
    .with_context(|| format!("connect {addr}"))?;
    let _ = remote.set_nodelay(true);
    // 本地侧同样关闭 Nagle，保证交互式小包不会被攒批
    let _ = local.set_nodelay(true);
    let (mut lr, mut lw) = local.into_split();
    let (mut rr, mut rw) = remote.into_split();
    // 双向拷贝；任一侧读结束都要向对侧写端 shutdown，否则对端会一直等（半关闭未传递）
    let up = async {
        let n = tokio::io::copy(&mut lr, &mut rw).await;
        let _ = rw.shutdown().await;
        n
    };
    let down = async {
        let n = tokio::io::copy(&mut rr, &mut lw).await;
        let _ = lw.shutdown().await;
        n
    };
    let (up, down) = tokio::join!(up, down);
    Ok(ForwardStats {
        up: up.unwrap_or(0),
        down: down.unwrap_or(0),
    })
}

/// 限速日志：同一类告警在窗口期内最多输出一次。
struct Throttle {
    window: Duration,
    last: Option<Instant>,
}

impl Throttle {
    fn new(window: Duration) -> Self {
        Self {
            window,
            last: None,
        }
    }

    fn allow(&mut self) -> bool {
        match self.last {
            Some(t) if t.elapsed() < self.window => false,
            _ => {
                self.last = Some(Instant::now());
                true
            }
        }
    }
}
