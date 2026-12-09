//! Headless RustDesk PORT_FORWARD → SSH shell + 本地端口映射.

mod agent;
mod client;
mod config;
mod forward;
mod hbb;
mod pump;
mod shell;
mod ssh;

use std::env;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use client::{Target, TunnelOpts};
use config::Config;
use forward::Connector;

/// 打印命令行用法。
fn print_usage() {
    eprintln!(
        "\
Usage:
  myssh server [server.toml]     # agent (controlled)
  myssh [client.toml]            # SSH shell via tunnel (+ [[forward]] rules)
  myssh help
"
    );
}

/// 命令行子命令。
enum Cmd {
    /// 打印用法并正常退出。
    Help,
    /// 被控端 Agent，携带 `server.toml` 路径。
    Server(PathBuf),
    /// 控制端，携带 `client.toml` 路径。
    Client(PathBuf),
}

/// 解析参数。无参时默认读取 `client.toml`。
fn parse_args() -> Cmd {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Cmd::Client(PathBuf::from("client.toml"));
    }
    if matches!(args[0].as_str(), "help" | "-h" | "--help") {
        return Cmd::Help;
    }
    if args[0] == "server" {
        args.remove(0);
        // server 模式下缺省读取 server.toml
        let path = args
            .first()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("server.toml"));
        return Cmd::Server(path);
    }
    // 其余情况将首个参数视为自定义客户端配置文件路径
    Cmd::Client(PathBuf::from(args.remove(0)))
}

/// 从 `server.toml` 加载 Agent 选项（含默认 state_dir=`.myssh_agent`）。
fn load_server_opts(path: &std::path::Path) -> Result<agent::AgentOptions> {
    #[derive(serde::Deserialize)]
    struct ServerToml {
        id_server: String,
        #[serde(default)]
        relay_server: String,
        #[serde(default)]
        key: String,
        #[serde(default)]
        id: String,
        password: String,
        #[serde(default = "default_fwd_host")]
        forward_host: String,
        #[serde(default = "default_fwd_port")]
        forward_port: i32,
        #[serde(default)]
        state_dir: String,
    }
    fn default_fwd_host() -> String {
        "127.0.0.1".into()
    }
    fn default_fwd_port() -> i32 {
        22
    }

    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?;
    let t: ServerToml = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if t.id_server.is_empty() {
        bail!("id_server is required");
    }
    if t.password.is_empty() {
        bail!("password is required");
    }
    // 未指定 state_dir 时，默认落在配置文件同级目录的 `.myssh_agent` 下，用来存放 identity.json
    let state_dir = if t.state_dir.is_empty() {
        path.parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(".myssh_agent")
    } else {
        PathBuf::from(t.state_dir)
    };
    Ok(agent::AgentOptions {
        id_server: t.id_server,
        relay_server: t.relay_server,
        key: t.key,
        id: t.id,
        password: t.password,
        forward_host: t.forward_host,
        forward_port: t.forward_port,
        state_dir,
    })
}

/// 按 mode 得到 SSH 地址：`direct` 直连，`peer` 则先开 PORT_FORWARD 本地端口。
async fn open_addr(cfg: &Config, tunnel: TunnelOpts) -> Result<String> {
    match cfg.mode.as_str() {
        // direct 模式：直接连目标 SSH 主机端口，不经过 hbbs/hbbr
        "direct" => Ok(format!("{}:{}", cfg.host, cfg.port)),
        // peer 模式：在本地 127.0.0.1:0 起监听并在后台建立 RustDesk 中继转发
        "peer" => client::open_port_forward(
            tunnel,
            Target {
                host: cfg.remote_host.clone(),
                port: cfg.remote_port,
            },
        )
        .await
        .context("open tunnel"),
        other => bail!("unknown mode `{other}` (use peer|direct)"),
    }
}

/// 从客户端配置提取隧道身份参数。
fn tunnel_opts(cfg: &Config) -> TunnelOpts {
    TunnelOpts::new(
        cfg.peer_id.clone(),
        cfg.password.clone(),
        cfg.id_server.clone(),
        cfg.relay_server(),
        cfg.key.clone(),
    )
}

/// 启动时打印映射表（`local_port = 0` 需在绑定后才能显示真实端口，故由 `forward::bind_all` 调用）。
pub(crate) fn print_forward_table(rules: &[crate::config::ForwardRule]) {
    println!("myssh port forwards:");
    println!("  #  name             listen                  -> target (agent side)");
    for (i, r) in rules.iter().enumerate() {
        println!(
            "  {}  {:<16} {:<23} -> {}",
            i + 1,
            r.label(),
            r.listen,
            r.target()
        );
    }
}

/// peer 模式下提示 Agent 侧没有目标白名单。
fn warn_shared_target_access(cfg: &Config) {
    if cfg.mode == "peer" {
        // Agent 侧没有目标白名单：持有连接密码即可让 Agent 连接其任意可达地址
        log::warn!(
            "agent has no target whitelist; anyone with the server.toml password can reach any host:port the agent can"
        );
    }
}

/// 入口：`myssh server …` 跑 Agent；否则读 client 配置开隧道 / 端口映射。
#[tokio::main]
async fn main() -> Result<()> {
    // 默认日志级别 info，可通过环境变量 RUST_LOG=debug 覆盖
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = match parse_args() {
        Cmd::Help => {
            print_usage();
            return Ok(());
        }
        // 被控端分支：运行常驻 Agent，持续向 hbbs 注册并接受中继转发
        Cmd::Server(path) => return agent::run_agent(load_server_opts(&path)?).await,
        Cmd::Client(path) => path,
    };

    let (cfg, rules) = Config::load(&config_path)?;
    warn_shared_target_access(&cfg);

    // 隧道身份参数在映射与 shell 之间共享，使 hbbs KX 探测结论只付出一次
    let tunnel = tunnel_opts(&cfg);
    // 有映射规则时后台预热一次 KX 探测（最多 1.5s 窗口）：结论写进共享的 OnceCell，
    // 之后所有隧道都不必再等这个窗口，并发建连时也不会各自探测。
    // 放到后台与端口绑定并行，避免启动白白多等一个探测窗口。
    // 探测失败不致命，由首条隧道补探。
    if cfg.mode == "peer" && !rules.is_empty() {
        let probe_tunnel = tunnel.clone();
        tokio::spawn(async move {
            client::probe_kx(&probe_tunnel).await;
        });
    }

    // 连接器：peer 经 hbbs/hbbr，direct 直连（等价普通本地端口转发）
    let connector = if cfg.mode == "peer" {
        Connector::Peer(tunnel.clone())
    } else {
        Connector::Direct
    };

    // 端口映射先在启动阶段完成绑定：任何端口冲突都会立刻失败，不会静默降级
    let mut forwards = if rules.is_empty() {
        None
    } else {
        Some(forward::bind_all(rules, cfg.forward_concurrency).await?)
    };

    // 仅映射模式：常驻直到 Ctrl-C，不进入 SSH shell
    if cfg.forward_only {
        return forwards
            .take()
            .context("forward_only requires at least one [[forward]] rule")?
            .serve(connector, cfg.forward_connect_timeout)
            .await;
    }

    // 控制端分支：映射规则在后台常驻，前台准备 SSH 目标地址（直连或本地转发端口）
    let forward_task = forwards.take().map(|forwards| {
        let timeout_ms = cfg.forward_connect_timeout;
        tokio::spawn(async move {
            if let Err(e) = forwards.serve(connector, timeout_ms).await {
                log::error!("port forward stopped: {e}");
            }
        })
    });

    let addr = open_addr(&cfg, tunnel).await?;
    log::info!("SSH {}@{}", cfg.ssh_user, addr);

    let user = cfg.ssh_user.clone();
    let pass = cfg.ssh_password.clone();
    // libssh2 与终端 select/raw 均为同步阻塞操作，必须放到 blocking 线程池避免阻塞 Tokio 转发协程
    let shell_result = tokio::task::spawn_blocking(move || {
        shell::interactive_shell(&addr, &user, &pass)
    })
    .await
    .context("join")?;

    // 有意配了映射规则时，SSH 会话结束不应连带停掉映射：先报告 shell 的错误，
    // 然后继续常驻转发，直到 Ctrl-C。
    if let Some(task) = forward_task {
        if let Err(e) = shell_result {
            log::error!("ssh session ended with error: {e:#}");
        }
        log::info!("ssh session closed; still serving port forwards (ctrl-c to stop)");
        task.await.context("forward task panicked")?;
        return Ok(());
    }

    shell_result
}
