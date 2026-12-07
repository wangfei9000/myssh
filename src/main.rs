//! Headless RustDesk PORT_FORWARD → SSH shell.

mod agent;
mod client;
mod config;
mod hbb;
mod shell;
mod ssh;

use std::env;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use client::ConnectOptions;
use config::Config;

/// 打印命令行用法。
fn print_usage() {
    eprintln!(
        "\
Usage:
  myssh server [server.toml]     # agent (controlled)
  myssh [client.toml]            # SSH shell via tunnel
  myssh help
"
    );
}

/// 解析参数 → `(配置路径, 是否 server)`。无参时默认 `client.toml`。
fn parse_args() -> Result<(PathBuf, bool)> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Ok((PathBuf::from("client.toml"), false));
    }
    if matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print_usage();
        bail!("");
    }
    if args[0] == "server" {
        args.remove(0);
        let path = args
            .first()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("server.toml"));
        return Ok((path, true));
    }
    Ok((PathBuf::from(args.remove(0)), false))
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
async fn open_addr(cfg: &Config) -> Result<String> {
    match cfg.mode.as_str() {
        "direct" => Ok(format!("{}:{}", cfg.host, cfg.port)),
        "peer" => client::open_port_forward(ConnectOptions {
            peer_id: cfg.peer_id.clone(),
            password: cfg.password.clone(),
            id_server: cfg.id_server.clone(),
            relay_server: cfg.relay_server(),
            key: cfg.key.clone(),
            remote_host: cfg.remote_host.clone(),
            remote_port: cfg.remote_port,
        })
        .await
        .context("open tunnel"),
        other => bail!("unknown mode `{other}` (use peer|direct)"),
    }
}

/// 入口：`myssh server …` 跑 Agent；否则读 client 配置开隧道并进入 SSH shell。
#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let (config_path, is_server) = match parse_args() {
        Ok(v) => v,
        Err(e) if e.to_string().is_empty() => return Ok(()),
        Err(e) => return Err(e),
    };

    if is_server {
        return agent::run_agent(load_server_opts(&config_path)?).await;
    }

    let cfg = Config::load(&config_path)?;
    let addr = open_addr(&cfg).await?;
    log::info!("SSH {}@{}", cfg.ssh_user, addr);

    let user = cfg.ssh_user.clone();
    let pass = cfg.ssh_password.clone();
    tokio::task::spawn_blocking(move || shell::interactive_shell(&addr, &user, &pass))
        .await
        .context("join")??;
    Ok(())
}
