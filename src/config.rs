//! Load runtime settings from `client.toml`.

use std::collections::HashSet;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// 一条已校验的端口映射规则。
#[derive(Debug, Clone)]
pub struct ForwardRule {
    /// 仅用于日志 / 启动打印，可为空。
    pub name: String,
    /// 本地监听地址（`local_port = 0` 时实际端口由内核分配）。
    pub listen: SocketAddr,
    /// 被控端视角的目标主机。
    pub remote_host: String,
    /// 被控端视角的目标端口。
    pub remote_port: i32,
}

impl ForwardRule {
    /// 日志中使用的短标签：优先 `name`，否则监听地址。
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.listen.to_string()
        } else {
            self.name.clone()
        }
    }

    /// `host:port` 形式的目标地址。
    pub fn target(&self) -> String {
        format!("{}:{}", self.remote_host, self.remote_port)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// `peer` = hbbs/hbbr PORT_FORWARD → remote_host:remote_port；`direct` = 直连 host:port
    #[serde(default = "default_mode")]
    pub mode: String,
    /// 目标被控端 Agent ID（mode=peer 时必填）
    #[serde(default)]
    pub peer_id: String,
    /// RustDesk 连接密码（非系统 SSH 密码）
    #[serde(default)]
    pub password: String,
    /// hbbs 信令服务器地址（默认补端口 21116）
    #[serde(default)]
    pub id_server: String,
    /// hbbr 中继服务器地址（留空则回落为 id_server）
    #[serde(default)]
    pub relay_server: String,
    /// hbbs 公钥（base64，用于信令加密与验签 Agent 身份）
    #[serde(default)]
    pub key: String,
    /// 被控端侧要转发的内部目标主机（默认 127.0.0.1）
    #[serde(default = "default_remote_host")]
    pub remote_host: String,
    /// 被控端侧要转发的内部目标端口（默认 22）
    #[serde(default = "default_remote_port")]
    pub remote_port: i32,
    /// mode=direct 时直连的 SSH 主机
    #[serde(default = "default_remote_host")]
    pub host: String,
    /// mode=direct 时直连的 SSH 端口
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// 远端系统 SSH 登录用户名（`forward_only = true` 时可省略）
    #[serde(default)]
    pub ssh_user: String,
    /// 远端系统 SSH 登录密码
    #[serde(default)]
    pub ssh_password: String,

    /// `true` = 只跑端口映射，不进入 SSH shell。
    #[serde(default)]
    pub forward_only: bool,
    /// 单条规则的最大并发连接数；超出即立即拒绝。
    #[serde(default = "default_forward_concurrency")]
    pub forward_concurrency: usize,
    /// 单条连接建立隧道 + 登录的总超时（毫秒）。
    #[serde(default = "default_forward_timeout")]
    pub forward_connect_timeout: u64,
    /// `[[forward]]` 规则表。
    #[serde(default, rename = "forward")]
    forwards: Vec<ForwardToml>,
}

/// `[[forward]]` 原始表项。
#[derive(Debug, Clone, Deserialize)]
struct ForwardToml {
    #[serde(default)]
    name: String,
    /// `"8080"` / `"127.0.0.1:8080"` / `"[::1]:8080"`
    #[serde(default)]
    listen: String,
    /// 与 `listen` 二选一的分离写法
    #[serde(default)]
    bind: String,
    /// 与 `listen` 二选一的分离写法
    #[serde(default)]
    local_port: Option<u16>,
    #[serde(default = "default_remote_host")]
    remote_host: String,
    #[serde(default)]
    remote_port: i32,
}

fn default_mode() -> String {
    "peer".to_owned()
}

fn default_remote_host() -> String {
    "127.0.0.1".to_owned()
}

fn default_remote_port() -> i32 {
    22
}

fn default_ssh_port() -> u16 {
    22
}

fn default_forward_concurrency() -> usize {
    8
}

fn default_forward_timeout() -> u64 {
    18_000
}

impl Config {
    /// 读取并校验 `client.toml`，同时返回已解析好的映射规则（避免重复 DNS 解析）。
    pub fn load(path: &Path) -> Result<(Self, Vec<ForwardRule>)> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let cfg: Self = toml::from_str(&text)
            .with_context(|| format!("parse config {}", path.display()))?;
        // 只解析一次规则，校验与后续绑定复用同一份结果
        let rules = cfg.forward_rules()?;
        cfg.validate_with(&rules)?;
        Ok((cfg, rules))
    }

    /// 解析并校验 `[[forward]]` 为可用规则列表。
    pub fn forward_rules(&self) -> Result<Vec<ForwardRule>> {
        let mut out = Vec::with_capacity(self.forwards.len());
        let mut seen: HashSet<SocketAddr> = HashSet::new();
        for (i, f) in self.forwards.iter().enumerate() {
            let idx = i + 1;
            let listen = f.resolve_listen(idx)?;
            if f.remote_port <= 0 || f.remote_port > 65535 {
                bail!(
                    "forward #{idx}: remote_port must be 1..=65535 (got {})",
                    f.remote_port
                );
            }
            if f.remote_host.trim().is_empty() {
                bail!("forward #{idx}: remote_host is empty");
            }
            // 端口 0 由内核分配，不会冲突，无需去重
            if listen.port() != 0 && !seen.insert(listen) {
                bail!("forward #{idx}: duplicate listen address {listen}");
            }
            out.push(ForwardRule {
                name: f.name.trim().to_owned(),
                listen,
                remote_host: f.remote_host.trim().to_owned(),
                remote_port: f.remote_port,
            });
        }
        Ok(out)
    }

    /// 校验 mode / 必填字段 / 映射规则。
    #[cfg_attr(not(test), allow(dead_code))]
    fn validate(&self) -> Result<()> {
        let rules = self.forward_rules()?;
        self.validate_with(&rules)
    }

    /// 用已解析好的映射规则做字段校验（规则本身已由 [`Self::forward_rules`] 校验）。
    fn validate_with(&self, rules: &[ForwardRule]) -> Result<()> {
        match self.mode.as_str() {
            "peer" => {
                if self.peer_id.is_empty() || self.id_server.is_empty() {
                    bail!("mode=peer requires peer_id and id_server");
                }
            }
            "direct" => {
                if self.host.is_empty() {
                    bail!("mode=direct requires host");
                }
            }
            other => bail!("unknown mode `{other}` (use peer|direct)"),
        }
        if self.forward_concurrency == 0 {
            bail!("forward_concurrency must be >= 1");
        }
        if self.forward_connect_timeout == 0 {
            bail!("forward_connect_timeout must be >= 1");
        }
        // 只跑映射时不需要 SSH 账密
        if self.forward_only {
            if rules.is_empty() {
                bail!("forward_only = true requires at least one [[forward]] rule");
            }
        } else if self.ssh_user.is_empty() {
            bail!("ssh_user is required");
        }
        Ok(())
    }

    /// 中继地址；空则回落到 `id_server`。
    pub fn relay_server(&self) -> String {
        if self.relay_server.is_empty() {
            self.id_server.clone()
        } else {
            self.relay_server.clone()
        }
    }
}

impl ForwardToml {
    /// 归一化 `listen` 与 `bind` + `local_port` 两种写法。
    fn resolve_listen(&self, idx: usize) -> Result<SocketAddr> {
        let has_split = !self.bind.trim().is_empty() || self.local_port.is_some();
        if !self.listen.trim().is_empty() {
            if has_split {
                bail!("forward #{idx}: use either `listen` or `bind` + `local_port`, not both");
            }
            return parse_listen_spec(self.listen.trim())
                .with_context(|| format!("forward #{idx}: bad listen"));
        }
        let Some(port) = self.local_port else {
            bail!("forward #{idx}: needs `listen` or `local_port`");
        };
        let host = if self.bind.trim().is_empty() {
            default_remote_host()
        } else {
            self.bind.trim().to_owned()
        };
        parse_listen_spec(&format!("{host}:{port}"))
            .with_context(|| format!("forward #{idx}: bad bind/local_port"))
    }
}

/// 解析监听地址：裸端口 → `127.0.0.1:port`；其余按 `host:port` 解析（支持域名与 IPv6 方括号）。
fn parse_listen_spec(spec: &str) -> Result<SocketAddr> {
    if spec.is_empty() {
        bail!("empty listen address");
    }
    // 裸端口：只监听本机回环，绝不默认 0.0.0.0
    if let Ok(port) = spec.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = spec
        .to_socket_addrs()
        .with_context(|| format!("resolve `{spec}`"))?;
    addrs
        .next()
        .with_context(|| format!("`{spec}` resolved to no address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(toml_text: &str) -> Config {
        let text = format!(
            r#"
mode = "peer"
peer_id = "1"
id_server = "127.0.0.1"
{toml_text}
"#
        );
        toml::from_str(&text).expect("parse")
    }

    #[test]
    fn bare_port_defaults_to_loopback() {
        let c = cfg_with("ssh_user = \"u\"\n[[forward]]\nlisten = \"8080\"\nremote_port = 80\n");
        c.validate().unwrap();
        let rules = c.forward_rules().unwrap();
        assert_eq!(rules[0].listen.to_string(), "127.0.0.1:8080");
    }

    #[test]
    fn bind_and_local_port_form() {
        let c = cfg_with(
            "ssh_user = \"u\"\n[[forward]]\nbind = \"0.0.0.0\"\nlocal_port = 13306\nremote_host = \"10.0.0.12\"\nremote_port = 3306\n",
        );
        c.validate().unwrap();
        let rules = c.forward_rules().unwrap();
        assert_eq!(rules[0].listen.to_string(), "0.0.0.0:13306");
        assert_eq!(rules[0].target(), "10.0.0.12:3306");
    }

    #[test]
    fn ipv6_listen_and_ephemeral_port() {
        let c = cfg_with("[[forward]]\nlisten = \"[::1]:0\"\nremote_port = 80\n");
        let rules = c.forward_rules().unwrap();
        assert_eq!(rules[0].listen.port(), 0);
        assert!(rules[0].listen.is_ipv6());
    }

    #[test]
    fn duplicate_listen_rejected() {
        let c = cfg_with(
            "ssh_user = \"u\"\n[[forward]]\nlisten = \"127.0.0.1:8080\"\nremote_port = 80\n\n[[forward]]\nlisten = \"127.0.0.1:8080\"\nremote_port = 81\n",
        );
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate listen"), "unexpected: {err}");
    }

    #[test]
    fn ephemeral_ports_do_not_conflict() {
        let c = cfg_with(
            "ssh_user = \"u\"\n[[forward]]\nlisten = \"127.0.0.1:0\"\nremote_port = 80\n\n[[forward]]\nlisten = \"127.0.0.1:0\"\nremote_port = 81\n",
        );
        assert!(c.validate().is_ok());
    }

    #[test]
    fn missing_remote_port_rejected() {
        let c = cfg_with("ssh_user = \"u\"\n[[forward]]\nlisten = \"8080\"\n");
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("remote_port"), "unexpected: {err}");
    }

    #[test]
    fn listen_and_split_form_are_exclusive() {
        let c = cfg_with(
            "ssh_user = \"u\"\n[[forward]]\nlisten = \"127.0.0.1:8080\"\nlocal_port = 9090\nremote_port = 80\n",
        );
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("not both"), "unexpected: {err}");
    }

    #[test]
    fn forward_only_needs_rules_and_no_ssh_user() {
        let c = cfg_with("forward_only = true\n");
        assert!(c.validate().is_err());
        let c = cfg_with("forward_only = true\n[[forward]]\nlisten = \"8080\"\nremote_port = 80\n");
        assert!(c.validate().is_ok());
    }

    #[test]
    fn shell_mode_still_requires_ssh_user() {
        let c = cfg_with("[[forward]]\nlisten = \"8080\"\nremote_port = 80\n");
        assert!(c.validate().is_err());
    }
}
