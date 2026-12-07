//! Load runtime settings from `client.toml`.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// `peer` = hbbs/hbbr PORT_FORWARD → remote_host:remote_port；`direct` = 直连 host:port
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub peer_id: String,
    /// RustDesk connection password (not SSH password).
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub id_server: String,
    #[serde(default)]
    pub relay_server: String,
    #[serde(default)]
    pub key: String,
    #[serde(default = "default_remote_host")]
    pub remote_host: String,
    #[serde(default = "default_remote_port")]
    pub remote_port: i32,
    #[serde(default = "default_remote_host")]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_password: String,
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

impl Config {
    /// 读取并校验 `client.toml`。
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let cfg: Self = toml::from_str(&text)
            .with_context(|| format!("parse config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验 mode / 必填字段。
    fn validate(&self) -> Result<()> {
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
        if self.ssh_user.is_empty() {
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
