# myssh

无界面两件套：经 **hbbs/hbbr** 做 RustDesk `PORT_FORWARD`，再在控制端用 libssh2 开 **SSH shell**。远程不必再跑 RustDesk 桌面客户端。

```text
控制端 myssh (client)
  → 本地 127.0.0.1:随机端口
  → PORT_FORWARD (force-relay)
                       │
                       ▼
                 hbbs / hbbr
                       │
                       ▼
被控端 myssh server (agent)
  → 注册 ID / 接受隧道
  → 连接本机 forward_host:forward_port（默认 127.0.0.1:22）
  → 原始字节泵 ↔ 控制端 SSH
```

| 角色 | 命令 | 配置 |
|------|------|------|
| Agent（被控） | `./scripts/run.sh server` | `server.toml` |
| Controller | `./scripts/run.sh` | `client.toml` |

---

## 代码说明

| 路径 | 职责 |
|------|------|
| `src/main.rs` | CLI 入口：解析 `server` / `client.toml`，拉起 agent 或 SSH |
| `src/agent.rs` | 被控：UDP 注册 hbbs、接 PunchHole/RequestRelay、身份握手、PORT_FORWARD |
| `src/client.rs` | 控制：force-relay 打通隧道、登录、本地端口转发 |
| `src/shell.rs` | 交互式 SSH（PTY + raw 终端） |
| `src/ssh.rs` | libssh2 建连与 EAGAIN 判断 |
| `src/config.rs` | 解析 `client.toml` |
| `src/hbb/` | 协议胶水：常量、`timeout`/`get_uuid`、proto 生成模块 |
| `hbb/protos/` | `message.proto`（会话）+ `rendezvous.proto`（信令） |
| `hbb/rd_net/` | 从 hbb_common 裁剪的网络层（TCP 成帧 + Encrypt/kx + UDP Direct） |
| `build.rs` | 编译期生成 protobuf Rust 代码 |

**不做（一期）**：SFTP、UDP 打洞、WebRTC、音视频/键鼠、SOCKS/WS 代理。

身份文件默认写在 `server.toml` 同目录的 `.myssh_agent/identity.json`（id / 签名密钥 / machine uuid）。hbbs 按 **id↔uuid** 绑定；uuid 来自本机 `machine_uid`，与官方客户端一致。

---

## 依赖（系统库）

Rust **stable**（见 `rust-toolchain.toml`）。本项目通过 `ssh2` / `sodiumoxide` 链接：

- **libssh2**（SSH）
- **libsodium**（密钥交换 / 加解密）
- **OpenSSL**（libssh2 常用依赖）
- **pkg-config**、C 编译器

### macOS

```bash
xcode-select --install   # 若尚未安装 Command Line Tools
brew install openssl libssh2 libsodium pkg-config
```

若 `cargo build` 找不到 OpenSSL：

```bash
export OPENSSL_DIR="$(brew --prefix openssl)"
export PKG_CONFIG_PATH="$(brew --prefix openssl)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
```

### Linux（Debian / Ubuntu）

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev libssh2-1-dev libsodium-dev
```

### Linux（Fedora / RHEL）

```bash
sudo dnf install -y gcc pkg-config openssl-devel libssh2-devel libsodium-devel
```

---

## 构建

在仓库根目录：

```bash
# Debug
cargo build
# 产物: target/debug/myssh

# Release（推荐部署）
cargo build --release
# 产物: target/release/myssh
```

快捷脚本（内部 `cargo build` 后执行 debug 二进制）：

```bash
./scripts/run.sh server          # Agent
./scripts/run.sh                 # Controller → client.toml
./scripts/run.sh client.toml     # 指定配置
```

### 本机直接跑二进制

```bash
./target/debug/myssh server server.toml
./target/debug/myssh client.toml
```

### 交叉编译提示

- **在 macOS 上编 Linux**：需 Linux 目标工具链与对应 sysroot/交叉链接器（`x86_64-unknown-linux-gnu` 等），并准备 Linux 版 libssh2/libsodium；一般更省事的是在 Linux 机或容器里 `cargo build --release`。
- **在 Linux 上编 macOS**：同样需要 macOS SDK / osxcross，不推荐；请在 Mac 本机构建。
- 同架构同系统：直接 `cargo build --release` 即可得到可拷贝的单二进制（仍依赖动态链接的 libssh2/libsodium/openssl，部署机需有这些库，或自行静态链接）。

查看当前目标：

```bash
rustc -vV | grep host
# 例如 aarch64-apple-darwin / x86_64-unknown-linux-gnu
```

---

## 使用

### 1. Agent（被控服务器）

```bash
cp server.example.toml server.toml
# 填写 id_server / key / password；id 可留空自动生成
./scripts/run.sh server
# 记下打印的 id
```

本机需有 sshd（默认转发 `127.0.0.1:22`）。

### 2. Controller（控制端）

```bash
cp client.example.toml client.toml
# peer_id = Agent 的 id
# password / id_server / key 与 Agent 一致
# ssh_user / ssh_password = 远程系统 SSH 账密
./scripts/run.sh
```

### 日志

程序使用 `env_logger`，日志**默认输出到终端标准错误（`stderr`）**，不会自动写入日志文件；默认级别为 `info`，可通过环境变量 `RUST_LOG` 调整（`debug` / `info` / `warn` / `error` / `off`）：

```bash
RUST_LOG=debug ./scripts/run.sh server
RUST_LOG=info,myssh=debug ./target/release/myssh client.toml
RUST_LOG=off ./scripts/run.sh
```

如需保存日志到文件，或避免控制端后台日志干扰交互式 SSH 界面，可重定向 `stderr`（`2>`）：

```bash
./scripts/run.sh server 2> agent.log
./scripts/run.sh 2> client.log
```

---

## 目录一览

```
myssh/
├── src/                   # 应用代码
│   ├── main.rs
│   ├── agent.rs / client.rs
│   ├── shell.rs / ssh.rs / config.rs
│   └── hbb/               # 协议胶水
├── hbb/
│   ├── protos/
│   └── rd_net/
├── build.rs
├── scripts/run.sh
├── server.example.toml
└── client.example.toml
```
