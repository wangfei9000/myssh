# myssh

无界面两件套：经 **hbbs/hbbr** 做 RustDesk `PORT_FORWARD`，在控制端用 libssh2 开 **SSH shell**，并可把被控端端口**映射**到本地。远程不必再跑 RustDesk 桌面客户端。

```text
控制端 myssh (client)
  ├── 路径 A：SSH shell
  │     → 本地 127.0.0.1:随机端口
  │     → PORT_FORWARD (force-relay)
  └── 路径 B：端口映射（[[forward]]，可多条、常驻）
        → 本地监听 127.0.0.1:8080 等
        → 每条连接一次 PORT_FORWARD (force-relay)
                       │
                       ▼
                 hbbs / hbbr
                       │
                       ▼
被控端 myssh server (agent)
  → 注册 ID / 接受隧道
  → 连接登录请求指定的 host:port（未指定则 forward_host:forward_port，默认 127.0.0.1:22）
  → 原始字节泵 ↔ 控制端
```

| 角色 | 命令 | 配置 |
|------|------|------|
| Agent（被控） | `./scripts/run.sh server` | `server.toml` |
| Controller | `./scripts/run.sh` | `client.toml` |

---

## 代码说明

| 路径 | 职责 |
|------|------|
| `src/main.rs` | CLI 入口：解析 `server` / `client.toml`，拉起 agent、端口映射或 SSH |
| `src/agent.rs` | 被控：UDP 注册 hbbs、接 PunchHole/RequestRelay、身份握手、PORT_FORWARD |
| `src/client.rs` | 控制：force-relay 打通隧道、登录、本地端口转发 |
| `src/forward.rs` | 端口映射：多规则监听、并发限流、每连接建隧道并转发 |
| `src/shell.rs` | 交互式 SSH（PTY + raw 终端） |
| `src/ssh.rs` | libssh2 建连与 EAGAIN 判断 |
| `src/config.rs` | 解析并校验 `client.toml`（含 `[[forward]]` 规则） |
| `src/hbb/` | 协议胶水：常量、`timeout`/`get_uuid`、proto 生成模块 |
| `hbb/protos/` | `message.proto`（会话）+ `rendezvous.proto`（信令） |
| `hbb/rd_net/` | 从 hbb_common 裁剪的网络层（TCP 成帧 + Encrypt/kx + UDP Direct） |
| `build.rs` | 编译期生成 protobuf Rust 代码 |

**不做（一期）**：SFTP、UDP 打洞、WebRTC、音视频/键鼠、SOCKS/WS 代理。

**端口映射**（本地端口 → 被控端端口）用法见下文「3. 端口映射」，完整设计与验收记录见 [`docs/PORT_FORWARD.md`](docs/PORT_FORWARD.md)。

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

### 3. 端口映射（本地端口 → 被控端端口）

把被控端能访问到的 `host:port` 映射到本地端口，本地浏览器 / 数据库客户端 / `curl` 直接连即可。

在 `client.toml` 追加规则，默认与 SSH shell 共存：

```toml
[[forward]]
name = "web"
listen = "127.0.0.1:8080"     # 本地；也可写 "8080"（等同 127.0.0.1:8080）
remote_host = "127.0.0.1"     # 被控端视角的目标
remote_port = 80

[[forward]]
name = "mysql"
bind = "127.0.0.1"
local_port = 13306            # 0 = 内核分配，启动时打印实际端口
remote_host = "10.0.0.12"
remote_port = 3306
```

```bash
# 与 shell 共存：后台常驻映射，前台进入 SSH
./scripts/run.sh

# 只跑映射，不进 shell（此时 ssh_user 可省略）
# forward_only = true
./scripts/run.sh
```

```bash
curl http://127.0.0.1:8080      # → 被控端 127.0.0.1:80
mysql -h 127.0.0.1 -P 13306     # → 被控端 10.0.0.12:3306
```

#### 配置项

| 字段 | 默认 | 说明 |
|------|------|------|
| `forward_only` | `false` | `true` = 只跑映射，不进入 SSH shell（此时 `ssh_user` 可省略） |
| `forward_concurrency` | `8` | **单条规则**的最大并发连接数，超出立即拒绝 |
| `forward_connect_timeout` | `18000` | 单条连接「建隧道 + 登录」的总超时（毫秒） |
| `[[forward]].name` | 空 | 仅用于日志与启动打印；留空时显示监听地址 |
| `[[forward]].listen` | — | `"8080"` / `"127.0.0.1:8080"` / `"[::1]:8080"`；裸端口默认绑 `127.0.0.1` |
| `[[forward]].bind` + `local_port` | — | `listen` 的等价写法，二者只能选一个 |
| `[[forward]].remote_host` | `127.0.0.1` | 被控端视角的目标主机 |
| `[[forward]].remote_port` | — | 必填，`1..=65535` |

#### 生命周期

这是最容易误解的一点：**监听器常驻，但每条连接各自建隧道。**

```text
./scripts/run.sh 启动
  ├── 绑定全部 [[forward]] 端口（任一端口被占用 → 启动即失败退出）
  ├── 进入 SSH shell（除非 forward_only = true）
  │     └── shell 退出（exit / Ctrl-D）→ 映射继续运行，日志提示 still serving
  └── 直到 Ctrl-C → 关闭监听、释放端口
```

- **shell 退出不会停掉映射**。日志会出现 `ssh session closed; still serving port forwards (ctrl-c to stop)`，此后进程继续转发。
- **只有 `Ctrl-C` 能停下来**（或 `kill`）。这是为了"映射常驻、shell 用完就走"的使用方式。
- 若不想进 shell，用 `forward_only = true`，此时进程行为等价于纯转发器。

> **注意**：SSH 登录失败（如 `ssh_password` 写错）也属于"shell 结束"，进程同样会继续转发并打印 `still serving`。此时日志里会先有一条 `ERROR ssh session ended with error: ... Authentication failed`。如果只想用映射，建议直接设 `forward_only = true`，免得被这条错误日志误导。

#### 连接行为（重要）

```mermaid
flowchart LR
    A["浏览器 / 客户端"] -->|"每次新建 TCP 连接"| B["本地监听端口<br/>常驻不关"]
    B -->|"独立建一条隧道<br/>PunchHole / hbbr / 登录"| C["被控端 Agent"]
    C --> D["目标 host:port"]
```

| 事实 | 说明 |
|------|------|
| 监听器**不会**周期性断开 | 实测 40 秒空闲期间 `LISTEN` 状态恒定、无流量、无日志 |
| **每条 TCP 连接 = 一条独立隧道** | 一条中继流 `set_raw()` 后是裸字节流，只能服务一个 TCP 连接 |
| 新连接有约 **0.2–0.4s** 握手开销 | 需重走 PunchHole → hbbr → 身份握手 → 登录 |
| 单连接可长时间保持 | 实测带 2s 心跳的连接稳定存活 45 秒以上，myssh 无任何空闲超时 |

因此浏览器打开一个页面会并发多个连接，每个各付一次约 0.4s 的握手。这是当前设计（方案 A）的固有取舍，预热池与 `port_forward_mux` 见设计文档。

#### 排障：连接"隔几秒就断"

如果发现连接空闲几秒后被关闭，**通常不是 myssh 断开，而是被控端服务自己的 keep-alive 超时**。

典型例子：被控端的 FastAPI/uvicorn 默认 `timeout_keep_alive=5`，空闲 5 秒就主动关连接。

```text
# 复现：同一 keep-alive 连接，逐个拉长空闲间隔
空闲 3s 后再请求 → 正常
空闲 4s 后再请求 → 正常
空闲 6s 后再请求 → 连接已被对端关闭   ← 被控端 8080 关的，不是 myssh
```

判断方法：

- 看 myssh 日志：连接结束会打印 `rule=web peer=... duration=...s up=... down=...`。若 `duration` 正好等于被控端 keep-alive 时间，即是被控端关的。
- 对比直连：绕过 myssh 直接访问被控端同一服务，若同样在相同秒数断开，排除 myssh。

这类断开对 HTTP 客户端是正常的 —— 浏览器会自动重连，只是多付一次 0.4s 握手。需要时调整被控端服务的 keep-alive 参数（如 uvicorn 的 `--timeout-keep-alive`）。

#### 失败语义

| 情况 | 行为 |
|------|------|
| `listen` 端口被占用 | **启动阶段直接失败退出**，报出规则名与地址，不会静默跳过 |
| hbbs 不可达 / `ID_NOT_EXIST` / `OFFLINE` / `Key mismatch` | 关闭当前连接，监听继续；每条失败各打一行 `WARN` |
| 登录被拒（密码错 / Agent 拒绝该目标） | 立即断开当前连接，不等 Agent 的 5 分钟重试窗口 |
| Agent 连不上目标 | 同上，日志带 `remote_host:remote_port` |
| 并发达到 `forward_concurrency` | 立即 `drop` 新连接，日志限速（1 条 / 5s） |
| 中继中断 | 仅该连接结束，其它连接与监听不受影响 |
| 单连接超出 `forward_connect_timeout` | 断开该连接 |

每条连接结束都会打一行结构化日志，便于核对：

```text
rule=web peer=127.0.0.1:51234 duration=0.4s up=102B down=522B
```

失败时为：

```text
rule=web peer=127.0.0.1:51235 -> 127.0.0.1:8080 failed after 0.0s: connect 127.0.0.1:8080
```

#### 其他要点

- `local_port = 0` 由内核分配，启动打印的是**实际端口**。
- `mode = "direct"` 时映射退化为纯本地 TCP 转发（不经过 hbbs/hbbr），调试时很实用。
- 不默认绑 `0.0.0.0`：要对外暴露必须显式写 `bind` / `listen`。

> **安全边界**：Agent 侧没有目标白名单，**任何持有 `server.toml` 里 `password` 的人**都能让 Agent 连接它可达的任意 `host:port`（含内网服务与云元数据地址）。请把该密码当作"内网 TCP 出口权限"保管。`mode = "peer"` 时启动会打印一条 `WARN` 提醒。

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
│   ├── agent.rs / client.rs / forward.rs
│   ├── shell.rs / ssh.rs / config.rs
│   └── hbb/               # 协议胶水
├── hbb/
│   ├── protos/
│   └── rd_net/
├── docs/
│   └── PORT_FORWARD.md    # 端口映射设计与验收记录
├── build.rs
├── scripts/run.sh
├── server.example.toml
└── client.example.toml
```
