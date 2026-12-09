# myssh 代码分析文档

> 本文档分析 `myssh` 项目的整体架构、程序入口、核心模块职责及完整执行流程（包含被控端 Agent、控制端 Controller、中继信令与加密握手、本地 SSH 交互全链路）。

---

## 1. 项目定位与整体架构

`myssh` 是一个无界面（Headless）的 Rust 工具，将 **RustDesk 的 `hbbs/hbbr` 信令与中继体系** 与 **libssh2 交互式 SSH 终端** 结合起来：

- **被控端（Agent / Server 模式）**：替代桌面版 RustDesk，在无界面服务器上运行。它通过 UDP 向 `hbbs` 注册节点 ID 与公钥，收到连接请求后通过 `hbbr` 建立隧道、完成身份与密码验证，并将隧道流量原始转发到本机目标服务（默认 `127.0.0.1:22` 的 `sshd`）。
- **控制端（Controller / Client 模式）**：支持 `peer`（经 `hbbs/hbbr` 的 `PORT_FORWARD` 中继模式）与 `direct`（直连 SSH 模式）。在 `peer` 模式下，它会在本地开启一个临时 TCP 监听端口，并启动 `libssh2` 连接该本地端口，后台异步打通到 Agent 的中继隧道后做双向原始字节转发。

```text
控制端 (myssh client)
  ├── 前台线程 (spawn_blocking): libssh2 连接 127.0.0.1:<随机端口> → PTY/Raw 终端交互
  └── 后台协程 (tokio::spawn):
        accept 本地连接 → hbbs (TCP 21116) 信令/强制中继 → hbbr (TCP 21117)
                                                               │
                                                               ▼ (加密握手 + 登录验证 → set_raw 原始字节流)
被控端 (myssh server / agent)
  ├── 主循环: UDP 21116 注册 hbbs (RegisterPk / RegisterPeer 心跳)
  └── 收到 PunchHole / RequestRelay → tokio::spawn:
        hbbs (TCP 21116) 回 RelayResponse → hbbr (TCP 21117)
        → 身份握手 + 密码校验 → 连接本机 127.0.0.1:22 (sshd) → set_raw 双向字节转发
```

---

## 2. 目录与模块职责

```text
myssh/
├── Cargo.toml                 # Workspace 根配置（成员："." 与 "hbb/rd_net"）
├── build.rs                   # 编译期入口：编译 hbb/protos/*.proto 生成 Rust 代码
├── scripts/run.sh             # 命令行快捷启动脚本（先 cargo build 再 exec）
├── server.example.toml        # Agent 配置模板
├── client.example.toml        # Controller 配置模板
├── src/
│   ├── main.rs                # 二进制主入口：CLI 参数解析与模式分发
│   ├── config.rs              # client.toml 配置结构体与校验逻辑
│   ├── agent.rs               # 被控端 Agent：注册保活、中继建连、认证、端口转发
│   ├── client.rs              # 控制端隧道：本地监听、hbbs/hbbr 中继建连、加密与登录、字节转发
│   ├── ssh.rs                 # libssh2 TCP 建连、SSH 握手与密码认证、EAGAIN 判定
│   ├── shell.rs               # 交互式 SSH 终端：PTY 申请、Raw 模式、select/非阻塞 I/O 循环
│   └── hbb/                   # RustDesk 协议胶水层
│       ├── mod.rs             # 模块导出
│       ├── constants.rs       # 端口与超时常量（21116/21117、18s 超时、15s 心跳）
│       ├── util.rs            # timeout 封装、hostname/username、machine_uid 获取
│       ├── message_proto.rs   # include 编译期生成的 message.proto Rust 代码
│       └── rendezvous_proto.rs# include 编译期生成的 rendezvous.proto Rust 代码
└── hbb/
    ├── protos/
    │   ├── message.proto      # 会话层协议（SignedId, PublicKey, Hash, LoginRequest/Response, PortForward）
    │   └── rendezvous.proto   # 信令层协议（RegisterPk, RegisterPeer, PunchHole, RequestRelay, KeyExchange）
    └── rd_net/                # 从 RustDesk hbb_common 裁剪的底层网络库
        └── src/
            ├── lib.rs         # Crate 入口
            ├── stream.rs      # TCP Stream 抽象封装
            ├── tcp.rs         # FramedStream + Encrypt（libsodium secretbox / KX v0 & v1）
            ├── udp.rs         # FramedSocket（直连 UDP 封装）
            ├── socket_client.rs # 地址端口补全、TCP/UDP 建连工具
            └── bytes_codec.rs # RustDesk 变长帧头编解码器（支持切换到 raw 透传模式）
```

---

## 3. 程序入口一览

项目在不同阶段有 3 个关键入口：

| 阶段 | 入口位置 | 作用 |
| :--- | :--- | :--- |
| **编译期入口** | `build.rs` → `main()` | 使用 `protobuf-codegen` 将 `hbb/protos/message.proto` 与 `hbb/protos/rendezvous.proto` 生成为 Rust 代码输出到 `$OUT_DIR/protos/`，由 `src/hbb/*_proto.rs` 通过 `include!` 引入。 |
| **脚本启动入口** | `scripts/run.sh` | 执行 `cargo build -q`，根据首个参数是否为 `server` 解析对应配置文件绝对路径，然后 `exec target/debug/myssh ...`。 |
| **二进制主入口** | `src/main.rs` → `#[tokio::main] async fn main()` | 初始化 `env_logger`（默认日志级别 `info`），解析命令行参数，决定进入 **Agent 模式** 还是 **Controller 模式**。 |

### `src/main.rs` 入口分发逻辑

```rust
// src/main.rs:124-149
#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(...).init();

    let (config_path, is_server) = parse_args()?;

    if is_server {
        // 分支 A：被控端 Agent 入口
        return agent::run_agent(load_server_opts(&config_path)?).await;
    }

    // 分支 B：控制端 Controller 入口
    let cfg = Config::load(&config_path)?;
    let addr = open_addr(&cfg).await?;  // direct 返回 host:port；peer 开启本地转发并返回 127.0.0.1:<随机端口>
    tokio::task::spawn_blocking(move || shell::interactive_shell(&addr, &user, &pass)).await??;
    Ok(())
}
```

命令行参数解析规则（`parse_args`，`src/main.rs:30-48`）：
- `myssh`（无参数） → `(client.toml, is_server = false)`
- `myssh <custom.toml>` → `(<custom.toml>, is_server = false)`
- `myssh server` → `(server.toml, is_server = true)`
- `myssh server <custom.toml>` → `(<custom.toml>, is_server = true)`
- `myssh help | -h | --help` → 打印用法并正常退出。

---

## 4. 执行流程详解

### 4.1 路径 A：被控端 Agent（`myssh server`）执行流程

入口：`src/main.rs::main()` → `load_server_opts()` → `src/agent.rs::run_agent()`

```mermaid
flowchart TD
    A[main -> parse_args: is_server=true] --> B[load_server_opts 解析 server.toml]
    B --> C[agent::run_agent]
    C --> D[初始化 sodiumoxide & 创建 state_dir]
    D --> E[load_or_create_identity 加载/生成 id, Ed25519密钥, machine_uid]
    E --> F[外层重连循环 -> register_loop]
    F --> G[UDP 绑定并指向 hbbs:21116]
    G --> H[发送 RegisterPk 注册 id + uuid + pk]
    H --> I{tokio::select! 事件循环}
    I -->|1s 定时器| J{是否超时 3s 或 超过 15s 保活?}
    J -->|未确认/超时| H
    J -->|已确认且到期| K[发送 RegisterPeer 心跳]
    I -->|RegisterPkResponse| L[处理 OK / UUID_MISMATCH / NOT_DEPLOYED 等]
    I -->|RegisterPeerResponse| M[若 request_pk=true 则重新 RegisterPk]
    I -->|PunchHole| N[tokio::spawn -> handle_punch_hole]
    I -->|RequestRelay| O[tokio::spawn -> handle_request_relay]
    N --> P[create_relay_and_serve initiate=true]
    O --> Q[create_relay_and_serve initiate=false]
    P & Q --> R[明文 TCP 连 hbbs:21116 发 RelayResponse 并关闭]
    R --> S[TCP 连 hbbr:21117 发 RequestRelay 加入中继]
    S --> T[identity_handshake: 发 SignedId, 收 PublicKey, 协商会话密钥]
    T --> U[serve_port_forward: 发 Hash 挑战, 循环校验 LoginRequest]
    U --> V[校验密码 & 强制 PortForward 类型]
    V --> W[TCP 连本机 forward_host:forward_port 默认 127.0.0.1:22]
    W --> X[回复 PeerInfo port_forward_mux=false]
    X --> Y[stream.set_raw 关闭帧头与外层加密]
    Y --> Z[run_forward 双向转发 SSH 原始字节]
```

#### 分步拆解

1. **配置加载 (`src/main.rs:51-102`)**
   - 读取 `server.toml`，校验必填项 `id_server` 和 `password`。
   - `forward_host` 默认 `"127.0.0.1"`，`forward_port` 默认 `22`。
   - `state_dir` 若未指定，默认为配置文件同目录下的 `.myssh_agent/`。

2. **身份加载或创建 (`src/agent.rs:652-718`)**
   - 读取 `<state_dir>/identity.json`；若不存在，生成 Ed25519 签名密钥对（`sign::gen_keypair`）与随机 9 位数字 ID（`generate_id`）。
   - `uuid` 始终通过 `hbb::util::get_uuid()` 读取本机 `machine_uid`（与官方 RustDesk 行为一致）。若旧文件中的 `uuid` 与当前机器不一致，或配置文件显式指定了新 `id`，会自动覆写保存，防止 `hbbs` 返回 `UUID_MISMATCH`。

3. **UDP 注册与保活循环 (`src/agent.rs:112-222`)**
   - 外层 `run_agent` 在 `register_loop` 报错或结束时等待 3 秒自动重连。
   - **为何使用 UDP 21116**：开源 `hbbs` 仅接受 UDP 21116 的 `RegisterPk`（TCP 会回复 `NOT_SUPPORT`）。
   - 启动即发送 `RegisterPk(id, uuid, pk)`。
   - 内部通过 `tokio::select!` 同时监听：
     - **UDP 收包**：
       - `RegisterPkResponse`：`OK` 置 `key_confirmed = true`；`UUID_MISMATCH` 直接 `bail!` 报错；`NOT_DEPLOYED` 复位 `key_confirmed = false` 触发重试。
       - `RegisterPeerResponse`：若 `r.request_pk == true`，重新发 `RegisterPk`。
       - `PunchHole` / `RequestRelay`：使用 `tokio::spawn` 派生独立异步任务，不阻塞心跳循环。
     - **1 秒定时器**：
       - 若发送注册超过 3 秒未收到新响应（`timeout`），或距离上次响应超过 `REG_INTERVAL`（15 秒），则重发 `RegisterPk`（未确认/超时）或发送 `RegisterPeer`（已确认保活）。

4. **中继建连 (`create_relay_and_serve`, `src/agent.rs:310-365`)**
   - 收到 `PunchHole` 时，Agent 主动生成一个 `Uuid::new_v4()` 作为中继会话标识（`initiate = true`）；收到 `RequestRelay` 时沿用控制端提供的 `rr.uuid`（`initiate = false`）。
   - **步骤 1（通知 hbbs）**：明文 TCP 连接 `hbbs:21116` 发送 `RelayResponse`（含对端 `socket_addr`；当 `initiate = true` 时同时带上 `uuid`、`relay_server`、`id`），发送完毕后立刻 `drop(rz)` 释放连接。
     - *关键细节*：此处**刻意不做 `secure_rendezvous`**，因为开源 `hbbs` 不会在该临时通知连接上进行 `KeyExchange`。
   - **步骤 2（接入 hbbr）**：TCP 连接 `hbbr:21117` 并发送 `RequestRelay(licence_key, uuid)`，等待 `hbbr` 将控制端与被控端两个 TCP 流桥接。

5. **身份握手与密钥协商 (`identity_handshake`, `src/agent.rs:368-429`)**
   - 生成本次会话的临时 Curve25519 密钥对 `(our_pk_b, our_sk_b)`。
   - 构造 `IdPk { id, pk: our_pk_b, kx_version: 1 }`，用 Agent 长期 Ed25519 私钥签名，包装成 `SignedId` 发给控制端。
   - 接收控制端发来的 `PublicKey { asymmetric_value, symmetric_value, kx_version }`：
     - 使用 `tcp::Encrypt::decode`（Curve25519 `box_::open`）解开对称密钥 `secretbox::Key`。
     - 调用 `stream.set_negotiated_key(key, false, &KxTranscript { ... })` 启用加密（Agent 作为 responder，`is_initiator = false`）。

6. **登录校验与原始字节转发 (`serve_port_forward`, `src/agent.rs:432-599`)**
   - 生成 8 位随机 `salt` 和 6 位随机 `challenge`，发送 `Message::Hash` 给控制端。
   - 进入 5 分钟超时循环等待 `LoginRequest`（兼容官方客户端弹窗重试密码），期间顺带原样回显 `TestDelay`。
   - 密码验证 (`verify_password`)：比对 `SHA256(SHA256(password || salt) || challenge)`。若为空或错误，返回 `LoginResponse::Error("Empty Password" / "Wrong Password")` 并保持连接等待重试。
   - 类型校验：仅允许 `login_request::Union::PortForward(pf)`；若控制端未指明 `pf.host`/`pf.port`，回落到 `server.toml` 的 `forward_host`/`forward_port`。
   - 连接本机目标服务（默认 `127.0.0.1:22`，超时 3 秒），成功连接后回复 `LoginResponse::PeerInfo`（明确设置 `features.port_forward_mux = false`，让官方客户端也回退到非多路复用的原始字节通道）。
   - 调用 `stream.set_raw()`（关闭 RustDesk 变长帧头和外层 `Encrypt` 加密），然后调用 `run_forward` 在本机 `sshd` 与 `hbbr` 流之间全双工透传字节。

---

### 4.2 路径 B：控制端 Controller（`myssh [client.toml]`）执行流程

入口：`src/main.rs::main()` → `Config::load()` → `open_addr()` → `shell::interactive_shell()`

```mermaid
flowchart TD
    A[main -> parse_args: is_server=false] --> B[Config::load 读取并校验 client.toml]
    B --> C{open_addr: cfg.mode?}
    C -->|direct| D[直接返回 host:port]
    C -->|peer| E[client::open_port_forward]
    E --> F[绑定本地 TcpListener 127.0.0.1:0]
    F --> G[tokio::spawn 后台监听首个连接]
    F --> H[立即返回 127.0.0.1:随机端口]
    D & H --> I[spawn_blocking -> shell::interactive_shell]
    I --> J[ssh::connect_session TCP 连 addr]

    J -.触发本地 accept.-> K[后台任务 accept 本地连接]
    K --> L[connect_and_login -> connect_peer_stream]
    L --> M[TCP 连 hbbs:21116 + 可选 secure_rendezvous]
    M --> N[发 PunchHoleRequest conn_type=PORT_FORWARD, force_relay=true]
    N --> O{收到 hbbs 回复?}
    O -->|RelayResponse| P[create_relay 连 hbbr:21117]
    O -->|PunchHoleResponse| Q[request_relay 最多3次向 hbbs 要中继 -> create_relay]
    P & Q --> R[secure_peer: 验签 SignedId, 发 PublicKey, 开启会话加密]
    R --> S[select 循环: 收 Hash 发 LoginRequest, 同时缓存本地 SSH 早到字节]
    S --> T[收到 LoginResponse::PeerInfo]
    T --> U[stream.set_raw & 冲刷缓存字节]
    U --> V[run_forward 本地 TCP ↔ hbbr Stream 双向泵]

    J --> W[libssh2 handshake & userauth_password]
    W --> X[shell::run_shell: 申请 xterm-256color PTY & 开启 shell]
    X --> Y[RawMode::enter 切终端为 raw 模式]
    Y --> Z[循环: 非阻塞读 channel→stdout, select 轮询 stdin→channel]
    Z -->|EOF 或退出| AA[恢复阻塞模式, close channel, Drop 恢复终端]
```

#### 分步拆解

1. **配置加载与地址准备 (`src/config.rs`, `src/main.rs:105-121`)**
   - `Config::load` 解析 `client.toml` 并校验：
     - `mode = "peer"` 需要 `peer_id`、`id_server`、`ssh_user`（`relay_server` 为空时默认回落为 `id_server`）。
     - `mode = "direct"` 需要 `host`、`ssh_user`。
   - `open_addr`：
     - 若为 `direct`，直接返回 `"<host>:<port>"`。
     - 若为 `peer`，调用 `client::open_port_forward` 绑定 `127.0.0.1:0`，在后台 `tokio::spawn` 等待**首个**本地 TCP 连接，并立即返回 `"127.0.0.1:<随机端口>"`。

2. **后台隧道建立 (`connect_peer_stream`, `src/client.rs:161-261`)**
   - 当 `libssh2` 连接到本地临时端口后，后台任务 `accept` 并执行 `connect_and_login` → `connect_peer_stream`：
   - **步骤 1（连 hbbs）**：TCP 连接 `hbbs:21116`。若配置了 `key`（`hbbs` 的 Ed25519 公钥 base64），尽力执行 `secure_rendezvous` 与 `hbbs` 协商加密信道。
   - **步骤 2（发起打洞/中继请求）**：发送 `PunchHoleRequest { id: peer_id, nat_type: SYMMETRIC, conn_type: PORT_FORWARD, force_relay: true, licence_key }`。
   - **步骤 3（处理 hbbs 响应，12 秒超时）**：
     - **分支 1（直接收到 `RelayResponse`）**：Agent 已收到 `PunchHole` 并生成了 `uuid` 通知 `hbbs`，控制端直接调用 `create_relay` 连 `hbbr:21117` 发送 `RequestRelay(uuid, PORT_FORWARD)`。
     - **分支 2（先收到 `PunchHoleResponse`）**：校验错误码（`ID_NOT_EXIST`、`OFFLINE`、`LICENSE_MISMATCH`、`LICENSE_OVERUSE`），提取 `signed_id_pk` 和 `relay_server`；随后调用 `request_relay`（最多重试 3 次）向 `hbbs` 申请中继 `uuid`，得到 `RelayResponse` 后再调用 `create_relay` 连 `hbbr:21117`。
   - **步骤 4（端到端身份验证与密钥协商 `secure_peer`, `src/client.rs:445-512`）**：
     - 用配置里的 `key`（`hbbs` 公钥）验签 `signed_id_pk`，验证其 `id == peer_id` 并取出 Agent 的长期 Ed25519 公钥 `sign_pk`（防中间人伪造 Agent）。
     - 读取 Agent 发来的 `SignedId`，用 `sign_pk` 验签，取出 Agent 的临时 Curve25519 公钥 `their_pk_b` 与 `kx_version`。
     - 调用 `create_symmetric_key_msg(their_pk_b)`：生成临时 Curve25519 密钥对和随机 `secretbox::Key`，用 `box_::seal` 密封对称密钥，发送 `Message::PublicKey`。
     - 调用 `conn.set_negotiated_key(box_key, true, &KxTranscript { ... })`（Controller 作为 initiator，`is_initiator = true`）。
     - 若缺少 `key` 或验签失败，则回落发送空 `Message` / 空 `PublicKey` 进入非加密模式。

3. **PortForward 登录与早到字节缓存 (`connect_and_login`, `src/client.rs:100-158`)**
   - 在 `tokio::select!` 中同时处理中继流与本地 SSH 流：
     - 收到 Agent 的 `Message::Hash(salt, challenge)` 后，计算 `SHA256(SHA256(password || salt) || challenge)` 并发送 `LoginRequest(PortForward { host: remote_host, port: remote_port, multiplex: false })`。
     - **关键细节**：由于 `libssh2` 连上本地监听端口后会立刻发起 SSH 协议握手（发出客户端版本串），此时对端 RustDesk 登录尚未结束。因此循环会先将本地 TCP 读到的字节暂存在 `buffer` 中。
     - 收到 `LoginResponse::PeerInfo` 后跳出登录循环，调用 `stream.set_raw()`，将 `buffer` 中的早到字节通过 `stream.send_bytes` 冲刷出去，随后进入 `run_forward` 进行全双工字节泵转发。

4. **前台 SSH 交互终端 (`src/ssh.rs`, `src/shell.rs`)**
   - `main.rs` 通过 `tokio::task::spawn_blocking` 将阻塞式 `libssh2` 调用放到独立线程池运行，避免阻塞 Tokio 异步网络转发协程。
   - `ssh::connect_session` (`src/ssh.rs:10-23`)：
     - `TcpStream::connect(addr)`，开启 `TCP_NODELAY`，不设置短 `SO_RCVTIMEO`（避免 macOS 上触发 `EAGAIN / os error 35`）。
     - 执行 `sess.handshake()` 与 `sess.userauth_password(username, password)`。
   - `shell::run_shell` (`src/shell.rs:18-85`)：
     - 通过 `ioctl(STDOUT_FILENO, TIOCGWINSZ)` 获取终端行列（失败回落 `80×24`）。
     - 创建 channel，申请 `xterm-256color` PTY，启动 remote shell，并将 session 切为非阻塞模式 `sess.set_blocking(false)`。
     - `RawMode::enter()` 使用 `tcgetattr` + `cfmakeraw` + `tcsetattr` 将本地 TTY 切为 raw 模式，并利用 RAII `Drop` 保证任何路径退出时自动恢复原终端属性与 `fcntl` flags。
     - 读写循环：
       1. 非阻塞 `channel.read(&mut out_buf)` → 写入并 flush `stdout`；遇到 `WouldBlock / EAGAIN`（兼容 Linux 11 与 macOS 35）忽略。
       2. `stdin_ready(5)`（基于 `libc::select`，5ms 超时）检测本地输入可读 → 读取 `stdin` 并循环写满到 `channel`（遇 `EAGAIN` 短暂 `sleep(2ms)` 重试）。
       3. 当本地 stdin EOF（发 `send_eof`）或远程 `channel.eof()` 时退出循环，切回阻塞模式并关闭 channel。

---

## 5. 端到端完整交互时序图

```mermaid
sequenceDiagram
    autonumber
    participant SSH as Controller 前台<br/>(libssh2 / shell.rs)
    participant Cli as Controller 后台<br/>(client.rs)
    participant Hbbs as hbbs<br/>(21116)
    participant Hbbr as hbbr<br/>(21117)
    participant Agt as Agent<br/>(agent.rs)
    participant Sshd as 远程本机 sshd<br/>(127.0.0.1:22)

    Note over Agt,Hbbs: 阶段 1：Agent 注册与心跳（UDP 21116）
    Agt->>Hbbs: UDP RegisterPk (id, machine_uid, Ed25519 pk)
    Hbbs-->>Agt: UDP RegisterPkResponse (OK)
    loop 每 15 秒
        Agt->>Hbbs: UDP RegisterPeer (id)
        Hbbs-->>Agt: UDP RegisterPeerResponse
    end

    Note over SSH,Cli: 阶段 2：Controller 启动
    Cli->>Cli: TcpListener::bind("127.0.0.1:0")
    SSH->>Cli: TCP Connect 127.0.0.1:<随机端口>
    SSH->>Cli: 发送 SSH Client Banner (被 Cli 暂存进 buffer)

    Note over Cli,Agt: 阶段 3：信令与中继配对（force_relay）
    Cli->>Hbbs: TCP Connect + [可选] KeyExchange
    Cli->>Hbbs: PunchHoleRequest (peer_id, PORT_FORWARD, force_relay=true)
    Hbbs->>Agt: UDP PunchHole (或 RequestRelay)
    Agt->>Hbbs: 明文 TCP RelayResponse (uuid, relay_server, socket_addr)
    Hbbs-->>Cli: TCP RelayResponse (uuid, relay_server, signed_id_pk)
    Agt->>Hbbr: TCP RequestRelay (uuid, licence_key)
    Cli->>Hbbr: TCP RequestRelay (uuid, peer_id, PORT_FORWARD, licence_key)
    Note over Cli,Agt: hbbr 按 uuid 桥接两端 TCP 流

    Note over Cli,Agt: 阶段 4：端到端加密握手与 PortForward 认证
    Agt->>Cli: SignedId (Ed25519 签名 {id, 临时 box_pk, kx_version=1})
    Cli->>Cli: 用 hbbs key 验签 signed_id_pk → 再验签 SignedId
    Cli->>Agt: PublicKey (临时 box_pk, box_seal(secretbox_key), picked_kx)
    Note over Cli,Agt: 双方调用 set_negotiated_key 开启 secretbox 加密
    Agt->>Cli: [加密] Hash (salt, challenge)
    Cli->>Agt: [加密] LoginRequest (password_digest, PortForward host:port, mux=false)
    Agt->>Sshd: TCP Connect 127.0.0.1:22
    Agt->>Cli: [加密] LoginResponse (PeerInfo, port_forward_mux=false)

    Note over SSH,Sshd: 阶段 5：切换原始字节透传与 SSH 交互
    Cli->>Cli: stream.set_raw() + 冲刷 buffer 中的 SSH Banner
    Agt->>Agt: stream.set_raw()
    SSH<-->Sshd: 经 Cli ↔ hbbr ↔ Agt 透传原始 SSH 加密流 (PTY + Raw 终端)
```

---

## 6. 底层网络与加密机制剖析（`hbb/rd_net`）

### 6.1 变长帧头编解码（`hbb/rd_net/src/bytes_codec.rs`）

在未调用 `set_raw()` 之前，RustDesk TCP 流使用 1~4 字节的变长小端帧头，首字节低 2 位标识帧头字节数 `head_len = (src[0] & 0x3) + 1`，其余高位右移 2 位为负载长度（最大支持 `0x3FFF_FFFF` ≈ 1GB）：

| 负载长度范围 | 帧头字节数 | 标志位（低 2 bit） |
| :--- | :--- | :--- |
| `<= 0x3F` (63 B) | 1 字节 | `0b00` |
| `<= 0x3FFF` (16 KB) | 2 字节 | `0b01` |
| `<= 0x3FFFFF` (4 MB) | 3 字节 | `0b10` |
| `<= 0x3FFF_FFFF` (1 GB) | 4 字节 | `0b11` |

- 安全防护：解码帧头时预分配上限被钳制在 `MAX_PREALLOCATED_PAYLOAD_LEN`（256 KB），防止恶意超大帧头导致 OOM。
- **进入 `raw` 模式后**：`BytesCodec::set_raw()` 将 `self.raw = true`，编解码器不再读写长度前缀，直接把收发字节原样透传。

### 6.2 会话加密与 KX v0 / v1（`hbb/rd_net/src/tcp.rs`）

`FramedStream` 持有一个 `Option<Encrypt>`，在收发帧时使用 `libsodium` 的 `crypto_secretbox`（XSalsa20-Poly1305），Nonce 由递增的 64 位序列号（小端序写入前 8 字节，其余补 0）构成：

- **KX Version 0**：双向共用同一个 `secretbox::Key`，各自维护发送序号 `self.1` 和接收序号 `self.2`。
- **KX Version 1（当前默认 `KX_VERSION_LATEST = 1`）**：
  - 使用 BLAKE2b（`generichash`）以主密钥 `key` 作为 keyed hash，混合上下文 `"rdkx-spl"`、方向字节（`1`=initiator / `2`=responder）、`advertised`、`picked`、`initiator_pk`、`responder_pk` 派生出**两个独立方向子密钥**。
  - 发起方（Controller）用 `initiator` 密钥发送、`responder` 密钥接收；响应方（Agent）相反，实现与 Noise 协议类似的双向密钥隔离与握手抄本绑定。

### 6.3 为什么 `set_raw()` 会清除 `Encrypt`？

观察 `hbb/rd_net/src/tcp.rs:166-169`：
```rust
pub fn set_raw(&mut self) {
    self.0.codec_mut().set_raw();
    self.2 = None;
}
```
在 RustDesk 的 `PORT_FORWARD` 原始管道模式下：
1. RustDesk 帧边界（`BytesCodec` 长度前缀）被关闭，变为无边界 TCP 字节流；而 `secretbox` 是按帧认证加密（AEAD）的，没有帧边界就无法逐帧解密。
2. 因此 `set_raw()` 会同时关闭帧头与 RustDesk 自身的 `Encrypt` 加密——外层会话加密仅用于保护 `Hash` / `LoginRequest` / `LoginResponse` 等认证阶段；认证通过后的实际业务数据（SSH 流量）由上层 SSH 协议自身提供端到端加密保护。

---

## 7. 关键设计要点与排查线索

| 主题 | 实现细节 | 涉及文件 |
| :--- | :--- | :--- |
| **为何 `spawn_blocking` 跑 SSH** | `ssh2`（libssh2）和 `libc::select`/终端操作都是同步阻塞/系统调用，放在 `spawn_blocking` 线程池中可防止阻塞 Tokio 异步运行时里的本地端口转发协程。 | `src/main.rs:144` |
| **本地隧道只接受首个连接** | `client::open_port_forward` 里 `listener.accept().await` 只执行一次（非循环），专服务于本次单次交互式 SSH 会话，连接断开后任务自然结束。 | `src/client.rs:75-93` |
| **单线程兼容官方 RustDesk 客户端** | Agent 回复 `Empty Password`/`Wrong Password` 时不断开流并刷新 5 分钟超时；回复 `PeerInfo` 时显式声明 `port_forward_mux = false`，避免官方客户端走多路复用子协议。 | `src/agent.rs:495-583` |
| **UUID 与机器绑定** | Agent 注册 `RegisterPk` 使用 `machine_uid::get()`，保证与同主机上曾运行过的 RustDesk 保持 `id ↔ uuid` 一致；若更换机器复用同一 `id`，`hbbs` 会返回 `UUID_MISMATCH`。 | `src/hbb/util.rs:24-33`, `src/agent.rs:668-699` |
| **跨平台 EAGAIN 处理** | 非阻塞 `libssh2` 读写与 `select` 同时识别 `WouldBlock`、`TimedOut`、`Interrupted` 及原始 errno `11`（Linux）和 `35`（macOS）。 | `src/ssh.rs:26-31` |
| **终端状态安全恢复** | `RawMode` 通过 `Drop` 恢复 `termios` 与 `fcntl` flags；非 TTY（如管道输入）下自动降级为 no-op。 | `src/shell.rs:87-138` |

---

## 8. 代码优化评审（可执行清单）

> 评审基线：全部源码约 2850 行；`cargo clippy --all-targets` 无 error、5 条 warning；`cargo test` 25 个单测（`myssh` 13 + `rd_net` 12）全部通过。
> 下列条目按「影响面」排序，P0 = 数据丢失 / 安全 / 卡死，P1 = 稳定性与首连体验，P2 = 可维护性与功耗，P3 = 工程规范。

### 8.1 P0：正确性与安全

#### (1) Agent 侧 `run_forward` 未处理半关闭，与客户端实现不对称

```626:647:src/agent.rs
async fn run_forward(
    forward: &mut Framed<TcpStream, BytesCodec>,
    stream: &mut Stream,
) -> Result<()> {
    loop {
        tokio::select! {
            res = forward.next() => {
                match res {
                    Some(Ok(bytes)) => stream.send_bytes(bytes.into()).await?,
                    _ => break,
                }
            }
            res = stream.next() => {
                match res {
                    Some(Ok(bytes)) => forward.send(bytes.freeze()).await?,
                    _ => break,
                }
            }
        }
    }
    Ok(())
}
```

`client::run_forward`（`src/client.rs:511-570`）已经用 `local_open` / `remote_open` 双标志做了「单向 EOF 不拆整条桥」的处理，而 Agent 侧仍是最朴素的版本：任一方向读到 EOF/错误即 `break` 并 drop 两条流。

后果：客户端 `shutdown(SHUT_WR)`（HTTP 式「发完请求等响应」）后 Agent 立即拆桥，**反方向响应字节全部丢失**——正是客户端注释里记录的「实测 174B → 0B」缺陷，只是换到了 Agent 侧。此外也无字节统计、无读错误/写失败区分。

**建议**：新增 `src/pump.rs`，把双标志 + `shutdown()` 传播的转发逻辑抽成一份公共实现，`client` 与 `agent` 共用；`client::run_forward` 顺带提供 `ForwardStats`，Agent 侧也能记录流量。

#### (2) Agent 密码校验无失败次数限制，且失败会重置 5 分钟窗口

```509:531:src/agent.rs
                        if lr.password.is_empty() {
                            ...
                            deadline = Instant::now() + Duration::from_secs(5 * 60);
                            continue;
                        }
                        if !verify_password(&opts.password, &salt, &challenge, &lr.password) {
                            ...
                            send_login_error(&mut stream, "Wrong Password").await?;
                            deadline = Instant::now() + Duration::from_secs(5 * 60);
                            continue;
                        }
```

`deadline` 在每次失败后都被重置，等价于**永久登录窗口**。持握手连接的攻击者可以对 `server.toml` 的密码做无限次在线爆破；而该密码在 peer 模式下等价于「Agent 可达的任意 host:port」的通行证（见 `main.rs:156-162` 的 `warn_shared_target_access` 警告）。

**建议**：加入失败计数与指数退避（如 5 次后 1s/2s/4s…，达到 20 次直接断开），并且**不要**在失败路径重置 `deadline`；「为官方客户端保留重输密码机会」的需求可用「每连接最多 N 次」而非「无限延长」来满足。

#### (3) `ssh.rs` 建连与握手全程无超时，可能永久挂死

```12:26:src/ssh.rs
pub fn connect_session(addr: &str, username: &str, password: &str) -> Result<Session> {
    let tcp = TcpStream::connect(addr).with_context(|| format!("tcp {addr}"))?;
    tcp.set_nodelay(true)?;
    let mut sess = Session::new()?;
    sess.set_tcp_stream(tcp);
    sess.handshake()?;
    sess.userauth_password(username, password)?;
```

`TcpStream::connect` 无超时；`handshake()` / `userauth_password()` 也未调 `Session::set_timeout`。当对端「TCP 已 accept 但永不下发 banner」（隧道半通、hbbr 桥接异常都属此类）时，`spawn_blocking` 线程会永久阻塞，进程既不报错也不恢复。

**建议**：
- 用 `TcpStream::connect_timeout()`（或 `to_socket_addrs` 后逐个 `connect_timeout`）包住建连；
- 握手 + 认证阶段 `sess.set_timeout(15_000)`，认证成功后再 `set_timeout(0)` 复原——这样既避免 macOS 上短 `SO_RCVTIMEO` 干扰交互式会话（见 `ssh.rs:13-15` 注释），又能让握手阶段有限可退。

### 8.2 P1：稳定性与首连体验

#### (4) `connect_and_login` 的早到字节缓存无上限

```140:191:src/client.rs
    let mut buffer = Vec::new();
    ...
            res = forward.next(), if !local_eof => {
                if let Some(Ok(bytes)) = res {
                    buffer.extend(bytes);
                } else {
                    local_eof = true;
                }
            }
```

登录窗口最长 18s（Agent 侧甚至 5 分钟），期间本地客户端可持续灌数据，`buffer` 无上限增长。默认只监听 `127.0.0.1` 风险有限，但 `forward_only` 若配置 `bind = "0.0.0.0"` 就是可远程触发的 OOM 点。

**建议**：设上限（建议 64KB～256KB，与 `MAX_PREALLOCATED_PAYLOAD_LEN` 同量级），超限 `bail!("early data too large")` 并记录日志。

#### (5) `request_relay` 的重试可能累计空等 54s+，且缺少总 deadline

`client.rs:400` 的 `next_rendezvous(&mut socket, CONNECT_TIMEOUT)`（18s）× 3 次重试，最坏 54s+。这段发生在 `connect_and_login` 的 `login_timeout` 计时**之前**，而纯 shell 路径（`open_port_forward`）没有外层 timeout 兜底，用户会看到长时间无输出的卡顿。

**建议**：等待 relay 响应用 3～5s 级短超时；给整个 `request_relay` 叠加一个总 deadline（如 15s），耗尽即返回 `last_err`。

#### (6) `next_rendezvous` 把「连接断开」误报成「超时」

```573:590:src/client.rs
async fn next_rendezvous(conn: &mut Stream, ms: u64) -> Option<RendezvousMessage> {
    for _ in 0..2 {
        if let Some(Ok(bytes)) = conn.next_timeout(ms).await {
```

`Some(Err(e))`（真实断开）与 `None`（超时）被折叠成同一返回值，调用方 `else { continue }` 会一路转到 12s deadline 才报 `punch/relay timeout`，掩盖真实原因。

**建议**：返回 `Result<Option<RendezvousMessage>>`，把 IO 错误直接上抛；顺带把「跳过 KeyExchange」的帧数上限由固定 2 帧改为可配置或循环读取剩余时间。

#### (7) Agent 启动瞬间会连发两次 `RegisterPk`

```209:225:src/agent.rs
            _ = timer.tick() => {
                let expired = last_register_resp
                    .map(|x| x.elapsed().as_millis() as i64 >= REG_INTERVAL)
                    .unwrap_or(true);
```

`tokio::time::interval` 的**首个 tick 立即就绪**，此时 `last_register_resp == None` → `expired == true` → 紧接着又发一次 `RegisterPk`。hbbs 侧有 `TOO_FREQUENT` 限频保护，容易被判频繁注册。

**建议**：`last_register_resp` 初始化为 `Some(Instant::now())`，或在进入 `select!` 前先 `timer.tick().await` 消耗掉首帧。

#### (8) `connect_and_login` 返回的 `Option` 永远为 `Some`（死分支）

```198:203:src/client.rs
    if !buffer.is_empty() {
        stream.send_bytes(buffer.into()).await?;
    }
    Ok(Some(stream))
```

函数内无任何 `Ok(None)` 路径，导致 `open_port_forward` 的 `Ok(None) => log::warn!("port forward login aborted")`（`client.rs:112`）与 `serve_one` 的 `None => Ok(ForwardStats::default())`（`forward.rs:200`）均不可达。

**建议**：签名收敛为 `Result<Stream>`，同步删除上述 3 处分支；若确实需要「本地先断开」的信号，应显式返回独立枚举而非 `Option`。

#### (9) `secure_rendezvous` 会吞掉非 `KeyExchange` 的首帧

```601:642:src/client.rs
    let first = match timeout(KX_PROBE_TIMEOUT, conn.next()).await { ... };
    if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&first) {
        if let Some(rendezvous_message::Union::KeyExchange(ex)) = msg_in.union {
```

若 hbbs 首帧不是 `KeyExchange`，该帧被丢弃后函数返回 `Ok(false)`。当前协议下风险低（hbbs 不会主动先发业务帧），但把已读帧回传给调用方（`Result<(bool, Option<Bytes>)>`）更稳妥，也便于未来兼容。

### 8.3 P2：性能与可维护性

| 位置 | 现状 | 建议 |
| :--- | :--- | :--- |
| `src/main.rs:193` | `client::probe_kx(&tunnel).await` 在 `bind_all` **之前**串行执行，启动最多多等 1.5s + 一次 DNS | 改为 `tokio::spawn` 预热，与端口绑定并行；结论写入 `OnceCell` 本身即是并发安全的 |
| `src/shell.rs:70` | `stdin_ready(5)` → 空闲时 200 次/秒唤醒，笔记本上明显耗电 | 提到 20～50ms：`select` 一旦可读立刻返回，**按键延迟不受影响**，只是降低空闲唤醒 |
| `src/shell.rs` 全文 | 无 `SIGWINCH` 处理，窗口缩放后远端 `cols/rows` 不更新 | 申请 PTY 后注册 `SIGWINCH`，`ioctl(TIOCGWINSZ)` 重新取值并 `channel.request_pty()` 或发 `window-change`，`vim`/`top` 才正常 |
| `src/forward.rs:190` | 本地 accept 得到的 socket 未 `set_nodelay(true)`（`serve_direct` 只给远端设了） | `Framed::new(sock, ...)` 前补 `let _ = sock.set_nodelay(true);`，交互首包更快 |
| `src/main.rs:184` + `src/config.rs:194` | `forward_rules()` 被解析两次（`validate()` 内一次、`main` 内一次），每次都做 `to_socket_addrs` | `validate()` 返回 `Vec<ForwardRule>` 或把结果缓存进 `Config`，避免重复 DNS |
| `src/forward.rs:98-109` | `select!` 中「all forward listeners ended」分支几乎不可达（`accept_loop` 是无限循环），仅 panic 时触发 | 简化为直接 `tokio::signal::ctrl_c().await`；若想感知任务异常，改 `futures::future::select_all(handles)` 取首个结束者 |
| `hbb/rd_net/src/socket_client.rs:69-78` | `new_udp_for` 每次先做 1s TCP 探测再断开，仅为判断地址族 | 直接 `lookup_host` 取首个地址后按 `is_ipv4()` 选绑定地址，省掉一次额外连接 |
| `hbb/rd_net/src/bytes_codec.rs` raw 模式 | raw 下 `split_to(len)` 后 `Encrypt` 已关闭，仍有一次缓冲拷贝 | 属可接受开销；若压测出现瓶颈，可让 raw 分支直接换用 `tokio_util::codec::BytesCodec` |

### 8.4 P3：工程规范

1. **`machine-uid` 使用 git 分支依赖**（`Cargo.toml:22`）：构建不可复现、离线环境易失败。建议固定 `rev = "..."` 或 vendor 到仓库内。
2. **clippy 5 条 warning（机械修复）**：
   - `hbb/rd_net/src/bytes_codec.rs:26` 缺 `impl Default for BytesCodec`；
   - `hbb/rd_net/src/tcp.rs:166` `if let Ok(res) = ... { res } else { None }` → `timeout(...).await.unwrap_or_default()`；
   - `hbb/rd_net/src/tcp.rs:284` `Error::new(ErrorKind::Other, ..)` → `std::io::Error::other(..)`；
   - `src/agent.rs:743-744` 对 `sk.0` / `pk.0` 的多余 `&`（`needless_borrows_for_generic_args`）。
3. **`main.rs:40` 用 `bail!("")` 表达 help 正常退出**，再由 `main` 判断空消息。建议引入 `enum Cmd { Help, Server(PathBuf), Client(PathBuf) }`，`parse_args` 直接返回它，消除"用错误表示成功"的隐式约定。
4. **`src/agent.rs:465` 的 `forward_addr` 初值必定被第 553 行覆盖**，可去掉初值改用 `Option`/直接在内层构造；`deadline` 相关比较建议改用 `Duration` 直接比（`last_register_sent.elapsed() >= Duration::from_secs(3)`），避免 `as_millis() as i64` 的强转与溢出型比较。
5. **`generate_id` / `random_alnum` 用 `% 62` 取模**（`src/agent.rs:754, 773`）存在轻微模偏。改用 `rand::Rng::gen_range(0..len)` 更规范（不影响安全性，但避免 reviewer 反复质疑）。
6. **`hbb/rd_net/src/tcp.rs:95-113` 的 `FramedStream::new`** 只在全部候选地址失败后 `bail!`，`ResultType<Self>` 里未保留各候选错误；排障时难以看出是 DNS 失败还是全部超时。建议收集 `Vec<String>` 后一并写入错误消息。

### 8.5 建议实施顺序

| 优先级 | 条目 | 理由 |
| :--- | :--- | :--- |
| P0 | (1) Agent 半关闭、(2) 爆破防护、(3) SSH 超时 | 数据丢失 / 安全 / 进程卡死 |
| P1 | (4) buffer 上限、(5) relay 超时收敛、(7) 重复注册 | 稳定性与首次连接成功率 |
| P2 | (6)(8)(9) 与 8.3 表 | 可维护性、功耗、延迟 |
| P3 | 8.4 全部 | 构建可复现与整洁度 |

> 统一转发实现（条目 1）会同时消除 `client.rs` 与 `agent.rs` 的重复代码，建议作为该批次的第一项落地，其余修复可在其上叠加。

---

## 9. 实际修复记录

### 9.1 已完成

| 条目 | 修复方式 | 涉及文件 |
| :--- | :--- | :--- |
| (1) Agent 半关闭丢数据 | 新增 `src/pump.rs`，`client` 与 `agent` 共用同一份双标志转发实现；Agent 侧同时获得流量统计日志 | `src/pump.rs`（新增）、`src/client.rs`、`src/agent.rs`、`src/forward.rs` |
| (2) 密码在线爆破 | 登录窗口固定为 `LOGIN_WINDOW`（不再随失败重置）；失败计数上限 `MAX_LOGIN_FAILURES = 5`；每次失败指数退避 1/2/4/8s | `src/agent.rs` |
| (3) SSH 建连无超时 | 新增 `connect_tcp_with_timeout()`（10s，逐地址尝试并汇总失败原因）；握手/认证阶段 `set_timeout(15s)`，认证后 `set_timeout(0)` 复原 | `src/ssh.rs` |
| (4) 早到字节无上限 | 新增 `MAX_EARLY_DATA = 256KB`，超限直接失败 | `src/client.rs` |
| (5) relay 重试累计 54s+ | 单次响应窗口 `RELAY_RESPONSE_TIMEOUT = 5s`，整体 `RELAY_TOTAL_TIMEOUT = 15s` 兜底 | `src/client.rs` |
| (6) 断开被误报为超时 | `next_rendezvous` 改为返回 `Result<Option<_>>`，IO 错误上抛 | `src/client.rs` |
| (7) 启动连发两次 `RegisterPk` | 消费 `interval` 首个 tick，并按「距上次发送」判断保活周期 | `src/agent.rs` |
| (8) `Option` 死分支 | `connect_and_login` 收敛为 `Result<Stream>`，删除 3 处不可达分支 | `src/client.rs`、`src/forward.rs` |
| (9) 吞掉非 KeyExchange 首帧 | `secure_rendezvous` 返回 `(bool, Option<Bytes>)`，残留帧经 `pending` 交给 `next_rendezvous` 优先消费 | `src/client.rs` |
| P2 probe_kx 串行 | 改为 `tokio::spawn` 后台预热，与端口绑定并行 | `src/main.rs` |
| P2 5ms 空转 | 自适应轮询：活动时 1ms，空闲逐级放大到 15ms | `src/shell.rs` |
| P2 无 SIGWINCH | 注册 `SIGWINCH`，缩放时 `request_pty_size` 同步远端 PTY | `src/shell.rs` |
| P2 socket 未 nodelay | peer 模式本地 socket、direct 模式本地 socket、agent 侧到 sshd 的连接都开启 `TCP_NODELAY` | `src/forward.rs`、`src/agent.rs` |
| P2 配置解析两遍 | `Config::load` 返回 `(Config, Vec<ForwardRule>)`，校验改为 `validate_with(&rules)` | `src/config.rs`、`src/main.rs` |
| P2 不可达 select 分支 | 改用 `JoinSet`，任一监听任务退出即整体停止 | `src/forward.rs` |
| P3 git 依赖未固定 | `machine-uid` 固定到 `rev = 381ff57` | `Cargo.toml` |
| P3 clippy 5 条告警 | 全部修复（`Default`、`unwrap_or_default`、`Error::other`、多余借用、未用 import） | 多处 |
| P3 `bail!("")` 表成功 | 引入 `enum Cmd { Help, Server, Client }` | `src/main.rs` |
| P3 死初值 / i64 强转 | 去掉 `forward_addr` 初始值；`Duration` 直接比较 | `src/agent.rs` |
| P3 `% 62` 模偏 | 改用 `Rng::gen_range`（拒绝采样） | `src/agent.rs` |
| P3 建连错误无细节 | `FramedStream::new` 汇总各候选地址的失败原因 | `hbb/rd_net/src/tcp.rs` |

### 9.2 刻意未改

| 条目 | 原因 |
| :--- | :--- |
| `socket_client::new_udp_for` 的 1s TCP 探测 | 该探测用于在 AAAA/A 多记录中挑选**真正可达**的地址族。本机 IPv6 不通时会直接采用 DNS 首条地址，导致 UDP 注册静默失败。已补注释说明取舍。 |
| `bytes_codec` raw 模式的一次拷贝 | 属可接受开销，且改动会牵涉 `Encrypt` 生命周期；如需优化应单独压测评估。 |

### 9.3 验证结果

- `cargo clippy --all-targets`：**0 warning**（修复前 5 条）。
- `cargo test`：**16 passed**（`myssh`，含新增 3 个 pump 测试）+ **12 passed**（`rd_net`）。
- 新增回归测试 `pump::tests::half_close_keeps_reverse_direction_alive`：模拟「客户端发完请求即 `shutdown(SHUT_WR)`」，断言反向响应完整返回。已做反向验证——把转发逻辑改回「单向 EOF 即拆桥」后该测试失败（响应长度为 0），确认它能真正锁住这个历史缺陷。
- `cargo build --release` 在沙箱内因 `libsodium-sys` 需写工作区外临时目录而失败，属环境限制；`cargo build`（debug）正常。
