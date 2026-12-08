# 端口映射设计（一期）

> 状态：**已实现**（方案 A：监听循环 + 每连接独立隧道）。
> 决策：仅 `client.toml` 配置、不改 Agent。
> 实现文件：`src/forward.rs`（新）、`src/config.rs`、`src/client.rs`、`src/main.rs`。

---

## 1. 目标

现状：`myssh` 一次运行只服务**一个**本地临时端口（`127.0.0.1:0`），且只 `accept` **一次**
（`src/client.rs:54-89`），端口随机、用完即弃、只给内置 SSH shell 用。

一期目标：把被控端（Agent 视角）的 TCP 端口映射到控制端本地端口，可多规则、可常驻，
不影响现有交互式 SSH 行为。

```toml
[[forward]]
name = "web"
listen = "127.0.0.1:8080"     # 本地
remote_host = "127.0.0.1"     # 被控端视角的目标
remote_port = 80
```

```bash
# 本地浏览器访问 http://127.0.0.1:8080 → 经 hbbs/hbbr → Agent → 被控端 127.0.0.1:80
./scripts/run.sh
```

### 范围

| 做 | 不做（一期） |
|---|---|
| `[[forward]]` 声明式映射，进程启动即常驻监听 | CLI `-L` / `-N` 参数 |
| 每条本地连接独立走一次 PORT_FORWARD 隧道 | 隧道预热池、`port_forward_mux` 多路复用 |
| `forward_only` 只跑映射不起 shell；默认与 shell 共存 | SOCKS5、`-R` 反向映射、UDP |
| 保留现有 `mode` / `peer_id` / `remote_*` 的 SSH shell 行为 | Agent 侧目标白名单（见第 7 节风险） |
| 启动阶段完成全部绑定，端口冲突直接失败退出 | 运行期动态增删规则 |

---

## 2. 现有结构的关键约束

这些约束决定了方案上限，逐条来自代码：

| 约束 | 代码位置 | 影响 |
|---|---|---|
| 只 `accept` 一次，然后绑到单条中继 | `src/client.rs:64-84` | 必须改成「监听循环 + 每连接一个任务」 |
| 每个中继连接 = 一次完整握手（PunchHole → hbbr → SignedId → LoginRequest） | `src/client.rs:92-158`、`src/agent.rs:314-440` | 新连接有额外 RTT 延迟（约 0.3–1s） |
| 登录成功即 `set_raw()`，之后是无帧头原样字节 | `src/client.rs:151-157`、`hbb/rd_net/src/tcp.rs:115-119` | 一条中继流只能服务一个 TCP 连接，**不能复用** |
| Agent 回 `port_forward_mux = false` | `src/agent.rs:576-590` | 明确走 1:1 raw；mux 协议（`PortForwardChannel`）暂未启用 |
| Agent 接受任意 `pf.host:pf.port` 作为目标 | `src/agent.rs:545-557` | 映射功能「白送」，但同时是安全面扩大点 |
| 早到字节已缓存（SSH banner 问题） | `src/client.rs:146-157` | 通用 TCP 同样需要，可直接复用 |

**结论**：一期只需控制端改造，`src/agent.rs` 零改动。

---

## 3. 方案选型

| 方案 | 每新连接开销 | 改动面 | 首包延迟 | 结论 |
|---|---|---|---|---|
| **A. 每连接一条中继**（监听循环） | 重新 PunchHole + 登录 | 仅控制端 | 高（0.3–1s） | ✅ 一期采用 |
| A+. 隧道预热池 | 取已登录空闲隧道 | 仅控制端 | 低（~0） | 二期可选优化 |
| B. 启用 `port_forward_mux` | 同一条流上开 channel | 控制端 + Agent | 低 | 二期；SOCKS5 的前置 |
| C. 本地 SOCKS5 动态代理 | 依赖 A / B | 控制端（+白名单） | 取决于上游 | 三期 |

---

## 4. 数据流

```mermaid
sequenceDiagram
    autonumber
    participant LC as 本地客户端
    participant LS as listener(规则 web)
    participant HB as hbbs 21116
    participant HR as hbbr 21117
    participant AG as Agent
    participant TG as 目标 127.0.0.1:80
    LC->>LS: TCP connect 127.0.0.1:8080
    LS->>LS: try_acquire 信号量（满则立即断开）
    LS->>HB: PunchHoleRequest PORT_FORWARD force_relay
    HB->>AG: PunchHole
    AG->>HB: RelayResponse uuid
    HB-->>LS: RelayResponse uuid
    LS->>HR: RequestRelay uuid
    AG->>HR: RequestRelay uuid
    HR->>HR: 按 uuid 桥接两条 TCP
    LS->>AG: SignedId / PublicKey 协商会话密钥
    LS->>AG: LoginRequest PortForward host=127.0.0.1 port=80
    AG->>TG: TCP connect
    AG-->>LS: PeerInfo，双方 set_raw
    LC<->>TG: 原始字节 listener ↔ hbbr ↔ agent
```

一条本地连接 = 一条中继连接 = 一次完整握手。

---

## 5. 配置设计

`client.toml` 现有字段**一字不改**，仅新增：

```toml
# ── 新增：端口映射 ──
forward_only = false              # true = 只做映射，不进入 SSH shell
forward_concurrency = 8           # 单条规则最大并发连接，满了立刻拒绝
forward_connect_timeout = 18000   # 单连接建隧道 + 登录超时（毫秒）

[[forward]]
name = "web"                      # 可选，仅日志 / 启动打印用
listen = "127.0.0.1:8080"         # 也接受 "8080"（默认 127.0.0.1）、"[::1]:8080"
remote_host = "127.0.0.1"         # 被控端视角的目标
remote_port = 80

[[forward]]
name = "mysql"
local_port = 13306                # listen 的等价写法，二者取一
bind = "127.0.0.1"
remote_host = "10.0.0.12"
remote_port = 3306
```

### 校验规则（落在 `Config::validate`）

- `forward_only = true` 且 `[[forward]]` 为空 → 配置错误。
- 每条规则必须 `remote_port > 0`；`remote_host` 缺省 `127.0.0.1`。
- `listen` 与 `bind` + `local_port` 二选一，同时写视为错误。
- `local_port = 0` 允许，启动时打印内核分配的真实端口。
- 跨规则 `listen` 去重，重复即启动失败。
- **不默认 `0.0.0.0`**：对外暴露必须显式书写。
- `mode = "peer"` 下 `peer_id` / `id_server` 的既有校验对映射同样生效。
- `mode = "direct"` 时映射退化为纯本地 TCP 转发（`accept → connect`），零额外成本。

`server.toml` 完全不动。

---

## 6. 实现设计

### 6.1 启动流程

```mermaid
flowchart TD
    A[main: 读 client.toml] --> B[forward::bind_all<br/>fail-fast 绑定全部端口 + 打印映射表]
    B --> C{forward_only?}
    C -->|true| D[Forwards::serve 常驻<br/>等 Ctrl-C]
    C -->|false| E[spawn Forwards::serve 后台]
    E --> F[open_addr → 现有 SSH shell]
```

启动打印（`local_port = 0` 时显示内核实际分配的端口）：

```
myssh port forwards:
  #  name             listen                  -> target (agent side)
  1  web              127.0.0.1:8080          -> 127.0.0.1:80
  2  mysql            127.0.0.1:51640         -> 10.0.0.12:3306
[WARN myssh] agent has no target whitelist; anyone with the server.toml password can reach any host:port the agent can
[INFO myssh::forward] forward web listening on 127.0.0.1:8080 -> 127.0.0.1:80 (agent side, max 8 conns)
[INFO myssh] SSH wf@127.0.0.1:51641
```

### 6.2 内部结构

```text
enum Connector { Peer(TunnelOpts), Direct }

struct TunnelOpts { peer_id, password, id_server, relay_server, key, kx_enabled: OnceCell<bool> }
struct Target     { host: String, port: i32 }

struct RuleRuntime { rule: ForwardRule, sem: Arc<Semaphore>, limit: usize }

// 两段式：绑定与运行分离，保证端口冲突在启动阶段暴露
bind_all(rules, concurrency) -> Forwards:      // fail-fast
    for rule in rules: TcpListener::bind(rule.listen)?
    打印映射表（此时 local_port=0 已换成内核分配的端口）
Forwards::serve(connector, connect_timeout_ms):
    spawn(accept_loop(listener, rt, connector, connect_timeout_ms)) for each rule
    select { signal::ctrl_c(), 全部 accept 循环结束 } → abort 全部

accept_loop:
    loop {
        let (sock, peer) = accept().await?;
        let permit = sem.try_acquire_owned() else { warn(限速); drop(sock); continue };
        spawn(async move {
            let _permit = permit;
            match connector {
                Direct => serve_direct(sock, target),        // 双向 copy + shutdown 传递半关闭
                Peer(t) => { 先 Framed，再 connect_and_login 带超时；Ok(Some) => run_forward }
            }
        })
    }
```

### 6.3 改动清单（已落地）

| 文件 | 内容 |
|---|---|
| `src/config.rs` | `ForwardRule`；`forwards` / `forward_only` / `forward_concurrency` / `forward_connect_timeout`；`listen` 与 `bind`+`local_port` 两种写法归一化；解析、去重、端口校验；9 个单测 |
| `src/forward.rs`（新） | `Connector`（`Peer` / `Direct`）、两段式 `bind_all` + `Forwards::serve`（fail-fast 绑定全部 listener → 每规则 accept 循环 → 等 Ctrl-C）、`Semaphore` 限流、单连接任务、`Throttle` 限速日志、字节统计 |
| `src/client.rs` | `ConnectOptions` 拆为 `TunnelOpts`（身份/信令，含 KX 探测缓存）+ `Target`（目标）；`connect_and_login` 增加超时参数；`send_login` 从 `Target` 取值；`run_forward` 改为 `pub(crate)` 并返回 `ForwardStats` |
| `src/main.rs` | `mod forward`、`forward_only` 分支、共存时 `tokio::spawn`、启动打印映射表 + 安全告警、`TunnelOpts` 在映射与 shell 之间共享 |
| `Cargo.toml` | `tokio` 增加 `signal` feature |
| `client.example.toml` / `README.md` / 本文 | 新字段示例、延迟数据、安全边界 |

`src/agent.rs`：**零改动**（符合设计）。

**复用而非重写**：`connect_and_login` 的早到字节缓存与 `run_forward` 原样复用——通用 TCP 同样存在
「客户端先发数据、登录尚未完成」的问题，这套逻辑正好通用。

### 6.4 顺带修复：hbbs 信令加密探测空等

实现过程中发现既有缺陷：`secure_rendezvous` 用 `READ_TIMEOUT`（18 秒）等 KeyExchange。
未开启信令加密的 hbbs 不会下发该帧，于是**每条隧道都空等 18 秒**才继续——对单次 SSH 尚可忍受，
对端口映射（每条连接都要建隧道）则是致命的。

修复：

1. `secure_rendezvous` 改为返回 `Result<bool>`，探测窗口为 `KX_PROBE_TIMEOUT = 1_500ms`；
   收到 KeyExchange 则完成协商返回 `true`，超时视为该服务器未开启信令加密返回 `false`（继续明文）。
2. 结论缓存在 `TunnelOpts.kx_enabled`（`Arc<OnceCell<bool>>`），进程内只付一次。
3. 存在映射规则时，`main` 在启动阶段调用一次 `client::probe_kx` 预热；之后所有隧道
   直接读到结论，不再各等一个探测窗口。纯 shell 模式跳过预热（只有一条连接，交给它自己探）。
4. 探测失败（网络抖动）不缓存结论、也不视为启动失败，由首条隧道补探。
5. `request_relay` 复用同一结论，不再二次探测。

实测（公网 hbbs @ 121.40.244.102）：

| 场景 | 修复前 | 修复后 |
|---|---|---|
| 单条隧道到 SSH banner | 18.4s | 0.33s |
| 4 条并发首次连接（每条） | 18.4s | 0.36–0.38s |

### 6.5 失败语义

| 情况 | 行为 |
|---|---|
| `listen` 端口被占 | **启动失败退出**，明确报出规则名与地址 |
| hbbs 不可达 / `ID_NOT_EXIST` / `OFFLINE` / `Key mismatch` | 关闭这一条本地连接；`warn` 限速（1 条 / 5s）；监听继续 |
| 密码错（`LoginResponse::Error`） | 立即断开（现有 `src/client.rs:127` 已 `bail`），不等 Agent 的 5 分钟窗口（`agent.rs:467`） |
| Agent 连不上目标 | 同上；日志带 `remote_host:remote_port` |
| 并发达到 `forward_concurrency` | 立即 `drop` 新连接 + 限速 `warn` |
| 中继中断 | 仅该连接结束，监听与其它连接不受影响 |
| 单连接超出 `forward_connect_timeout` | 断开该连接 |
| Ctrl-C / 进程退出 | 关闭 listener、abort 任务、端口立即释放（`SO_REUSEADDR`） |

每连接结束输出一行结构化日志：

```
rule=web peer=127.0.0.1:51234 duration=1.2s up=8.1KB down=42.0KB
```

---

## 7. 安全边界（一期必须知悉）

一期不做 Agent 侧白名单。后果：**任何持有 `server.toml` 里 `password` 的人，都能让 Agent 连接
被控端可达的任意 `host:port`**（`src/agent.rs:545-557` 目前不限目标），包括：

- 内网数据库 / 管理接口；
- `169.254.169.254` 云元数据服务；
- `127.0.0.1` 上只监听本机的服务。

因此一期必须做到：

- 启动时若存在 `[[forward]]`，打印醒目 `warn`：`agent has no target whitelist; keep server.toml password secret`；
- README「安全边界」小节写明：**控制端密码 = 被控端内网 TCP 出口权限**；
- 二期优先补 `[[allow]]` 白名单（Agent 侧约 +40 行），早于 mux 实现。

---

## 8. 实施状态

已完成（每步都独立编译 + 验证）：

1. ✅ `config.rs`：`ForwardRule` + 校验 + 9 个单测（`"8080"` / `"0.0.0.0:8080"` / `"[::1]:0"` / 重复端口 / 缺 `remote_port` / 两种写法互斥 / `forward_only` 语义）。
2. ✅ `client.rs`：拆 `TunnelOpts` / `Target`；交互式 SSH 回归通过（PTY 内执行 `echo` + `whoami` 正常）。
3. ✅ `forward.rs`：`accept_loop` + 限流 + `Direct` / `Peer` 两种连接器。
4. ✅ `main.rs`：`forward_only` 分支 + 共存 spawn + 启动打印 + 安全告警。
5. ✅ 失败语义与限速日志。
6. ✅ 文档与示例配置。

### 验收结果

| 用例 | 结果 |
|---|---|
| direct 模式 8080 → 回显服务，8 并发 | ✅ 8/8 双向正确，日志逐条统计 up/down |
| 目标端口不通 | ✅ 连接被重置，日志 `connect 127.0.0.1:18099` |
| `forward_concurrency = 4` 时 6 并发 | ✅ 4 条成功、2 条立即被拒（`rejecting … already at limit 4`） |
| `listen` 端口已被占用（`forward_only`） | ✅ 启动即失败：`bind 127.0.0.1:18080 (rule echo) / Address already in use` |
| `listen` 端口已被占用（与 shell 共存） | ✅ 同样在启动阶段失败，不会静默跳过映射 |
| `local_port = 0` | ✅ 启动打印内核实际分配的端口 |
| peer 模式 18022 → 被控端 sshd，4 并发 | ✅ 均拿到 `SSH-2.0-OpenSSH_10.5`，每条 0.33–0.38s |
| 映射与 SSH shell 共存 | ✅ 前台 shell 可交互，同时映射端口可用 |
| 纯 shell 模式（无 `[[forward]]`） | ✅ 行为与改动前一致，不打印映射表 |
| Ctrl-C 退出 | ✅ 打印 `ctrl-c received` 后退出码 0 |
| 进程退出后端口释放 | ✅ `lsof` 无残留 |
| `cargo test` / `cargo clippy` | ✅ 9/9 通过；改动文件无 clippy 告警 |

---

## 9. 二期 / 三期预留

`forward.rs` 的连接器留成 trait / enum（`Peer(TunnelOpts)` / `Direct`），使监听、限流、日志层
不随上游变化改动：

- **二期 mux**：`LoginRequest.port_forward.multiplex = true`，`version` 打 `myssh/0.2` 标记；
  Agent 仅对 `myssh-*` 客户端回 `features.port_forward_mux = true`（对官方 RustDesk 客户端仍回
  `false` 保持兼容）；此后**不调用 `set_raw()`**，改走 `Message::port_forward_channel` 帧，按
  `channel_id` 多路复用并自带窗口流控。收益：一次握手支撑数十条连接，同时是 SOCKS5 的唯一可行基础。
- **三期 SOCKS5**：配置新增 `socks = "127.0.0.1:1080"`，按 `CONNECT host:port` 打开目标；
  **必须**先有 Agent 白名单，否则等于开放代理。
