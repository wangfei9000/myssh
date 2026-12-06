# myssh

无界面两件套：经 hbbs/hbbr 做 PORT_FORWARD，再开 SSH shell。

| 角色 | 命令 |
|------|------|
| Agent（被控） | `./scripts/run.sh server` |
| Controller | `./scripts/run.sh` |

## 结构

```
myssh/
├── src/                 # 应用：agent / client / SSH shell
│   └── hbb/             # 协议胶水（常量、proto 生成模块）
├── hbb/
│   ├── protos/          # message.proto + rendezvous.proto
│   └── rd_net/          # 裁剪自 hbb_common 的网络层
├── scripts/run.sh
├── server.example.toml
└── client.example.toml
```

## Agent

```bash
cp server.example.toml server.toml
# 填 id_server / key / password
./scripts/run.sh server
# 记下打印的 id
```

身份写入 `.myssh_agent/identity.json`。本机需有 sshd（默认转发 `127.0.0.1:22`）。

## Controller

```bash
cp client.example.toml client.toml
# peer_id / password / id_server / key 与 Agent 对齐
# ssh_user / ssh_password = 远程系统账密
./scripts/run.sh
```

## 构建

```bash
cargo build
./target/debug/myssh server server.toml
./target/debug/myssh client.toml
```
