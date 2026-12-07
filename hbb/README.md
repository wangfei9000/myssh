# hbb

与应用逻辑分离的 RustDesk 协议资产：

| 路径 | 说明 |
|------|------|
| `protos/message.proto` | 会话消息（Login / PortForward / PublicKey …） |
| `protos/rendezvous.proto` | 信令（RegisterPk、PunchHole、RequestRelay …） |
| `rd_net/` | 裁剪自 hbb_common：TCP 成帧 + Encrypt/kx + UDP Direct |

应用侧胶水在 `../src/hbb/`（生成代码 include、常量、`get_uuid` 等）。

**Encrypt/kx 勿从零重写**——须与 hbbs / 官方客户端字节级兼容；升级时对照上游 diff 合并。
