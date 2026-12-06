# hbb

RustDesk 协议相关，与应用逻辑分离：

| 路径 | 说明 |
|------|------|
| `protos/` | `message.proto`（会话）+ `rendezvous.proto`（信令） |
| `rd_net/` | 从 hbb_common 裁剪：tcp + bytes_codec + Stream + UDP Direct |

应用侧胶水在 `src/hbb/`（生成代码 include、常量、小工具）。
