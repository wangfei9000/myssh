//! 协议与超时常量（对齐 RustDesk hbb_common::config）。

/// 建立 TCP/中继连接及握手发送超时（毫秒）
pub const CONNECT_TIMEOUT: u64 = 18_000;
/// 会话读取与登录阶段等待超时（毫秒）
pub const READ_TIMEOUT: u64 = 18_000;
/// Agent 向 hbbs 发送 UDP 保活心跳的周期（毫秒）
pub const REG_INTERVAL: i64 = 15_000;
/// hbbs 信令服务器默认端口（UDP 注册 + TCP 打洞/中继信令）
pub const RENDEZVOUS_PORT: i32 = 21116;
/// hbbr 中继服务器默认 TCP 端口
pub const RELAY_PORT: i32 = 21117;
