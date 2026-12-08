//! Small helpers formerly from hbb_common.

use std::time::Duration;

/// 毫秒级超时包装（对齐 hbb_common::timeout）。
#[inline]
pub fn timeout<T: std::future::Future>(ms: u64, future: T) -> tokio::time::Timeout<T> {
    tokio::time::timeout(Duration::from_millis(ms), future)
}

/// 本机主机名；失败时回落 `myssh`。
pub fn hostname() -> String {
    whoami::fallible::hostname().unwrap_or_else(|_| "myssh".to_owned())
}

/// 当前系统用户名（填入 PeerInfo 等）。
pub fn username() -> String {
    whoami::username()
}

/// 获取机器唯一标识（用于 `RegisterPk`），与 `hbb_common::get_uuid` 格式保持一致。
/// hbbs 会将 `id ↔ uuid` 强绑定；若使用随机 uuid，同机复用已有 ID 时会触发 `UUID_MISMATCH`。
pub fn get_uuid() -> Vec<u8> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        // 优先读取系统级 machine-id（Linux /etc/machine-id、macOS IOPlatformUUID 等）
        match machine_uid::get() {
            Ok(id) => return id.into_bytes(),
            Err(e) => log::warn!("machine_uid unavailable ({e}); falling back to hostname"),
        }
    }
    // 无法获取 machine_uid 时退化为主机名字节
    hostname().into_bytes()
}
