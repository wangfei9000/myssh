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

/// Machine uuid for `RegisterPk` — same shape as `hbb_common::get_uuid` (machine_uid bytes).
/// hbbs binds id↔uuid; a random uuid will UUID_MISMATCH against an id registered by RustDesk /
/// the previous hbb_common-based agent on this host.
pub fn get_uuid() -> Vec<u8> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        match machine_uid::get() {
            Ok(id) => return id.into_bytes(),
            Err(e) => log::warn!("machine_uid unavailable ({e}); falling back to hostname"),
        }
    }
    hostname().into_bytes()
}
