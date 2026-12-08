//! Trimmed from hbb_common `stream.rs` — TCP-only Stream (no WebSocket / WebRTC).

use crate::{bail, tcp, ResultType};
use sodiumoxide::crypto::secretbox::Key;

/// 统一传输层流抽象（从 hbb_common 裁剪后仅保留 TCP 变体）。
pub enum Stream {
    Tcp(tcp::FramedStream),
}

impl Stream {
    /// 关闭 RustDesk 帧头与外层加密，切换为原始字节透传模式。
    #[inline]
    pub fn set_raw(&mut self) {
        match self {
            Stream::Tcp(s) => s.set_raw(),
        }
    }

    /// 发送原始字节块（raw 模式下直接透传）。
    #[inline]
    pub async fn send_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            Stream::Tcp(s) => s.send_bytes(bytes).await,
        }
    }

    /// 启用 KX v0 单密钥双向加密。
    #[inline]
    pub fn set_key(&mut self, key: Key) {
        match self {
            Stream::Tcp(s) => s.set_key(key),
        }
    }

    /// 按协商出的 `t.picked` 版本启用加密：v0 共用单密钥，v1 基于握手抄本派生双向独立子密钥。
    #[inline]
    pub fn set_negotiated_key(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &tcp::KxTranscript,
    ) -> ResultType<()> {
        match t.picked {
            0 => {
                self.set_key(key);
                Ok(())
            }
            1 => match self {
                Stream::Tcp(s) => s.set_key_split(key, is_initiator, t),
            },
            v => bail!("unsupported key exchange version {}", v),
        }
    }

    /// 当前流是否处于外层 secretbox 加密状态。
    #[inline]
    pub fn is_secured(&self) -> bool {
        match self {
            Stream::Tcp(s) => s.is_secured(),
        }
    }

    /// 带毫秒超时读取下一帧，超时返回 `None`。
    #[inline]
    pub async fn next_timeout(
        &mut self,
        timeout: u64,
    ) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            Stream::Tcp(s) => s.next_timeout(timeout).await,
        }
    }

    /// 序列化并发送 protobuf 消息（若已加密会自动加解密）。
    #[inline]
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            Self::Tcp(tcp) => tcp.send(msg).await,
        }
    }

    /// 异步读取下一帧（或 raw 模式下的一块原始字节）。
    #[inline]
    pub async fn next(&mut self) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            Self::Tcp(tcp) => tcp.next().await,
        }
    }
}
