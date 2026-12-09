//! Trimmed from hbb_common `tcp.rs` — TCP FramedStream + Encrypt/kx only (no SOCKS/proxy).
//! Keep Encrypt/kx wire-compatible with hbbs; do not rewrite from scratch.

use crate::{bytes_codec::BytesCodec, timeout, ResultType};
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use protobuf::Message;
use sodiumoxide::crypto::{
    box_, generichash,
    secretbox::{self, Key, Nonce},
};
use std::{
    io::{self, Error},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpSocket, ToSocketAddrs},
};
use tokio_util::codec::Framed;

pub trait TcpStreamTrait: AsyncRead + AsyncWrite + Unpin {}
pub struct DynTcpStream(pub Box<dyn TcpStreamTrait + Send + Sync>);

/// The newest key exchange version this build speaks. Version 0 is the original scheme, and
/// what an absent field means: one key for both directions. Version 1 splits the exchanged key
/// into one per direction, the way Noise splits its cipher states after the handshake, binds
/// the handshake transcript into both, and keeps the nonce layout.
pub const KX_VERSION_LATEST: u32 = 1;

/// The version to run against a peer that advertised `advertised`: the highest both sides
/// support.
#[inline]
pub fn kx_version_for(advertised: u32) -> u32 {
    advertised.min(KX_VERSION_LATEST)
}

const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;

/// What both sides saw during the key exchange, each from its own side of the wire, mixed
/// into the split keys.
pub struct KxTranscript<'a> {
    /// The ephemeral public key of the side that sent the sealed key.
    pub initiator_pk: &'a [u8],
    /// The ephemeral public key the sealed key was sealed to.
    pub responder_pk: &'a [u8],
    /// The version the responder advertised: what it sent, what the initiator received.
    pub advertised: u32,
    /// The version the initiator picked.
    pub picked: u32,
}

/// `(发送密钥, 发送序号, 接收序号, 可选独立接收密钥)`。
/// KX v0 时第 4 项为 `None`（收发共用同一密钥）；KX v1 时收发各自独立子密钥。
#[derive(Clone)]
pub struct Encrypt(pub Key, pub u64, pub u64, Option<Key>);

/// 带 RustDesk 帧编解码与可选会话加密的异步 TCP 流。
pub struct FramedStream(
    pub Framed<DynTcpStream, BytesCodec>,
    pub Option<Encrypt>,
);

/// 创建并绑定本地 TCP Socket（可选启用 SO_REUSEADDR / SO_REUSEPORT）。
pub(crate) fn new_socket(addr: SocketAddr, reuse: bool) -> Result<TcpSocket, std::io::Error> {
    let socket = match addr {
        SocketAddr::V4(..) => TcpSocket::new_v4()?,
        SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    if reuse {
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuseport(true).ok();
        socket.set_reuseaddr(true).ok();
    }
    socket.bind(addr)?;
    Ok(socket)
}

/// 返回匹配地址族的未指定绑定地址（`0.0.0.0:0` 或 `[::]:0`）。
#[inline]
pub fn any_listen_addr(is_ipv4: bool) -> SocketAddr {
    if is_ipv4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

impl FramedStream {
    /// 解析目标地址并按顺序尝试 TCP 连接，成功后开启 `TCP_NODELAY` 并包装为 `FramedStream`。
    pub async fn new<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        let addrs = lookup_host(&remote_addr).await?;
        // 记录每个候选地址的失败原因：排障时才能区分「DNS 只给了一个地址且超时」
        // 与「多地址轮流失败」，而不是只看到一句笼统的 Failed to connect。
        let mut failures: Vec<String> = Vec::new();
        for addr in addrs {
            let local = local_addr.unwrap_or_else(|| any_listen_addr(addr.is_ipv4()));
            let socket = match new_socket(local, true) {
                Ok(s) => s,
                Err(e) => {
                    failures.push(format!("bind {local}: {e}"));
                    continue;
                }
            };
            match timeout(ms_timeout, socket.connect(addr)).await {
                Ok(Ok(stream)) => {
                    stream.set_nodelay(true).ok();
                    return Ok(Self(
                        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
                        None,
                    ));
                }
                Ok(Err(e)) => failures.push(format!("connect {addr}: {e}")),
                Err(_) => failures.push(format!("connect {addr}: timeout after {ms_timeout}ms")),
            }
        }
        if failures.is_empty() {
            anyhow::bail!("{remote_addr} resolved to no address");
        }
        anyhow::bail!(
            "Failed to connect to {remote_addr}: {}",
            failures.join("; ")
        );
    }

    /// 切换为原始字节透传模式：同时关闭帧头与外层 secretbox 加密（认证后由上层 SSH 加密）。
    pub fn set_raw(&mut self) {
        self.0.codec_mut().set_raw();
        self.1 = None;
    }

    pub fn is_secured(&self) -> bool {
        self.1.is_some()
    }

    /// 将 protobuf 消息序列化后发送（若已开启加密会自动加密）。
    #[inline]
    pub async fn send(&mut self, msg: &impl Message) -> ResultType<()> {
        self.send_raw(msg.write_to_bytes()?).await
    }

    /// 发送字节载荷：若已设置会话密钥则先用 secretbox 加密再写入底层帧流。
    #[inline]
    pub async fn send_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        let mut msg = msg;
        if let Some(key) = self.1.as_mut() {
            msg = key.enc(&msg);
        }
        self.send_bytes(bytes::Bytes::from(msg)).await?;
        Ok(())
    }

    /// 直接发送原始字节块（raw 模式下透传，帧模式下带变长头但不走 Encrypt）。
    #[inline]
    pub async fn send_bytes(&mut self, bytes: Bytes) -> ResultType<()> {
        self.0.send(bytes).await?;
        Ok(())
    }

    /// 读取下一帧（或 raw 模式下的字节块）；若已开启加密会自动递增序号并解密。
    #[inline]
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        let mut res = self.0.next().await;
        if let Some(Ok(bytes)) = res.as_mut() {
            if let Some(key) = self.1.as_mut() {
                if let Err(err) = key.dec(bytes) {
                    return Some(Err(err));
                }
            }
        }
        res
    }

    /// 带毫秒超时的 `next()`，超时返回 `None`。
    #[inline]
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        // 超时与「流结束」都必须返回 None；`unwrap_or_default()` 恰好把
        // `Err(Elapsed)` 折成 None，同时保留 `Ok(None)`。
        timeout(ms, self.next()).await.unwrap_or_default()
    }

    /// 启用 KX v0 加密（收发共用同一密钥）。
    pub fn set_key(&mut self, key: Key) {
        self.1 = Some(Encrypt::new(key));
    }

    /// 启用 KX v1 加密（基于握手抄本派生双向独立子密钥）。
    pub fn set_key_split(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &KxTranscript,
    ) -> ResultType<()> {
        self.1 = Some(Encrypt::new_split(key, is_initiator, t)?);
        Ok(())
    }

    /// 将递增的 64 位帧序号按小端序写入前 8 字节作为 secretbox Nonce（其余补 0）。
    fn get_nonce(seqnum: u64) -> Nonce {
        let mut nonce = Nonce([0u8; secretbox::NONCEBYTES]);
        nonce.0[..std::mem::size_of_val(&seqnum)].copy_from_slice(&seqnum.to_le_bytes());
        nonce
    }
}

impl Unpin for DynTcpStream {}

impl AsyncRead for DynTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl AsyncWrite for DynTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl<R: AsyncRead + AsyncWrite + Unpin> TcpStreamTrait for R {}

impl Encrypt {
    pub fn new(key: Key) -> Self {
        Self(key, 0, 0, None)
    }

    /// Version 1: the initiator, the side that sent the sealed key, sends under one subkey and
    /// receives under the other; the responder the reverse.
    pub fn new_split(key: Key, is_initiator: bool, t: &KxTranscript) -> ResultType<Self> {
        let initiator = Self::derive_subkey(&key, KX_SPLIT_INITIATOR, t)?;
        let responder = Self::derive_subkey(&key, KX_SPLIT_RESPONDER, t)?;
        Ok(if is_initiator {
            Self(initiator, 0, 0, Some(responder))
        } else {
            Self(responder, 0, 0, Some(initiator))
        })
    }

    /// 使用 keyed BLAKE2b（generichash）混合方向标志与握手抄本派生 32 字节方向子密钥。
    fn derive_subkey(key: &Key, direction: u8, t: &KxTranscript) -> ResultType<Key> {
        if t.initiator_pk.len() != box_::PUBLICKEYBYTES
            || t.responder_pk.len() != box_::PUBLICKEYBYTES
        {
            anyhow::bail!("key exchange transcript has a public key of the wrong length");
        }
        let failed = |_| anyhow::anyhow!("key derivation failed");
        let mut h =
            generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
        for part in [
            KX_SPLIT_CONTEXT,
            &[direction],
            &t.advertised.to_le_bytes(),
            &t.picked.to_le_bytes(),
            t.initiator_pk,
            t.responder_pk,
        ] {
            h.update(part).map_err(failed)?;
        }
        let mut subkey = [0u8; secretbox::KEYBYTES];
        subkey.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
        Ok(Key(subkey))
    }

    /// 原地解密收到的帧（长度 <= 1 的空/心跳帧不加密，直接透传）。
    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.2 += 1;
        let nonce = FramedStream::get_nonce(self.2);
        match secretbox::open(bytes, &nonce, self.3.as_ref().unwrap_or(&self.0)) {
            Ok(res) => {
                bytes.clear();
                bytes.put_slice(&res);
                Ok(())
            }
            Err(()) => Err(Error::other("decryption error")),
        }
    }

    /// 使用发送密钥与自增发送序号加密待发送帧（XSalsa20-Poly1305）。
    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.1 += 1;
        let nonce = FramedStream::get_nonce(self.1);
        secretbox::seal(data, &nonce, &self.0)
    }

    /// 响应方用自身临时私钥 + 对端临时公钥解封 `box_::seal` 加密的 32 字节会话对称密钥。
    pub fn decode(
        symmetric_data: &[u8],
        their_pk_b: &[u8],
        our_sk_b: &box_::SecretKey,
    ) -> ResultType<Key> {
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            anyhow::bail!("Handshake failed: pk length {}", their_pk_b.len());
        }
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let mut pk_ = [0u8; box_::PUBLICKEYBYTES];
        pk_[..].copy_from_slice(their_pk_b);
        let their_pk_b = box_::PublicKey(pk_);
        let symmetric_key = box_::open(symmetric_data, &nonce, &their_pk_b, our_sk_b)
            .map_err(|_| anyhow::anyhow!("Handshake failed: box decryption failure"))?;
        if symmetric_key.len() != secretbox::KEYBYTES {
            anyhow::bail!("Handshake failed: invalid secret key length from peer");
        }
        let mut key = [0u8; secretbox::KEYBYTES];
        key[..].copy_from_slice(&symmetric_key);
        Ok(Key(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIATOR_PK: [u8; 32] = [1u8; 32];
    const RESPONDER_PK: [u8; 32] = [2u8; 32];

    fn transcript(advertised: u32) -> KxTranscript<'static> {
        KxTranscript {
            initiator_pk: &INITIATOR_PK,
            responder_pk: &RESPONDER_PK,
            advertised,
            picked: KX_VERSION_LATEST,
        }
    }

    fn seal_and_open(a: &mut Encrypt, b: &mut Encrypt, msg: &[u8]) -> Vec<u8> {
        let sealed = a.enc(msg);
        let mut buf = BytesMut::from(&sealed[..]);
        b.dec(&mut buf).unwrap();
        assert_eq!(&buf[..], msg);
        sealed
    }

    #[test]
    fn test_v0_shares_one_key_across_directions() {
        let key = secretbox::gen_key();
        let (mut initiator, mut responder) = (Encrypt::new(key.clone()), Encrypt::new(key));
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_eq!(sent, back);
    }

    // Fixed bytes: the version 0 frame is what released peers send, and the subkeys are the ones
    // hbbs's own copy of this code pins, so a change here breaks the wire, not just this test.
    #[test]
    fn test_wire_vectors() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let key = Key([0x11u8; 32]);
        assert_eq!(
            hex(&Encrypt::new(key.clone()).enc(b"hello")),
            "3b768f827fdcc4af555b9e42533be6611e2c333481"
        );
        let mut t = KxTranscript {
            initiator_pk: &[0x22u8; 32],
            responder_pk: &[0x33u8; 32],
            advertised: 1,
            picked: 1,
        };
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key.clone(), true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"
        );
        t.advertised = 3;
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key, true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"
        );
    }

    #[test]
    fn test_split_directions_use_different_keys() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut initiator = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut responder = Encrypt::new_split(key.clone(), false, &t).unwrap();
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_ne!(sent, back);
        let mut v0 = Encrypt::new(key);
        let mut buf = BytesMut::from(&sent[..]);
        assert!(v0.dec(&mut buf).is_err());
    }

    #[test]
    fn test_kx_version_for_picks_the_highest_shared() {
        assert_eq!(kx_version_for(0), 0);
        assert_eq!(kx_version_for(1), 1);
        assert_eq!(kx_version_for(KX_VERSION_LATEST), KX_VERSION_LATEST);
        assert_eq!(kx_version_for(KX_VERSION_LATEST + 7), KX_VERSION_LATEST);
    }
}
