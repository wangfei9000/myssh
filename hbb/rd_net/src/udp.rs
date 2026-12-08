//! Trimmed from hbb_common `udp.rs` — Direct UDP only (no SOCKS proxy).

use crate::ResultType;
use anyhow::{anyhow, Context};
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use protobuf::Message;
use std::net::SocketAddr;
use tokio::net::{ToSocketAddrs, UdpSocket};
use tokio_util::{codec::BytesCodec, udp::UdpFramed};

/// 直连 UDP 异步报文封装（供 Agent 与 hbbs:21116 之间收发信令）。
pub struct FramedSocket(UdpFramed<BytesCodec>);

impl FramedSocket {
    /// 绑定本地 UDP 地址并包装为 `UdpFramed`。
    pub async fn new<T: ToSocketAddrs>(addr: T) -> ResultType<Self> {
        let socket = UdpSocket::bind(addr)
            .await
            .context("udp bind")?;
        Ok(Self(UdpFramed::new(socket, BytesCodec::new())))
    }

    /// 将 protobuf 消息序列化并通过直连 UDP 发送到目标地址。
    #[inline]
    pub async fn send(&mut self, msg: &impl Message, addr: SocketAddr) -> ResultType<()> {
        let send_data = Bytes::from(msg.write_to_bytes()?);
        self.0.get_ref().send_to(&send_data, addr).await?;
        Ok(())
    }

    /// 异步接收下一个 UDP 数据报，返回 `(字节内容, 发送方地址)`。
    #[inline]
    pub async fn next(&mut self) -> Option<ResultType<(BytesMut, SocketAddr)>> {
        match self.0.next().await {
            Some(Ok((data, addr))) => Some(Ok((data, addr))),
            Some(Err(e)) => Some(Err(anyhow!(e))),
            None => None,
        }
    }
}
