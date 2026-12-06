//! Trimmed from hbb_common `udp.rs` — Direct UDP only (no SOCKS proxy).

use crate::ResultType;
use anyhow::{anyhow, Context};
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use protobuf::Message;
use std::net::SocketAddr;
use tokio::net::{ToSocketAddrs, UdpSocket};
use tokio_util::{codec::BytesCodec, udp::UdpFramed};

pub struct FramedSocket(UdpFramed<BytesCodec>);

impl FramedSocket {
    pub async fn new<T: ToSocketAddrs>(addr: T) -> ResultType<Self> {
        let socket = UdpSocket::bind(addr)
            .await
            .context("udp bind")?;
        Ok(Self(UdpFramed::new(socket, BytesCodec::new())))
    }

    /// Sends a serialized message through Direct UDP.
    #[inline]
    pub async fn send(&mut self, msg: &impl Message, addr: SocketAddr) -> ResultType<()> {
        let send_data = Bytes::from(msg.write_to_bytes()?);
        self.0.get_ref().send_to(&send_data, addr).await?;
        Ok(())
    }

    #[inline]
    pub async fn send_raw(&mut self, msg: &[u8], addr: SocketAddr) -> ResultType<()> {
        self.0.get_ref().send_to(msg, addr).await?;
        Ok(())
    }

    #[inline]
    pub async fn next(&mut self) -> Option<ResultType<(BytesMut, SocketAddr)>> {
        match self.0.next().await {
            Some(Ok((data, addr))) => Some(Ok((data, addr))),
            Some(Err(e)) => Some(Err(anyhow!(e))),
            None => None,
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        ms: u64,
    ) -> Option<ResultType<(BytesMut, SocketAddr)>> {
        if let Ok(res) =
            tokio::time::timeout(std::time::Duration::from_millis(ms), self.next()).await
        {
            res
        } else {
            None
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.0.get_ref().local_addr().ok()
    }
}
