//! Headless RustDesk PORT_FORWARD client (no Flutter/Sciter).
//!
//! Mirrors the control-side path in:
//! - `src/port_forward.rs` — `listen` → accept → `connect_and_login` → `set_raw` → `run_forward`
//! - `src/client.rs` — force-relay subset of `Client::start` / `request_relay` / `create_relay` /
//!   `secure_connection`
//!
//! Intentionally omitted (UI / heavy paths): punch hole races, WebRTC, KCP, mux, 2FA prompts,
//! trusted-devices UI, SOCKS/WS proxy.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use crate::hbb::constants::{CONNECT_TIMEOUT, READ_TIMEOUT, RELAY_PORT, RENDEZVOUS_PORT};
use crate::hbb::message_proto::{
    login_response, message, Hash, LoginRequest, Message, PortForward, PublicKey, SignedId,
};
use crate::hbb::rendezvous_proto::{
    punch_hole_response, rendezvous_message, ConnType, IdPk, KeyExchange, NatType,
    PunchHoleRequest, RendezvousMessage, RequestRelay,
};
use crate::hbb::util::{hostname, timeout};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use protobuf::Message as _;
use rd_net::{
    socket_client::{check_port, connect_tcp},
    tcp::{self, KxTranscript},
    Stream,
};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::{box_, secretbox, sign};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{BytesCodec, Framed};
use uuid::Uuid;

const VERSION: &str = "1.4.0";
const MY_ID: &str = "myssh-controller";

/// 探测 hbbs 是否下发 KeyExchange 的等待时间。
///
/// 支持信令加密的 hbbs 在 TCP accept 后立即下发，1.5 秒足够覆盖公网 RTT；
/// 不支持时必须尽快放弃，否则每条隧道都要空等一个完整 `READ_TIMEOUT`。
const KX_PROBE_TIMEOUT: u64 = 1_500;

/// 与对端建立 PORT_FORWARD 隧道所需的身份与信令参数（与目标无关，可复用）。
#[derive(Clone, Debug)]
pub(crate) struct TunnelOpts {
    pub peer_id: String,
    /// RustDesk connection password (not SSH password).
    pub password: String,
    pub id_server: String,
    pub relay_server: String,
    pub key: String,
    /// hbbs 是否支持信令加密的探测结果缓存：只探测一次，避免每条隧道都空等。
    pub(crate) kx_enabled: std::sync::Arc<tokio::sync::OnceCell<bool>>,
}

impl TunnelOpts {
    pub(crate) fn new(
        peer_id: String,
        password: String,
        id_server: String,
        relay_server: String,
        key: String,
    ) -> Self {
        Self {
            peer_id,
            password,
            id_server,
            relay_server,
            key,
            kx_enabled: Default::default(),
        }
    }
}

/// 被控端视角要连接的目标地址。
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub host: String,
    pub port: i32,
}

/// 在 `127.0.0.1:0` 监听；首个本地连接到来后完成对端登录并转发。
/// 返回供 libssh2 连接的本地地址（如 `127.0.0.1:54321`）。
pub(crate) async fn open_port_forward(tunnel: TunnelOpts, target: Target) -> Result<String> {
    let _ = sodiumoxide::init();

    // 绑定 127.0.0.1:0 让内核分配一个空闲临时端口，只允许本机连接
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    log::info!("listening on {:?}", addr);

    // 将 accept → 建中继隧道 → 原始字节转发 放入后台异步任务，
    // 让本函数立刻返回本地端口给前台 libssh2 发起连接
    tokio::spawn(async move {
        // 本工具只服务单次交互式 SSH 会话，因此仅 accept 首个本地连接
        match listener.accept().await {
            Ok((forward, peer_addr)) => {
                log::info!("new connection from {:?}", peer_addr);
                let mut forward = Framed::new(forward, BytesCodec::new());
                match connect_and_login(&tunnel, &target, READ_TIMEOUT, &mut forward).await {
                    // 登录成功：进入双向原始字节转发，直到任意一端断开
                    Ok(Some(stream)) => {
                        if let Err(e) = run_forward(forward, stream).await {
                            log::warn!("port forward ended: {e}");
                        }
                        log::info!("connection from {:?} closed", peer_addr);
                    }
                    // 登录完成前本地主动关闭连接
                    Ok(None) => log::warn!("port forward login aborted"),
                    Err(e) => log::error!("connect_and_login: {e}"),
                }
            }
            Err(e) => log::error!("local accept failed: {e}"),
        }
    });

    Ok(format!("127.0.0.1:{}", addr.port()))
}

/// 建中继会话 → 等 Hash → 发 LoginRequest(PortForward) → PeerInfo 后 set_raw。
/// 登录期间缓存本地早到字节（SSH banner / 普通 TCP 首包），登录成功再冲刷。
/// `login_timeout_ms` 覆盖从开始建隧道到登录成功的总时长。
pub(crate) async fn connect_and_login(
    tunnel: &TunnelOpts,
    target: &Target,
    login_timeout_ms: u64,
    forward: &mut Framed<TcpStream, BytesCodec>,
) -> Result<Option<Stream>> {
    // 1. 经 hbbs/hbbr 打通到目标 Agent 的加密会话流
    let t0 = std::time::Instant::now();
    let mut stream = connect_peer_stream(tunnel).await?;
    log::debug!(
        "tunnel up in {:.2}s; waiting for Hash",
        t0.elapsed().as_secs_f64()
    );
    // 缓存登录握手尚未完成时本地一端先行发来的字节（例如 SSH client banner）
    let mut buffer = Vec::new();
    // 本地是否已半关闭（客户端发完请求就 shutdown(SHUT_WR)，但仍要读回响应）。
    // 这不等于放弃连接，只是「这个方向没有更多数据」。
    let mut local_eof = false;

    let deadline = std::time::Instant::now() + Duration::from_millis(login_timeout_ms);
    loop {
        if std::time::Instant::now() > deadline {
            bail!("login timeout");
        }
        let remain = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u64;

        // 2. 同时等待远端登录协议帧 与 本地早期字节
        tokio::select! {
            res = timeout(remain, stream.next()) => match res {
                Err(_) => bail!("login read timeout"),
                Ok(None) => bail!("connection closed during login"),
                Ok(Some(Err(e))) => bail!("login read error: {e}"),
                Ok(Some(Ok(bytes))) => {
                    let msg = Message::parse_from_bytes(&bytes)?;
                    match msg.union {
                        // 收到 Agent 下发的 salt/challenge 后计算密码摘要并发送 PortForward 登录请求
                        Some(message::Union::Hash(hash)) => {
                            send_login(&mut stream, tunnel, target, &hash).await?;
                        }
                        // 登录成功返回 PeerInfo 后跳出循环；失败则直接报错
                        Some(message::Union::LoginResponse(lr)) => match lr.union {
                            Some(login_response::Union::Error(err)) => bail!(err),
                            Some(login_response::Union::PeerInfo(_)) => break,
                            _ => {}
                        },
                        // 原样回显延迟探测包
                        Some(message::Union::TestDelay(t)) => {
                            let mut out = Message::new();
                            out.set_test_delay(t);
                            stream.send(&out).await?;
                        }
                        _ => {}
                    }
                }
            },
            res = forward.next(), if !local_eof => {
                // 登录完成前先缓存本地先行发来的字节；本地 EOF（含半关闭）时
                // 只停止监听本地方向，登录流程继续 —— 客户端可能已发完请求、
                // 正等待响应（HTTP 的 shutdown(SHUT_WR) 就是这种用法）。
                if let Some(Ok(bytes)) = res {
                    buffer.extend(bytes);
                } else {
                    local_eof = true;
                }
            }
        }
    }

    // 3. 认证完成：关闭 RustDesk 帧头与外层加密，切换为原始字节透传模式（后续由 SSH 自身加密）
    stream.set_raw();
    // 冲刷登录期间缓存的早期字节（SSH client banner / HTTP 请求头）
    if !buffer.is_empty() {
        stream.send_bytes(buffer.into()).await?;
    }
    Ok(Some(stream))
}

/// 启动预热：单独建一次到 hbbs 的连接，把「是否支持信令加密」的结论写进 `tunnel.kx_enabled`。
///
/// 这样首条真实隧道也不必等 1.5s 探测窗口，并发建连时更不会各探一次。
/// 探测失败不视为启动失败（可能只是瞬时网络问题），此时结论留空，由首条隧道自行补探。
pub(crate) async fn probe_kx(tunnel: &TunnelOpts) {
    if tunnel.kx_enabled.get().is_some() {
        return;
    }
    match probe_kx_once(tunnel).await {
        Ok(v) => {
            let _ = tunnel.kx_enabled.set(v);
            log::debug!(
                "kx probe: hbbs {} signalling encryption",
                if v { "supports" } else { "does not support" }
            );
        }
        Err(e) => log::debug!("kx probe inconclusive (will retry on first tunnel): {e:#}"),
    }
}

/// 实际执行一次探测。
async fn probe_kx_once(tunnel: &TunnelOpts) -> Result<bool> {
    if tunnel.key.is_empty() {
        bail!("no key configured");
    }
    let rendezvous = check_port(&tunnel.id_server, RENDEZVOUS_PORT);
    let mut socket = connect_tcp(&*rendezvous, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("kx probe connect {rendezvous}"))?;
    secure_rendezvous(&mut socket, &tunnel.key).await
}

/// 连 hbbs（可选密钥交换）→ PunchHoleRequest(force_relay) → 拿到中继后 secure_peer。
async fn connect_peer_stream(tunnel: &TunnelOpts) -> Result<Stream> {
    let t0 = std::time::Instant::now();
    let stage = |name: &str| {
        log::debug!("tunnel stage {name} at {:.2}s", t0.elapsed().as_secs_f64());
    };
    let rendezvous = check_port(&tunnel.id_server, RENDEZVOUS_PORT);
    let mut socket = connect_tcp(&*rendezvous, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("connect rendezvous {rendezvous}"))?;
    stage("connected hbbs");

    // 若配置了 hbbs 公钥，则尝试建立信令层加密（老版本无密钥交换的 hbbs 也能兼容继续）。
    // 启动时已预热探测过，这里通常是确定的：支持则协商（hbbs 会立即下发 KeyExchange），
    // 不支持则直接走明文 —— 不再让每条隧道空等探测窗口。
    if !tunnel.key.is_empty() {
        match tunnel.kx_enabled.get() {
            Some(true) => {
                secure_rendezvous(&mut socket, &tunnel.key).await?;
            }
            Some(false) => {}
            // 启动探测未成功（例如当时网络抖动）：在本条连接上补探一次并缓存结论
            None => {
                let supported = secure_rendezvous(&mut socket, &tunnel.key).await?;
                let _ = tunnel.kx_enabled.set(supported);
            }
        }
        stage("rendezvous secured");
    }
    // 向 hbbs 发起 PORT_FORWARD 请求，强制走中继（force_relay=true），不做 P2P 打洞
    let mut punch = RendezvousMessage::new();
    punch.set_punch_hole_request(PunchHoleRequest {
        id: tunnel.peer_id.clone(),
        nat_type: NatType::SYMMETRIC.into(),
        licence_key: tunnel.key.clone(),
        conn_type: ConnType::PORT_FORWARD.into(),
        version: VERSION.to_owned(),
        force_relay: true,
        ..Default::default()
    });
    socket.send(&punch).await?;

    let mut signed_id_pk: Vec<u8> = Vec::new();
    let mut relay_server = tunnel.relay_server.clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let mut got_punch = false;

    // 等待 hbbs 转发对端的中继响应（RelayResponse）或打洞响应（PunchHoleResponse）
    loop {
        if got_punch {
            break;
        }
        if std::time::Instant::now() > deadline {
            bail!("punch/relay timeout");
        }
        let remain = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1) as u64;
        let Some(msg) = next_rendezvous(&mut socket, remain).await else {
            continue;
        };
        match msg.union {
            // 路径 1：收到 PunchHoleResponse，记录对端签名公钥与中继地址，跳出循环后再主动 request_relay
            Some(rendezvous_message::Union::PunchHoleResponse(ph)) => {
                if ph.socket_addr.is_empty() {
                    if !ph.other_failure.is_empty() {
                        bail!(ph.other_failure);
                    }
                    match ph.failure.enum_value() {
                        Ok(punch_hole_response::Failure::ID_NOT_EXIST) => {
                            bail!("ID does not exist")
                        }
                        Ok(punch_hole_response::Failure::OFFLINE) => {
                            bail!("Remote desktop is offline")
                        }
                        Ok(punch_hole_response::Failure::LICENSE_MISMATCH) => {
                            bail!("Key mismatch")
                        }
                        Ok(punch_hole_response::Failure::LICENSE_OVERUSE) => {
                            bail!("Key overuse")
                        }
                        _ => bail!("punch hole failure"),
                    }
                }
                signed_id_pk = ph.pk.into();
                if !ph.relay_server.is_empty() {
                    relay_server = ph.relay_server;
                }
                got_punch = true;
            }
            // 路径 2：被控端已直接创建中继并返回 RelayResponse（含 uuid），直接连 hbbr 并完成端到端握手
            Some(rendezvous_message::Union::RelayResponse(rr)) => {
                if !rr.refuse_reason.is_empty() {
                    bail!(rr.refuse_reason);
                }
                signed_id_pk = rr.pk().into();
                if !rr.relay_server.is_empty() {
                    relay_server = rr.relay_server.clone();
                }
                let mut conn = create_relay(&tunnel.peer_id, rr.uuid, &relay_server, &tunnel.key).await?;
                stage("relay connected");
                secure_peer(&tunnel.peer_id, signed_id_pk, &tunnel.key, &mut conn).await?;
                stage("peer secured");
                return Ok(conn);
            }
            _ => {}
        }
    }

    if relay_server.is_empty() {
        bail!("no relay server from punch response; set relay_server");
    }
    stage("punch response received");
    // 路径 1 后续：向 hbbs 主动发起中继会话请求，再连 hbbr 与对端完成安全握手
    let mut conn = request_relay(
        &tunnel.peer_id,
        &relay_server,
        &rendezvous,
        !signed_id_pk.is_empty(),
        &tunnel.key,
        &tunnel.kx_enabled,
    )
    .await?;
    stage("relay connected");
    secure_peer(&tunnel.peer_id, signed_id_pk, &tunnel.key, &mut conn).await?;
    stage("peer secured");
    Ok(conn)
}

/// 向 hbbs 请求中继（最多 3 次），成功后 `create_relay` 上 hbbr。
async fn request_relay(
    peer: &str,
    relay_server: &str,
    rendezvous_server: &str,
    secure: bool,
    key: &str,
    kx_enabled: &std::sync::Arc<tokio::sync::OnceCell<bool>>,
) -> Result<Stream> {
    let mut last_err = anyhow!("relay request failed");
    for i in 1..=3 {
        let mut socket = connect_tcp(rendezvous_server, CONNECT_TIMEOUT)
            .await
            .with_context(|| "connect rendezvous for relay")?;
        // 复用首条连接的探测结论，避免每次都空等探测窗口
        if !key.is_empty() && kx_enabled.get().copied().unwrap_or(false) {
            let _ = secure_rendezvous(&mut socket, key).await;
        }
        // 生成本次中继会话唯一配对 uuid，hbbs 会将其转告给被控端
        let uuid = Uuid::new_v4().to_string();
        log::info!("#{i} request relay uuid={uuid} relay={relay_server}");
        let mut msg = RendezvousMessage::new();
        // 对齐官方 Client::request_relay：发给 hbbs 的请求不填 conn_type，conn_type 在连 hbbr 时再填
        msg.set_request_relay(RequestRelay {
            id: peer.to_owned(),
            uuid: uuid.clone(),
            relay_server: relay_server.to_owned(),
            secure,
            licence_key: key.to_owned(),
            ..Default::default()
        });
        socket.send(&msg).await?;
        if let Some(msg_in) = next_rendezvous(&mut socket, CONNECT_TIMEOUT).await {
            if let Some(rendezvous_message::Union::RelayResponse(rs)) = msg_in.union {
                if !rs.refuse_reason.is_empty() {
                    last_err = anyhow!(rs.refuse_reason);
                    continue;
                }
                return create_relay(peer, uuid, relay_server, key).await;
            }
        }
        last_err = anyhow!("relay response timeout");
    }
    Err(last_err)
}

/// 连接 hbbr 并发送带 `PORT_FORWARD` 的 RequestRelay。
async fn create_relay(peer: &str, uuid: String, relay_server: &str, key: &str) -> Result<Stream> {
    let relay = check_port(relay_server, RELAY_PORT);
    let mut conn = connect_tcp(&*relay, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("connect relay {relay}"))?;
    // 携带相同 uuid 上报 hbbr，hbbr 据此将控制端与被控端两条 TCP 流桥接起来
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        licence_key: key.to_owned(),
        id: peer.to_owned(),
        uuid,
        conn_type: ConnType::PORT_FORWARD.into(),
        ..Default::default()
    });
    conn.send(&msg).await?;
    Ok(conn)
}

/// 按 Hash 的 salt/challenge 计算密码摘要，发送 PortForward 登录。
async fn send_login(
    stream: &mut Stream,
    tunnel: &TunnelOpts,
    target: &Target,
    hash: &Hash,
) -> Result<()> {
    // 两轮 SHA256：SHA256(SHA256(password || salt) || challenge)，避免明文密码在网络中传输
    let mut hasher = Sha256::new();
    hasher.update(tunnel.password.as_bytes());
    hasher.update(&hash.salt);
    let first = hasher.finalize();
    let mut hasher2 = Sha256::new();
    hasher2.update(&first[..]);
    hasher2.update(&hash.challenge);
    let password = hasher2.finalize()[..].to_vec();

    // 显式指定 PortForward 模式且 multiplex=false，走单连接原始字节管道
    let lr = LoginRequest {
        username: tunnel.peer_id.clone(),
        password: password.into(),
        my_id: MY_ID.to_owned(),
        my_name: hostname(),
        my_platform: std::env::consts::OS.to_owned(),
        version: VERSION.to_owned(),
        session_id: rand_session_id(),
        union: Some(crate::hbb::message_proto::login_request::Union::PortForward(
            PortForward {
                host: target.host.clone(),
                port: target.port,
                multiplex: false,
                ..Default::default()
            },
        )),
        ..Default::default()
    };
    let mut msg = Message::new();
    msg.set_login_request(lr);
    stream.send(&msg).await?;
    Ok(())
}

/// 一次转发的字节统计。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ForwardStats {
    /// 本地 → 远端（上传）。
    pub up: u64,
    /// 远端 → 本地（下载）。
    pub down: u64,
}

impl ForwardStats {
    /// 人类可读的一行摘要。
    pub fn summary(&self) -> String {
        format!("up={} down={}", human_bytes(self.up), human_bytes(self.down))
    }
}

/// 字节数转可读单位（KB / MB / GB）。
fn human_bytes(n: u64) -> String {
    const KB: f64 = 1024.0;
    let f = n as f64;
    if f < KB {
        format!("{n}B")
    } else if f < KB * KB {
        format!("{:.1}KB", f / KB)
    } else if f < KB * KB * KB {
        format!("{:.1}MB", f / (KB * KB))
    } else {
        format!("{:.2}GB", f / (KB * KB * KB))
    }
}

/// 本地 Framed TCP ↔ 对端 Stream 原始字节泵。
///
/// 两个方向独立收尾：一侧读到 EOF 只是「这个方向没有更多数据」，另一方向可能还有
/// 待发数据（典型场景是 HTTP 客户端 `shutdown(SHUT_WR)` 后仍要读完整响应）。
/// 早期实现在任一方向 EOF 就直接 `break` 并 drop 整条流，会让对端尚未读走的字节丢失。
pub(crate) async fn run_forward(
    mut forward: Framed<TcpStream, BytesCodec>,
    mut stream: Stream,
) -> Result<ForwardStats> {
    let mut stats = ForwardStats::default();
    let mut local_open = true;
    let mut remote_open = true;
    while local_open || remote_open {
        // 同时监听两端可读事件，哪端有数据就原样搬运到另一端
        tokio::select! {
            res = forward.next(), if local_open => {
                match res {
                    Some(Ok(bytes)) => {
                        stats.up += bytes.len() as u64;
                        if let Err(e) = stream.send_bytes(bytes.into()).await {
                            log::debug!("upstream write ended: {e}");
                            local_open = false;
                            remote_open = false;
                        }
                    }
                    // 本地读端结束（含半关闭）：只结束本方向，另一方向继续搬运。
                    //
                    // 注意：这里**不能**向中继流发 FIN。PORT_FORWARD 是 hbbr 上两条
                    // TCP 的裸字节桥接，对 hbbr 连接 shutdown 会让它拆掉整条桥，
                    // 反方向响应会全部丢失（实测 174B → 0B）。
                    Some(Err(e)) => {
                        log::debug!("local read ended: {e}");
                        local_open = false;
                    }
                    None => local_open = false,
                }
            }
            res = stream.next(), if remote_open => {
                match res {
                    Some(Ok(bytes)) => {
                        stats.down += bytes.len() as u64;
                        if let Err(e) = forward.send(bytes.freeze()).await {
                            log::debug!("local write ended: {e}");
                            local_open = false;
                            remote_open = false;
                        }
                    }
                    Some(Err(e)) => {
                        log::debug!("remote read ended: {e}");
                        remote_open = false;
                    }
                    None => remote_open = false,
                }
                if !remote_open && local_open {
                    // 远端不再发数据：关掉本地写端让客户端看到 EOF，
                    // 但本地仍可能有未读完的数据，所以不结束另一方向。
                    // 每次 send 已经 flush，这里直接 shutdown 即可。
                    use tokio::io::AsyncWriteExt;
                    let _ = forward.get_mut().shutdown().await;
                }
            }
        }
    }
    Ok(stats)
}

/// 读下一帧 RendezvousMessage；跳过途中的 KeyExchange。
async fn next_rendezvous(conn: &mut Stream, ms: u64) -> Option<RendezvousMessage> {
    // 最多读 2 帧：如果 hbbs 主动推送了未处理的 KeyExchange 帧，则跳过并读取下一帧业务信令
    for _ in 0..2 {
        if let Some(Ok(bytes)) = conn.next_timeout(ms).await {
            if let Ok(msg) = RendezvousMessage::parse_from_bytes(&bytes) {
                if matches!(
                    msg.union,
                    Some(rendezvous_message::Union::KeyExchange(_))
                ) {
                    continue;
                }
                return Some(msg);
            }
        }
        break;
    }
    None
}

/// 与 hbbs 做可选密钥交换（licence key 为 ed25519 公钥 base64）。
///
/// 支持 KX 的 hbbs 会在 TCP accept 后**立即**下发 KeyExchange，因此这里只做一次短探测：
/// 收到则完成协商并返回 `Ok(true)`；未收到则视为该服务器未开启信令加密，返回 `Ok(false)`
/// 继续走明文（与 hbbs 未配置 key 时的行为一致）。避免空等 `READ_TIMEOUT`。
async fn secure_rendezvous(conn: &mut Stream, key: &str) -> Result<bool> {
    let Some(rs_pk) = get_rs_pk(key) else {
        bail!("invalid rendezvous public key");
    };
    let first = match timeout(KX_PROBE_TIMEOUT, conn.next()).await {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(e))) => bail!("key exchange read: {e}"),
        Ok(None) => bail!("connection closed during key exchange"),
        // 服务器未下发 KeyExchange：不加密，直接在明文通道上继续信令
        Err(_) => return Ok(false),
    };
    if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&first) {
        if let Some(rendezvous_message::Union::KeyExchange(ex)) = msg_in.union {
            if ex.keys.len() != 1 {
                bail!("invalid key exchange");
            }
            // 用 hbbs 长期 Ed25519 公钥验签其临时 Curve25519 公钥
            let their_pk_b = sign::verify(&ex.keys[0], &rs_pk)
                .map_err(|_| anyhow!("Signature mismatch in key exchange"))?;
            let their_pk_b =
                get_pk(&their_pk_b).context("Wrong their public length in key exchange")?;
            // 生成随机会话对称密钥并用 box_::seal 封装发回 hbbs
            let (asymmetric_value, symmetric_value, box_key) = create_symmetric_key_msg(their_pk_b);
            let picked = tcp::kx_version_for(ex.version);
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_key_exchange(KeyExchange {
                keys: vec![asymmetric_value.clone(), symmetric_value],
                version: picked,
                ..Default::default()
            });
            timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
            // 作为密钥交换发起方（is_initiator=true）启用本条 TCP 流加密
            conn.set_negotiated_key(
                box_key,
                true,
                &KxTranscript {
                    initiator_pk: &asymmetric_value,
                    responder_pk: &their_pk_b,
                    advertised: ex.version,
                    picked,
                },
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// 校验对端 SignedId，完成会话 kx；无法安全则回落非加密。
async fn secure_peer(
    peer_id: &str,
    signed_id_pk: Vec<u8>,
    key: &str,
    conn: &mut Stream,
) -> Result<()> {
    // 1. 用 hbbs 公钥验签 hbbs 返回的 signed_id_pk，取得目标 Agent 的长期 Ed25519 公钥
    let rs_pk = get_rs_pk(if key.is_empty() {
        // 自建服务未配 key 时不走官方公共公钥，直接退回非加密路径
        ""
    } else {
        key
    });
    let mut sign_pk = None;
    if !signed_id_pk.is_empty() {
        if let Some(rs_pk) = rs_pk {
            if let Ok((id, pk)) = decode_id_pk(&signed_id_pk, &rs_pk) {
                if id == peer_id {
                    sign_pk = Some(sign::PublicKey(pk));
                }
            }
        }
    }
    // 拿不到受信任的 Agent 公钥时，发送空消息回落到明文握手
    let Some(sign_pk) = sign_pk else {
        conn.send(&Message::new()).await?;
        return Ok(());
    };
    // 2. 等待 Agent 发来 SignedId，用 Agent 长期公钥验签并提取其本次临时 Curve25519 公钥
    match timeout(READ_TIMEOUT, conn.next()).await? {
        Some(res) => {
            let bytes = res?;
            if let Ok(msg_in) = Message::parse_from_bytes(&bytes) {
                if let Some(message::Union::SignedId(SignedId { id, .. })) = msg_in.union {
                    if let Ok((id, their_pk_b, _, kx_version)) = decode_id_pk_dtls(&id, &sign_pk) {
                        if id == peer_id {
                            // 3. 生成会话对称密钥并密封回发给 Agent，随后双方开启端到端加密
                            let (asymmetric_value, symmetric_value, box_key) =
                                create_symmetric_key_msg(their_pk_b);
                            let picked = tcp::kx_version_for(kx_version);
                            let mut msg_out = Message::new();
                            msg_out.set_public_key(PublicKey {
                                asymmetric_value: asymmetric_value.clone(),
                                symmetric_value,
                                kx_version: picked,
                                ..Default::default()
                            });
                            timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
                            conn.set_negotiated_key(
                                box_key,
                                true,
                                &KxTranscript {
                                    initiator_pk: &asymmetric_value,
                                    responder_pk: &their_pk_b,
                                    advertised: kx_version,
                                    picked,
                                },
                            )?;
                            return Ok(());
                        }
                    }
                }
            }
            // 验签失败或消息不匹配时发送空 PublicKey 回落到非加密模式
            let mut msg_out = Message::new();
            msg_out.set_public_key(PublicKey::new());
            conn.send(&msg_out).await?;
        }
        None => bail!("Reset by the peer during secure handshake"),
    }
    Ok(())
}

/// 将 32 字节切片转为定长公钥数组。
fn get_pk(pk: &[u8]) -> Option<[u8; 32]> {
    if pk.len() == 32 {
        let mut tmp = [0u8; 32];
        tmp.copy_from_slice(pk);
        Some(tmp)
    } else {
        None
    }
}

/// 解码配置里的 rendezvous/licence 公钥（base64）。
fn get_rs_pk(str_base64: &str) -> Option<sign::PublicKey> {
    if str_base64.is_empty() {
        return None;
    }
    let pk = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, str_base64).ok()?;
    get_pk(&pk).map(sign::PublicKey)
}

/// 验签 IdPk，返回 (id, box 公钥)。
fn decode_id_pk(signed: &[u8], key: &sign::PublicKey) -> Result<(String, [u8; 32])> {
    let (id, pk, _, _) = decode_id_pk_dtls(signed, key)?;
    Ok((id, pk))
}

/// 验签 IdPk，额外带回 dtls_fingerprint 与 kx_version。
fn decode_id_pk_dtls(
    signed: &[u8],
    key: &sign::PublicKey,
) -> Result<(String, [u8; 32], String, u32)> {
    let res = IdPk::parse_from_bytes(
        &sign::verify(signed, key).map_err(|_| anyhow!("Signature mismatch"))?,
    )?;
    let pk = get_pk(&res.pk).context("Wrong their public length")?;
    Ok((res.id, pk, res.dtls_fingerprint, res.kx_version))
}

/// 生成临时 box 密钥对，密封 secretbox 会话密钥（与官方客户端相同布局）。
fn create_symmetric_key_msg(their_pk_b: [u8; 32]) -> (Bytes, Bytes, secretbox::Key) {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let (our_pk_b, out_sk_b) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sealed_key = box_::seal(&key.0, &nonce, &their_pk_b, &out_sk_b);
    (Vec::from(our_pk_b.0).into(), sealed_key.into(), key)
}

/// LoginRequest.session_id：由 UUID 哈希得到的 u64。
fn rand_session_id() -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    Uuid::new_v4().hash(&mut h);
    h.finish()
}
