//! Headless RustDesk PORT_FORWARD agent (controlled side, no UI).
//!
//! Mirrors a minimal subset of:
//! - `src/rendezvous_mediator.rs` — RegisterPk / RegisterPeer / PunchHole / RequestRelay
//! - `src/server.rs` — create_relay_connection + identity_handshake
//! - `src/server/connection.rs` — Hash / LoginRequest(PortForward) / set_raw forward
//!
//! Deploy on a headless host; controllers use `client` (`mode=peer`) against this agent's id.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use crate::hbb::constants::{
    CONNECT_TIMEOUT, READ_TIMEOUT, REG_INTERVAL, RELAY_PORT, RENDEZVOUS_PORT,
};
use crate::hbb::message_proto::{
    login_request, login_response, message, Features, Hash, LoginResponse, Message, PeerInfo,
    SignedId,
};
use crate::hbb::rendezvous_proto::{
    register_pk_response, rendezvous_message, IdPk, PunchHole, RegisterPeer, RegisterPk,
    RelayResponse, RendezvousMessage, RequestRelay,
};
use crate::hbb::util::{get_uuid, hostname, timeout, username};
use crate::pump;
use bytes::Bytes;
use protobuf::Message as _;
use rd_net::{
    socket_client::{check_port, connect_tcp, new_udp_for},
    tcp::{self, KxTranscript},
    udp::FramedSocket,
    Stream,
};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::{box_, sign};
use tokio::net::TcpStream;
use tokio::time::interval;
use tokio_util::codec::{BytesCodec, Framed};
use uuid::Uuid;

const VERSION: &str = "1.4.0";

/// 单条隧道允许的登录窗口（从下发 Hash 开始计时，不随重试延长）。
const LOGIN_WINDOW: Duration = Duration::from_secs(5 * 60);
/// 单条连接允许的密码失败次数上限，超过即断开（防止在线爆破）。
const MAX_LOGIN_FAILURES: u32 = 5;

/// 第 `failures` 次失败后的退避：1s、2s、4s、8s（上限 8s）。
fn login_backoff(failures: u32) -> Duration {
    let secs = 1u64 << failures.saturating_sub(1).min(3);
    Duration::from_secs(secs.min(8))
}

#[derive(Clone, Debug)]
pub struct AgentOptions {
    pub id_server: String,
    pub relay_server: String,
    pub key: String,
    /// Empty → load/generate persisted id.
    pub id: String,
    /// RustDesk connection password (controller `password`).
    pub password: String,
    pub forward_host: String,
    pub forward_port: i32,
    /// Directory for persisted identity (keypair + id).
    pub state_dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    id: String,
    /// sign secret key bytes (64)
    sk: String,
    /// sign public key bytes (32)
    pk: String,
    /// Stable RegisterPk uuid (hbbs binds id↔uuid). Missing on old files → generated once.
    #[serde(default)]
    uuid: String,
}

struct Identity {
    id: String,
    sk: sign::SecretKey,
    pk: sign::PublicKey,
    uuid: Vec<u8>,
}

/// Agent 主循环：加载身份、打印 id，断线后自动重连 rendezvous。
pub async fn run_agent(opts: AgentOptions) -> Result<()> {
    let _ = sodiumoxide::init();
    std::fs::create_dir_all(&opts.state_dir)
        .with_context(|| format!("create state dir {}", opts.state_dir.display()))?;

    // 从 state_dir/identity.json 加载或首次生成长期身份（id + Ed25519 密钥对 + machine_uid）
    let identity = load_or_create_identity(&opts)?;
    log::info!(
        "agent id={} forward={}:{} rendezvous={}",
        identity.id,
        opts.forward_host,
        opts.forward_port,
        opts.id_server
    );
    println!("myssh agent online");
    println!("  id:       {}", identity.id);
    println!("  password: (from config)");
    println!("  forward:  {}:{}", opts.forward_host, opts.forward_port);
    println!("Connect from controller with peer_id={}", identity.id);

    // 断线保护：register_loop 异常退出后等待 3 秒自动重建 UDP 注册循环
    loop {
        match register_loop(&opts, &identity).await {
            Ok(()) => log::warn!("rendezvous loop ended; reconnecting"),
            Err(e) => log::error!("rendezvous error: {e}; reconnecting in 3s"),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// UDP 注册并监听 PunchHole / RequestRelay；定时 RegisterPk / RegisterPeer 保活。
async fn register_loop(opts: &AgentOptions, identity: &Identity) -> Result<()> {
    // 开源 hbbs 仅通过 UDP 21116 接受 RegisterPk（TCP 会回复 NOT_SUPPORT）
    let host = check_port(&opts.id_server, RENDEZVOUS_PORT);
    let (mut socket, addr) = new_udp_for(&host, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("udp bind for rendezvous {host}"))?;
    log::info!("UDP register to {host}");

    // 标记 hbbs 是否已确认我们的 id/pk 注册；确认后改发轻量级 RegisterPeer 心跳
    let mut key_confirmed = false;
    register_pk(&mut socket, addr, identity).await?;
    let mut last_register_sent = Instant::now();
    let mut last_register_resp: Option<Instant> = None;
    let mut timer = interval(Duration::from_secs(1));
    // `interval` 的首个 tick 立即就绪：先消费掉，否则进入 select! 的瞬间会
    // 因 last_register_resp 仍为 None 而紧接着再发一次 RegisterPk（hbbs 会判 TOO_FREQUENT）。
    timer.tick().await;

    loop {
        tokio::select! {
            // 1. 接收 hbbs 下发的注册回执或控制端连接信令
            n = socket.next() => {
                match n {
                    Some(Ok((bytes, _))) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        let msg = match RendezvousMessage::parse_from_bytes(&bytes) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        match msg.union {
                            Some(rendezvous_message::Union::RegisterPkResponse(rpr)) => {
                                last_register_resp = Some(Instant::now());
                                match rpr.result.enum_value() {
                                    Ok(register_pk_response::Result::OK) => {
                                        key_confirmed = true;
                                        log::info!("RegisterPk OK (UDP)");
                                    }
                                    Ok(register_pk_response::Result::UUID_MISMATCH) => {
                                        bail!(
                                            "UUID_MISMATCH: id={} already bound to another uuid on hbbs. \
                                             Clear that id on hbbs, or leave id empty in server.toml \
                                             to mint a new one",
                                            identity.id
                                        );
                                    }
                                    Ok(register_pk_response::Result::NOT_SUPPORT) => {
                                        log::error!(
                                            "RegisterPk NOT_SUPPORT — open-source hbbs requires UDP 21116; check firewall/NAT"
                                        );
                                    }
                                    Ok(register_pk_response::Result::NOT_DEPLOYED) => {
                                        log::warn!("hbbs says NOT_DEPLOYED; retrying RegisterPk");
                                        key_confirmed = false;
                                    }
                                    Ok(register_pk_response::Result::TOO_FREQUENT) => {
                                        log::warn!("RegisterPk TOO_FREQUENT; backing off");
                                    }
                                    other => log::warn!("RegisterPkResponse: {other:?}"),
                                }
                            }
                            Some(rendezvous_message::Union::RegisterPeerResponse(r)) => {
                                last_register_resp = Some(Instant::now());
                                // hbbs 重启或记录过期时会要求重新上报公钥
                                if r.request_pk {
                                    key_confirmed = false;
                                    register_pk(&mut socket, addr, identity).await?;
                                    last_register_sent = Instant::now();
                                }
                            }
                            // 收到打洞请求：派生独立协程走中继，不阻塞主心跳循环
                            Some(rendezvous_message::Union::PunchHole(ph)) => {
                                let opts = opts.clone();
                                let identity = clone_identity(identity);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_punch_hole(&opts, &identity, ph).await {
                                        log::error!("handle_punch_hole: {e}");
                                    }
                                });
                            }
                            // 收到中继请求：派生独立协程按控制端 uuid 上 hbbr
                            Some(rendezvous_message::Union::RequestRelay(rr)) => {
                                let opts = opts.clone();
                                let identity = clone_identity(identity);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_request_relay(&opts, &identity, rr).await {
                                        log::error!("handle_request_relay: {e}");
                                    }
                                });
                            }
                            _ => {}
                        }
                    }
                    Some(Err(e)) => bail!("udp recv: {e}"),
                    None => bail!("udp socket closed"),
                }
            }
            // 2. 每秒检查心跳间隔（15s）与回执超时（3s），触发重注册或保活
            _ = timer.tick() => {
                // 以「上次发送」为基准判断是否到保活周期：回执还没来时不能算已过期，
                // 否则刚发完 RegisterPk 的下一拍就会再发一次（hbbs 会判 TOO_FREQUENT）。
                let since_sent = last_register_sent.elapsed();
                let expired = since_sent >= Duration::from_millis(REG_INTERVAL as u64);
                let timeout = since_sent >= Duration::from_secs(3)
                    && last_register_resp
                        .map(|r| r < last_register_sent)
                        .unwrap_or(true);
                if timeout || expired {
                    if !key_confirmed || timeout {
                        register_pk(&mut socket, addr, identity).await?;
                    } else {
                        register_peer(&mut socket, addr, identity).await?;
                    }
                    last_register_sent = Instant::now();
                }
            }
        }
    }
}

/// 向 hbbs 登记 id + machine uuid + 签名公钥（首次或密钥未确认时）。
async fn register_pk(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    identity: &Identity,
) -> Result<()> {
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(RegisterPk {
        id: identity.id.clone(),
        uuid: Bytes::from(identity.uuid.clone()),
        pk: Bytes::from(identity.pk.0.to_vec()),
        ..Default::default()
    });
    socket.send(&msg, addr).await?;
    log::info!("sent RegisterPk (UDP) id={}", identity.id);
    Ok(())
}

/// 密钥已确认后的周期性在线心跳。
async fn register_peer(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    identity: &Identity,
) -> Result<()> {
    let mut msg = RendezvousMessage::new();
    msg.set_register_peer(RegisterPeer {
        id: identity.id.clone(),
        serial: 0,
        ..Default::default()
    });
    socket.send(&msg, addr).await?;
    Ok(())
}

/// 收到打洞请求：本实现始终走中继（与控制端 force-relay 对齐）。
async fn handle_punch_hole(opts: &AgentOptions, identity: &Identity, ph: PunchHole) -> Result<()> {
    // Always relay (matches controller force-relay).
    let relay_server = if !ph.relay_server.is_empty() {
        ph.relay_server.clone()
    } else if !opts.relay_server.is_empty() {
        opts.relay_server.clone()
    } else {
        opts.id_server.clone()
    };
    let uuid = Uuid::new_v4().to_string();
    log::info!(
        "PunchHole → relay uuid={uuid} relay={relay_server} force_relay={}",
        ph.force_relay
    );
    create_relay_and_serve(
        opts,
        identity,
        relay_server,
        uuid,
        ph.socket_addr.to_vec(),
        true,
    )
    .await
}

/// 控制端经 hbbs 下发的中继请求，按 uuid 上 hbbr。
async fn handle_request_relay(
    opts: &AgentOptions,
    identity: &Identity,
    rr: RequestRelay,
) -> Result<()> {
    let relay_server = if !rr.relay_server.is_empty() {
        rr.relay_server.clone()
    } else if !opts.relay_server.is_empty() {
        opts.relay_server.clone()
    } else {
        opts.id_server.clone()
    };
    log::info!("RequestRelay uuid={} relay={}", rr.uuid, relay_server);
    create_relay_and_serve(
        opts,
        identity,
        relay_server,
        rr.uuid,
        rr.socket_addr.to_vec(),
        false,
    )
    .await
}

/// 通知 hbbs → 连接 hbbr → 身份握手 → 进入 PORT_FORWARD 服务。
async fn create_relay_and_serve(
    opts: &AgentOptions,
    identity: &Identity,
    relay_server: String,
    uuid: String,
    socket_addr: Vec<u8>,
    initiate: bool,
) -> Result<()> {
    // 1. 明文 TCP 连 hbbs 发送 RelayResponse（与官方 RendezvousMediator::create_relay 对齐）。
    //    注意：此处绝不能执行 secure_rendezvous，因为开源 hbbs 不会在该连接上回 KeyExchange，
    //    等待它会导致白白耗尽 CONNECT_TIMEOUT，控制端收不到 uuid 进而握手超时。
    let rendezvous = check_port(&opts.id_server, RENDEZVOUS_PORT);
    log::info!("RelayResponse → hbbs {rendezvous} initiate={initiate} uuid={uuid}");
    let mut rz = connect_tcp(&*rendezvous, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("tcp hbbs for RelayResponse {rendezvous}"))?;
    let mut rr = RelayResponse {
        socket_addr: socket_addr.into(),
        version: VERSION.to_owned(),
        ..Default::default()
    };
    // 由 PunchHole 主动发起中继时，需要把自生成的 uuid / relay_server / id 回传给控制端
    if initiate {
        rr.uuid = uuid.clone();
        rr.relay_server = relay_server.clone();
        rr.set_id(identity.id.clone());
    }
    let mut msg = RendezvousMessage::new();
    msg.set_relay_response(rr);
    rz.send(&msg).await.context("send RelayResponse")?;
    // 通知完毕立刻释放 hbbs TCP 连接，后续数据全部走 hbbr
    drop(rz);

    // 2. 连接 hbbr 并以相同 uuid 注册中继隧道，等待 hbbr 桥接控制端
    let relay = check_port(&relay_server, RELAY_PORT);
    log::info!("connect hbbr {relay} uuid={uuid}");
    let mut stream = connect_tcp(&*relay, CONNECT_TIMEOUT)
        .await
        .with_context(|| format!("connect relay {relay}"))?;
    let mut req = RendezvousMessage::new();
    req.set_request_relay(RequestRelay {
        licence_key: opts.key.clone(),
        uuid: uuid.clone(),
        ..Default::default()
    });
    stream
        .send(&req)
        .await
        .context("send RequestRelay to hbbr")?;

    // 3. 与控制端完成端到端身份验证及会话密钥协商
    log::info!("identity handshake (waiting for controller on uuid={uuid})");
    identity_handshake(&mut stream, identity)
        .await
        .context("identity handshake")?;
    // 4. 完成密码认证后，连接本机目标端口并进入原始字节转发
    log::info!("identity ok; serving PORT_FORWARD");
    serve_port_forward(opts, identity, stream).await
}

/// 发送 SignedId，协商会话密钥（Encrypt / kx）；与官方服务端握手兼容。
async fn identity_handshake(stream: &mut Stream, identity: &Identity) -> Result<()> {
    // 生成本次会话临时 Curve25519 密钥对，并用长期 Ed25519 私钥签名 (id, pk, kx_version)
    let (our_pk_b, our_sk_b) = box_::gen_keypair();
    let advertised = tcp::KX_VERSION_LATEST;
    let mut msg_out = Message::new();
    msg_out.set_signed_id(SignedId {
        id: sign::sign(
            &IdPk {
                id: identity.id.clone(),
                pk: Bytes::from(our_pk_b.0.to_vec()),
                kx_version: advertised,
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap_or_default(),
            &identity.sk,
        )
        .into(),
        ..Default::default()
    });
    timeout(CONNECT_TIMEOUT, stream.send(&msg_out)).await??;

    // 接收控制端发来的 PublicKey，解开其中密封的对称密钥并按协商版本启用加密
    match timeout(CONNECT_TIMEOUT, stream.next()).await? {
        Some(Ok(bytes)) => {
            let msg_in = Message::parse_from_bytes(&bytes)?;
            if let Some(message::Union::PublicKey(pk)) = msg_in.union {
                if pk.asymmetric_value.len() == box_::PUBLICKEYBYTES {
                    let key =
                        tcp::Encrypt::decode(&pk.symmetric_value, &pk.asymmetric_value, &our_sk_b)?;
                    if pk.kx_version > advertised {
                        bail!(
                            "kx version {} not offered (advertised {advertised})",
                            pk.kx_version
                        );
                    }
                    // Agent 作为密钥交换响应方（is_initiator=false）绑定握手抄本并开启加密
                    stream.set_negotiated_key(
                        key,
                        false,
                        &KxTranscript {
                            initiator_pk: &pk.asymmetric_value,
                            responder_pk: &our_pk_b.0,
                            advertised,
                            picked: pk.kx_version,
                        },
                    )?;
                } else if pk.asymmetric_value.is_empty() {
                    // 控制端发来空公钥表示放弃加密，继续走明文认证
                    log::warn!("controller declined secure handshake (non-secure)");
                } else {
                    bail!("invalid public key length from controller");
                }
            } else {
                log::warn!(
                    "identity reply was not PublicKey (secured={})",
                    stream.is_secured()
                );
            }
        }
        Some(Err(e)) => bail!("identity handshake read: {e}"),
        None => bail!("identity handshake closed"),
    }
    log::info!("identity done; stream secured={}", stream.is_secured());
    Ok(())
}

/// Hash / LoginRequest(PortForward) 校验通过后，连本机 forward 目标并 set_raw 泵数据。
async fn serve_port_forward(
    opts: &AgentOptions,
    identity: &Identity,
    mut stream: Stream,
) -> Result<()> {
    // 1. 生成一次性随机 salt 与 challenge，发送给控制端用于双轮 SHA256 密码校验
    let salt = random_alnum(8);
    let challenge = random_alnum(6);
    let mut hash_msg = Message::new();
    hash_msg.set_hash(Hash {
        salt: salt.clone(),
        challenge: challenge.clone(),
        ..Default::default()
    });
    stream.send(&hash_msg).await?;
    log::info!(
        "Hash sent (secured={}); waiting for LoginRequest",
        stream.is_secured()
    );

    // 登录窗口固定：不再随每次失败重置，否则等于给爆破者一个永久窗口。
    // 长度仍保留 5 分钟，兼容官方 RustDesk 客户端弹窗输入/重试密码。
    let deadline = Instant::now() + LOGIN_WINDOW;
    // 本连接已失败次数：超过上限直接断开，防止在线猜密码
    let mut failures: u32 = 0;

    loop {
        if Instant::now() > deadline {
            bail!("login timeout");
        }
        let remain = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1) as u64;
        match timeout(remain.min(READ_TIMEOUT), stream.next()).await {
            Err(_) => bail!("login read timeout"),
            Ok(None) => bail!(
                "controller closed during login (often: insecure-dialog cancelled, or mux reject before fix)"
            ),
            Ok(Some(Err(e))) => bail!("login read: {e}"),
            Ok(Some(Ok(bytes))) => {
                let msg = Message::parse_from_bytes(&bytes)?;
                match msg.union {
                    Some(message::Union::LoginRequest(lr)) => {
                        log::info!(
                            "LoginRequest user={} pass_len={} union={}",
                            lr.username,
                            lr.password.len(),
                            match &lr.union {
                                Some(login_request::Union::PortForward(pf)) => {
                                    format!("PortForward({}:{},mux={})", pf.host, pf.port, pf.multiplex)
                                }
                                Some(_) => "other".into(),
                                None => "default/desktop".into(),
                            }
                        );
                        if lr.username != identity.id
                            && !lr.username.is_empty()
                            && lr.username != "0.0.0.0"
                        {
                            log::warn!(
                                "login username {} != agent id {}",
                                lr.username,
                                identity.id
                            );
                        }
                        // 2. 密码校验：空密码回 "Empty Password"、错密码回 "Wrong Password"，
                        //    且保持连接不断开，方便官方客户端继续重发 LoginRequest。
                        //    但失败次数与登录窗口都是固定上限，避免在线爆破。
                        if opts.password.is_empty() {
                            send_login_error(&mut stream, "Empty Password").await?;
                            log::warn!("server.toml password is empty");
                            continue;
                        }
                        if lr.password.is_empty() {
                            log::info!("controller sent empty password; asking for input");
                            send_login_error(&mut stream, "Empty Password").await?;
                            continue;
                        }
                        if !verify_password(&opts.password, &salt, &challenge, &lr.password) {
                            failures += 1;
                            log::warn!(
                                "wrong password from {} ({failures}/{MAX_LOGIN_FAILURES}); waiting for re-input",
                                lr.username
                            );
                            if failures >= MAX_LOGIN_FAILURES {
                                let _ = send_login_error(&mut stream, "Too many attempts").await;
                                bail!("too many wrong passwords from a single connection");
                            }
                            // 每次失败后短暂退避，进一步压低爆破速率
                            tokio::time::sleep(login_backoff(failures)).await;
                            send_login_error(&mut stream, "Wrong Password").await?;
                            continue;
                        }
                        // 3. 仅接受 PortForward（TCP 隧道）登录，拒绝桌面/文件传输等其他会话类型；
                        //    下方回复 PeerInfo.features.port_forward_mux=false 让官方客户端退回原始字节管道
                        let Some(login_request::Union::PortForward(mut pf)) = lr.union else {
                            log::warn!("rejected non-port-forward login; ask peer to use TCP tunneling");
                            send_login_error(
                                &mut stream,
                                "请用「TCP 隧道」，不要点「连接」。本 Agent 只转发到本机 SSH。",
                            )
                            .await?;
                            continue;
                        };
                        if pf.host.is_empty() {
                            pf.host = opts.forward_host.clone();
                        }
                        if pf.port <= 0 {
                            pf.port = opts.forward_port;
                        }
                        if pf.multiplex {
                            log::info!(
                                "controller asked for port-forward mux; answering legacy raw pipe"
                            );
                        }
                        let forward_addr = format!("{}:{}", pf.host, pf.port);

                        // 4. 连接本机被转发服务（默认 127.0.0.1:22 sshd），超时 3 秒
                        let local = match timeout(3000, TcpStream::connect(&forward_addr)).await {
                            Ok(Ok(s)) => {
                                // 交互式流量：关闭 Nagle，避免小包被攒批导致按键延迟
                                let _ = s.set_nodelay(true);
                                s
                            }
                            Ok(Err(e)) => {
                                send_login_error(
                                    &mut stream,
                                    &format!("Failed to access remote {forward_addr}: {e}"),
                                )
                                .await?;
                                bail!("local connect {forward_addr}: {e}");
                            }
                            Err(_) => {
                                send_login_error(
                                    &mut stream,
                                    &format!("Failed to access remote {forward_addr}: timeout"),
                                )
                                .await?;
                                bail!("local connect timeout {forward_addr}");
                            }
                        };

                        // 5. 返回 PeerInfo 确认授权（显式关闭 port_forward_mux）
                        let mut pi = PeerInfo {
                            username: username(),
                            hostname: hostname(),
                            platform: std::env::consts::OS.to_owned(),
                            version: VERSION.to_owned(),
                            ..Default::default()
                        };
                        pi.features = Some(Features {
                            port_forward_mux: false,
                            ..Default::default()
                        })
                        .into();
                        let mut resp = Message::new();
                        resp.set_login_response(LoginResponse {
                            union: Some(login_response::Union::PeerInfo(pi)),
                            ..Default::default()
                        });
                        stream.send(&resp).await?;

                        // 6. 切为原始字节透传模式，开始双向转发本机服务 ↔ 中继流
                        log::info!("authorized; raw forward ↔ {forward_addr}");
                        stream.set_raw();
                        let forward = Framed::new(local, BytesCodec::new());
                        // 与控制端共用同一份双向泵：单向 EOF 只结束该方向，不拆整条隧道
                        let stats = pump::forward(forward, stream).await?;
                        log::info!("forward to {forward_addr} ended: {}", stats.summary());
                        return Ok(());
                    }
                    Some(message::Union::TestDelay(t)) => {
                        let mut out = Message::new();
                        out.set_test_delay(t);
                        stream.send(&out).await?;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// 向控制端回 LoginResponse 错误。
async fn send_login_error(stream: &mut Stream, err: &str) -> Result<()> {
    let mut msg = Message::new();
    msg.set_login_response(LoginResponse {
        union: Some(login_response::Union::Error(err.to_owned())),
        ..Default::default()
    });
    stream.send(&msg).await?;
    Ok(())
}

/// 校验控制端密码摘要：SHA256(SHA256(password||salt)||challenge)。
fn verify_password(password: &str, salt: &str, challenge: &str, digest: &[u8]) -> bool {
    if password.is_empty() || digest.is_empty() {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(salt.as_bytes());
    let h1 = hasher.finalize();
    let mut hasher2 = Sha256::new();
    hasher2.update(&h1[..]);
    hasher2.update(challenge.as_bytes());
    hasher2.finalize()[..] == *digest
}

/// 从 `state_dir/identity.json` 加载或新建身份；uuid 固定为 machine_uid。
fn load_or_create_identity(opts: &AgentOptions) -> Result<Identity> {
    let path = opts.state_dir.join("identity.json");
    if path.is_file() {
        let text = std::fs::read_to_string(&path)?;
        let file: IdentityFile = serde_json::from_str(&text)?;
        let sk_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &file.sk)
            .map_err(|e| anyhow!("decode sk: {e}"))?;
        let pk_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &file.pk)
            .map_err(|e| anyhow!("decode pk: {e}"))?;
        if sk_bytes.len() != sign::SECRETKEYBYTES || pk_bytes.len() != sign::PUBLICKEYBYTES {
            bail!("invalid identity key length in {}", path.display());
        }
        let mut sk = [0u8; sign::SECRETKEYBYTES];
        let mut pk = [0u8; sign::PUBLICKEYBYTES];
        sk.copy_from_slice(&sk_bytes);
        pk.copy_from_slice(&pk_bytes);
        let mut id = file.id;
        // Always prefer machine uuid (hbb_common compat). Random uuids from the peel migration
        // cause UUID_MISMATCH against ids already registered on hbbs.
        let uuid = get_uuid();
        let stored_uuid = if file.uuid.is_empty() {
            Vec::new()
        } else {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &file.uuid)
                .unwrap_or_default()
        };
        let mut dirty = stored_uuid != uuid;
        if dirty && !stored_uuid.is_empty() {
            log::warn!("identity uuid rewritten to machine uuid (hbbs RegisterPk compat)");
        }
        if !opts.id.is_empty() && opts.id != id {
            log::warn!(
                "config id={} overrides persisted id={}; keeping persisted keys",
                opts.id,
                id
            );
            id = opts.id.clone();
            dirty = true;
        }
        if dirty {
            save_identity(
                &path,
                &id,
                &sign::SecretKey(sk),
                &sign::PublicKey(pk),
                &uuid,
            )?;
        }
        return Ok(Identity {
            id,
            sk: sign::SecretKey(sk),
            pk: sign::PublicKey(pk),
            uuid,
        });
    }

    let (pk, sk) = sign::gen_keypair();
    let id = if opts.id.is_empty() {
        generate_id()
    } else {
        opts.id.clone()
    };
    let uuid = get_uuid();
    save_identity(&path, &id, &sk, &pk, &uuid)?;
    log::info!("created new identity id={} at {}", id, path.display());
    Ok(Identity { id, sk, pk, uuid })
}

/// 持久化 id / 签名密钥对 / uuid（base64）。
fn save_identity(
    path: &Path,
    id: &str,
    sk: &sign::SecretKey,
    pk: &sign::PublicKey,
    uuid: &[u8],
) -> Result<()> {
    let file = IdentityFile {
        id: id.to_owned(),
        sk: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk.0),
        pk: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pk.0),
        uuid: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, uuid),
    };
    std::fs::write(path, serde_json::to_string_pretty(&file)?)?;
    Ok(())
}

/// 生成 9 位数字 id（风格接近 RustDesk）。
fn generate_id() -> String {
    // 9-digit style similar to RustDesk.
    let n = (OsRng.next_u32() % 900_000_000) + 100_000_000;
    n.to_string()
}

/// 供 `tokio::spawn` 使用的 Identity 深拷贝。
fn clone_identity(id: &Identity) -> Identity {
    Identity {
        id: id.id.clone(),
        sk: sign::SecretKey(id.sk.0),
        pk: sign::PublicKey(id.pk.0),
        uuid: id.uuid.clone(),
    }
}

/// 生成 Hash 用的随机 salt / challenge。
fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = OsRng;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        // `gen_range` 内部做拒绝采样，避免 `% 62` 带来的取模偏置
        out.push(CHARS[rng.gen_range(0..CHARS.len())] as char);
    }
    out
}
