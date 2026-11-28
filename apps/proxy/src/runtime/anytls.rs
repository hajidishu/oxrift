use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{Inbound, LocalUser, Security, Transport};
use proxy_core::{
    Stream,
    protocol::{
        Destination,
        address::Host,
        anytls::{self, Acknowledgment, Incoming, PaddingScheme, Passwords, udp},
        datagram::DatagramLink,
    },
    relay::{self, Flow},
    users::{Session, UserSpec, Users, synthetic_uid},
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::connections::{NodeState, Shared};

pub(super) struct InboundConfig {
    passwords: Passwords,
    padding: Arc<PaddingScheme>,
}

impl InboundConfig {
    pub(super) fn local(
        inbound: &Inbound,
        group: &BTreeMap<String, LocalUser>,
        users: &Users,
        base: &Path,
    ) -> Result<Self> {
        ensure!(
            matches!(inbound.transport, Transport::Raw)
                && matches!(inbound.security, Security::Tls { .. }),
            "AnyTLS requires its native TCP transport and TLS"
        );
        ensure!(!group.is_empty(), "AnyTLS user_set is empty");
        ensure!(
            inbound.password.is_none() && inbound.cipher.is_none() && inbound.server_key.is_none(),
            "AnyTLS inbound credentials belong in user_set"
        );
        let mut passwords = Passwords::with_capacity(group.len());
        let mut specs = Vec::with_capacity(group.len());
        for (index, (name, user)) in group.iter().enumerate() {
            let secret = user
                .password
                .as_ref()
                .with_context(|| format!("missing password for AnyTLS user {name}"))?
                .read(base)?;
            ensure!(!secret.is_empty(), "empty password for AnyTLS user {name}");
            let uid = index as u64 + 1;
            let uuid = synthetic_uid(uid);
            ensure!(
                passwords
                    .insert(anytls::password_key(&secret), uuid)
                    .is_none(),
                "duplicate AnyTLS user password"
            );
            specs.push(UserSpec {
                uid,
                uuid,
                speed_limit: user
                    .speed_limit
                    .as_deref()
                    .map_or(Ok(0), super::parse_speed)?,
                device_limit: user.device_limit.unwrap_or(0),
            });
        }
        let padding = inbound
            .anytls
            .as_ref()
            .and_then(|settings| settings.padding_scheme.as_deref());
        let config = Self::new(passwords, padding)?;
        users.replace(specs)?;
        Ok(config)
    }

    pub(super) fn managed(users: &Users, padding: Option<&str>) -> Result<Self> {
        let passwords = users
            .active_specs()
            .into_iter()
            .map(|user| {
                let mut text = [0; 36];
                let password = user.uuid.hyphenated().encode_lower(&mut text);
                (anytls::password_key(password), user.uuid)
            })
            .collect();
        Self::new(passwords, padding)
    }

    fn new(passwords: Passwords, padding: Option<&str>) -> Result<Self> {
        let padding = padding
            .map(PaddingScheme::parse)
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            passwords,
            padding: Arc::new(padding),
        })
    }
}

pub(super) async fn serve(
    initial: Arc<NodeState>,
    states: watch::Receiver<Arc<NodeState>>,
    shared: Arc<Shared>,
    mut stream: Stream,
    peer: SocketAddr,
    cancellation: CancellationToken,
    handshake: OwnedSemaphorePermit,
) -> Result<()> {
    ensure!(initial.fresh(), "panel user data is stale");
    let config = initial
        .anytls
        .as_ref()
        .context("missing AnyTLS listener configuration")?;
    let user = timeout(
        shared.handshake,
        anytls::authenticate(&mut stream, &config.passwords),
    )
    .await??;
    drop(handshake);
    let account = Arc::new(initial.users.connect_exact(user, peer.ip())?);
    let (incoming, mut streams) = mpsc::channel(16);
    let carrier = anytls::serve(stream, incoming, config.padding.clone(), shared.idle);
    tokio::pin!(carrier);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            _ = account.cancel().cancelled() => return Ok(()),
            result = &mut carrier => return result,
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            Some(stream) = streams.recv() => {
                let Ok(permit) = shared.permits.clone().try_acquire_owned() else { continue; };
                let node = states.borrow().clone();
                if !node.fresh() || node.anytls.is_none() { continue; }
                let shared = shared.clone();
                let account = account.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = forward(stream, &node, &shared, peer, &account).await && shared.debug {
                        eprintln!("AnyTLS stream from {peer}: {error:#}");
                    }
                });
            }
        }
    }
}

async fn forward(
    incoming: Incoming,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    account: &Arc<Session>,
) -> Result<()> {
    let Incoming {
        mut stream,
        acknowledgment,
    } = incoming;
    let destination = timeout(shared.handshake, anytls::read_target(&mut stream)).await??;
    if matches!(&destination.host, Host::Domain(name) if name == udp::MAGIC_HOST) {
        let fixed = timeout(shared.handshake, udp::read_request(&mut *stream)).await??;
        let link = match &fixed {
            Some(target) => Some(
                acknowledge(
                    acknowledgment,
                    timeout(shared.connect, node.router.udp(&node.name, peer, target)).await,
                )
                .await?,
            ),
            None => {
                acknowledgment.send(None).await?;
                None
            }
        };
        return forward_udp(stream, fixed, link, node, shared, peer, account).await;
    }
    let mut target = acknowledge(
        acknowledgment,
        timeout(
            shared.connect,
            node.router.connect(&node.name, peer, &destination),
        )
        .await,
    )
    .await?;
    relay::relay(
        &mut *stream,
        &mut *target,
        &shared.budget,
        shared.idle,
        account.rate(),
        |flow, count| account.count(flow, count),
    )
    .await?;
    Ok(())
}

async fn acknowledge<T>(
    acknowledgment: Acknowledgment,
    result: Result<Result<T>, tokio::time::error::Elapsed>,
) -> Result<T> {
    let result = result
        .context("AnyTLS outbound connection timeout")
        .and_then(|value| value);
    acknowledgment
        .send(result.as_ref().err().map(|_| "outbound connection failed"))
        .await?;
    result
}

struct Packet {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

async fn forward_udp(
    stream: Stream,
    fixed: Option<Destination>,
    mut link: Option<DatagramLink>,
    node: &NodeState,
    shared: &Shared,
    peer: SocketAddr,
    account: &Arc<Session>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (send, mut replies) = mpsc::channel::<(Destination, Packet)>(16);
    let connected = fixed.is_some();
    let pull = async {
        let mut jobs = JoinSet::new();
        let mut peers = HashMap::<Destination, mpsc::Sender<Packet>>::new();
        loop {
            let (target, data) =
                timeout(shared.idle, udp::read_packet(&mut reader, fixed.as_ref())).await??;
            if let Some(rate) = account.rate() {
                rate.wait(data.len()).await;
            }
            let Ok(permit) = shared.budget.try_packet(data.len()) else {
                continue;
            };
            while jobs.try_join_next().is_some() {
                peers.retain(|_, sender| !sender.is_closed());
            }
            if let Some(sender) = peers.get(&target) {
                let _ = sender.try_send(Packet {
                    data,
                    _permit: permit,
                });
                continue;
            }
            if peers.len() >= 64 {
                continue;
            }
            let Ok(connection) = shared.permits.clone().try_acquire_owned() else {
                continue;
            };
            let (packets, mut queue) = mpsc::channel::<Packet>(4);
            packets
                .send(Packet {
                    data,
                    _permit: permit,
                })
                .await?;
            peers.insert(target.clone(), packets);
            let mut prepared = link.take();
            let router = node.router.clone();
            let inbound = node.name.clone();
            let budget = shared.budget.clone();
            let account = account.clone();
            let send = send.clone();
            let connect = shared.connect;
            let idle = shared.idle;
            jobs.spawn(async move {
                let _connection = connection;
                let mut link = match prepared.take() {
                    Some(link) => link,
                    None => timeout(connect, router.udp(&inbound, peer, &target)).await??,
                };
                loop {
                    tokio::select! {
                        _ = send.closed() => return Ok::<(), anyhow::Error>(()),
                        packet = queue.recv() => {
                            let Some(packet) = packet else { return Ok(()); };
                            link.send(&target, &packet.data).await?;
                            account.count(Flow::Upload, packet.data.len());
                        }
                        data = timeout(idle, link.receive()) => {
                            let data = data??;
                            let Ok(permit) = budget.try_packet(data.len()) else { continue; };
                            send.send((target.clone(), Packet { data, _permit: permit })).await?;
                        }
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let push = async {
        while let Some((source, packet)) = replies.recv().await {
            if let Some(rate) = account.rate() {
                rate.wait(packet.data.len()).await;
            }
            udp::write_packet(&mut writer, (!connected).then_some(&source), &packet.data).await?;
            account.count(Flow::Download, packet.data.len());
        }
        Ok(())
    };
    tokio::select! { result = pull => result, result = push => result }
}
