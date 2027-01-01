use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use super::{NodeState, Running, RunningHealth, Shared, listeners::Bound};

pub(super) enum Tasks {
    Single(JoinHandle<()>),
    Http {
        tcp: Option<Worker>,
        udp: Option<Worker>,
    },
}

pub(super) struct Worker {
    stop: CancellationToken,
    task: JoinHandle<()>,
    alive_flag: Arc<AtomicBool>,
}

impl Worker {
    fn start(
        listener: Bound,
        state: watch::Receiver<Arc<NodeState>>,
        shared: &Arc<Shared>,
        parent: &CancellationToken,
        health: &RunningHealth,
    ) -> Self {
        let stop = parent.child_token();
        let (alive_flag, guard) = health.register();
        let shared = shared.clone();
        let task_stop = stop.clone();
        let task = tokio::spawn(async move {
            let _guard = guard;
            listener.serve(state, shared, task_stop).await;
        });
        Self {
            stop,
            task,
            alive_flag,
        }
    }

    async fn stop(worker: Option<Self>, health: Option<&RunningHealth>) {
        if let Some(worker) = worker {
            if let Some(health) = health {
                health.unregister(&worker.alive_flag);
            }
            worker.stop.cancel();
            let _ = worker.task.await;
        }
    }
}

impl Tasks {
    pub(super) fn start(
        listener: Bound,
        state: watch::Receiver<Arc<NodeState>>,
        shared: &Arc<Shared>,
        stop: &CancellationToken,
        health: &RunningHealth,
    ) -> Self {
        match listener {
            Bound::HttpProxy { tcp, udp } => Self::Http {
                tcp: tcp.map(|socket| {
                    Worker::start(Bound::Tcp(socket), state.clone(), shared, stop, health)
                }),
                udp: udp.map(|endpoint| {
                    Worker::start(
                        Bound::HttpProxy {
                            tcp: None,
                            udp: Some(endpoint),
                        },
                        state,
                        shared,
                        stop,
                        health,
                    )
                }),
            },
            listener => {
                let (_, guard) = health.register();
                let shared = shared.clone();
                let stop = stop.clone();
                Self::Single(tokio::spawn(async move {
                    let _guard = guard;
                    listener.serve(state, shared, stop).await;
                }))
            }
        }
    }

    pub(super) fn is_alive(&self) -> bool {
        match self {
            Self::Single(task) => !task.is_finished(),
            Self::Http { tcp, udp } => {
                (tcp.is_some() || udp.is_some())
                    && tcp.as_ref().is_none_or(|worker| !worker.task.is_finished())
                    && udp.as_ref().is_none_or(|worker| !worker.task.is_finished())
            }
        }
    }

    pub(super) async fn join(self) {
        match self {
            Self::Single(task) => {
                let _ = task.await;
            }
            Self::Http { tcp, udp } => {
                Worker::stop(tcp, None).await;
                Worker::stop(udp, None).await;
            }
        }
    }
}

impl Running {
    pub(super) async fn update_naive(
        &mut self,
        state: NodeState,
        shared: &Arc<Shared>,
    ) -> Result<()> {
        let Tasks::Http { tcp, udp } = &mut self.tasks else {
            anyhow::bail!("missing managed HTTP listener");
        };
        let server = state.naive.as_ref().context("missing Naive server")?;
        let (h2, h3) = (server.http2, server.http3.is_some());

        // Bind additions before publishing the new state or stopping a working socket.
        let new_tcp = if h2 && tcp.is_none() {
            Some(
                TcpListener::bind(self.addr)
                    .await
                    .with_context(|| format!("bind TCP on {}", self.addr))?,
            )
        } else {
            None
        };
        let new_udp = match (&server.http3, &self.endpoint) {
            (Some(config), None) => Some(
                proxy_core::protocol::quic::bind(self.addr, Some(config.clone()), None)
                    .with_context(|| format!("bind UDP on {}", self.addr))?,
            ),
            (Some(config), Some(endpoint)) => {
                endpoint.set_server_config(Some(config.clone()));
                None
            }
            _ => None,
        };
        self.state.send_replace(Arc::new(state));
        if let Some(socket) = new_tcp {
            *tcp = Some(Worker::start(
                Bound::Tcp(socket),
                self.state.subscribe(),
                shared,
                &self.cancellation,
                &self.health,
            ));
        }
        if let Some(endpoint) = new_udp {
            self.endpoint = Some(endpoint.clone());
            *udp = Some(Worker::start(
                Bound::HttpProxy {
                    tcp: None,
                    udp: Some(endpoint),
                },
                self.state.subscribe(),
                shared,
                &self.cancellation,
                &self.health,
            ));
        }
        if !h2 {
            Worker::stop(tcp.take(), Some(&self.health)).await;
        }
        if !h3 {
            self.endpoint = None;
            Worker::stop(udp.take(), Some(&self.health)).await;
        }
        Ok(())
    }
}
