use std::{sync::Arc, time::Duration};

use panel_adapters::{Xboard, XboardEvent, XboardNodeOptions};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use super::super::Binding;
use super::super::super::connections::Shared;

pub(crate) struct NodeWorker {
    panel: Arc<Xboard>,
    binding: Binding,
    node_id: u64,
    name: String,
    options: XboardNodeOptions,
}

impl NodeWorker {
    pub(crate) fn new(
        panel: Arc<Xboard>,
        binding: Binding,
        options: XboardNodeOptions,
    ) -> Self {
        let node_id = binding.id;
        let name = binding.name.clone();
        Self {
            panel,
            binding,
            node_id,
            name,
            options,
        }
    }

    pub(crate) async fn run(self, shared: Arc<Shared>) {
        let stop = shared.shutdown.child_token();
        let refresh = Arc::new(Notify::new());
        let node_stop = stop.child_token();
        let mut node_task = tokio::spawn(super::super::run(
            self.binding,
            shared.clone(),
            node_stop.clone(),
            Some(refresh.clone()),
        ));
        let ws_stop = stop.child_token();
        let ws_task: Option<JoinHandle<()>> = self.options.websocket.then(|| {
            tokio::spawn(watch_node(
                self.panel.clone(),
                self.node_id,
                self.name.clone(),
                refresh.clone(),
                ws_stop.clone(),
            ))
        });
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = &mut node_task => {}
        }
        node_stop.cancel();
        ws_stop.cancel();
        if !node_task.is_finished() {
            let _ = node_task.await;
        }
        if let Some(task) = ws_task {
            let _ = task.await;
        }
    }
}

async fn watch_node(
    panel: Arc<Xboard>,
    node_id: u64,
    name: String,
    refresh: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut backoff = Duration::from_secs(2);
    loop {
        let mut ready = false;
        let result = tokio::select! {
            _ = stop.cancelled() => return,
            result = panel.watch_node(node_id, |event| {
                match event {
                    XboardEvent::Ready => {
                        ready = true;
                        refresh.notify_one();
                    }
                    XboardEvent::Node(_) | XboardEvent::Nodes => refresh.notify_one(),
                }
            }) => result,
        };
        // Polling continues while the WebSocket is down. Trigger one immediate
        // REST synchronization after a disconnect/reconnect so changes missed
        // between events cannot be lost.
        refresh.notify_one();
        if ready {
            backoff = Duration::from_secs(2);
        }
        if let Err(error) = &result {
            log::debug!("{name}: Xboard node WebSocket: {error:#}");
        }
        let delay = if matches!(result, Ok(false)) {
            Duration::from_secs(60)
        } else {
            backoff
        };
        backoff = (backoff * 2).min(Duration::from_secs(60));
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = sleep(delay) => {}
        }
    }
}
