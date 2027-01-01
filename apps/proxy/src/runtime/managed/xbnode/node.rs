use std::{sync::Arc, time::Duration};

use panel_adapters::{Xboard, XboardEvent, XboardNodeOptions};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;

use super::super::Binding;
use super::super::super::connections::Shared;

const WS_REDETECT_INTERVAL: Duration = Duration::from_secs(300);
const WS_HEALTHY_RESET: Duration = Duration::from_secs(120);
const WS_BACKOFF_INITIAL: Duration = Duration::from_secs(2);
const WS_BACKOFF_MAX: Duration = Duration::from_secs(60);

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
        let mut ws_task: Option<JoinHandle<()>> = self.options.websocket.then(|| {
            tokio::spawn(watch_node(
                self.panel.clone(),
                self.node_id,
                self.name.clone(),
                refresh.clone(),
                ws_stop.clone(),
            ))
        });
        let name = self.name.clone();
        let mut node_done = false;
        loop {
            if let Some(mut ws) = ws_task.take() {
                tokio::select! {
                    _ = stop.cancelled() => {
                        ws_task = Some(ws);
                        break;
                    }
                    result = &mut node_task => {
                        node_done = true;
                        inspect_task(&name, "Xboard node task", result, stop.is_cancelled());
                        ws_stop.cancel();
                        match ws.await {
                            Ok(()) => {}
                            Err(error) => log::error!("{name}: Xboard node WebSocket task failed: {error}"),
                        }
                        break;
                    }
                    result = &mut ws => {
                        inspect_task(
                            &name,
                            "Xboard node WebSocket task",
                            result,
                            stop.is_cancelled(),
                        );
                        if !stop.is_cancelled() {
                            refresh.notify_one();
                        }
                        // Keep the node task running on REST polling until stop
                        // is cancelled or the node task itself exits.
                    }
                }
            } else {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    result = &mut node_task => {
                        node_done = true;
                        inspect_task(&name, "Xboard node task", result, stop.is_cancelled());
                        break;
                    }
                }
            }
        }
        node_stop.cancel();
        ws_stop.cancel();
        if let Some(ws) = ws_task {
            ws_stop.cancel();
            match ws.await {
                Ok(()) => {}
                Err(error) => log::error!("{name}: Xboard node WebSocket task failed: {error}"),
            }
        }
        if !node_done {
            match node_task.await {
                Ok(()) => {}
                Err(error) => log::error!("{name}: Xboard node task failed: {error}"),
            }
        }
    }
}

fn inspect_task(
    name: &str,
    label: &str,
    result: Result<(), tokio::task::JoinError>,
    shutdown: bool,
) {
    match result {
        Ok(()) if shutdown => {}
        Ok(()) => log::error!("{name}: {label} exited unexpectedly"),
        Err(error) => log::error!("{name}: {label} failed: {error}"),
    }
}

async fn watch_node(
    panel: Arc<Xboard>,
    node_id: u64,
    name: String,
    refresh: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut backoff = WS_BACKOFF_INITIAL;
    loop {
        let mut ready = false;
        let mut connected_at: Option<Instant> = None;
        let result = tokio::select! {
            _ = stop.cancelled() => return,
            result = panel.watch_node(node_id, |event| {
                match event {
                    XboardEvent::Ready => {
                        ready = true;
                        if connected_at.is_none() {
                            connected_at = Some(Instant::now());
                        }
                        refresh.notify_one();
                    }
                    XboardEvent::Node(_) | XboardEvent::Nodes => refresh.notify_one(),
                }
            }) => result,
        };
        if ready {
            // A previously established WebSocket dropped: compensate once via
            // REST and refresh device counts. A disabled WebSocket (`Ok(false)`)
            // stays silent and waits for the slower re-detection interval.
            refresh.notify_one();
            panel.invalidate_devices(node_id);
            if connected_at.is_some_and(|at| at.elapsed() >= WS_HEALTHY_RESET) {
                backoff = WS_BACKOFF_INITIAL;
            }
        }
        if let Err(error) = &result {
            log::debug!("{name}: Xboard node WebSocket: {error:#}");
        }
        let disabled = matches!(result, Ok(false));
        let delay = if disabled {
            WS_REDETECT_INTERVAL
        } else {
            backoff
        };
        if !disabled {
            backoff = (backoff * 2).min(WS_BACKOFF_MAX);
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::inspect_task;

    #[tokio::test]
    async fn inspect_task_handles_normal_and_panicked_tasks() {
        let ok = tokio::spawn(async {}).await;
        inspect_task("test", "normal", ok, false);
        let panicked = tokio::spawn(async { panic!("drill panic") }).await;
        assert!(panicked.is_err());
        inspect_task("test", "panicked", panicked, false);
    }
}
