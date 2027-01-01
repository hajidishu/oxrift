use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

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
        let node_task = tokio::spawn(super::super::run(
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
        supervise_node_tasks(
            &self.name,
            node_task,
            node_stop,
            ws_task,
            ws_stop,
            refresh,
            stop,
        )
        .await;
    }
}

async fn supervise_node_tasks(
    name: &str,
    mut node_task: JoinHandle<()>,
    node_stop: CancellationToken,
    mut ws_task: Option<JoinHandle<()>>,
    ws_stop: CancellationToken,
    refresh: Arc<Notify>,
    stop: CancellationToken,
) {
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
                    inspect_task(name, "Xboard node task", result, stop.is_cancelled());
                    ws_stop.cancel();
                    match ws.await {
                        Ok(()) => {}
                        Err(error) => log::error!("{name}: Xboard node WebSocket task failed: {error}"),
                    }
                    break;
                }
                result = &mut ws => {
                    inspect_task(
                        name,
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
                    inspect_task(name, "Xboard node task", result, stop.is_cancelled());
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

trait WatchClock: Clone + Send + Sync + 'static {
    fn now(&self) -> Duration;
    fn sleep(&self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

#[derive(Clone)]
struct RealClock {
    started: Instant,
}

impl WatchClock for RealClock {
    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    fn sleep(&self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(sleep(delay))
    }
}

trait NodeWatcher {
    fn watch<'a>(
        &'a mut self,
        on_event: &'a mut (dyn FnMut(XboardEvent) + Send),
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>>;

    fn invalidate_devices(&self);
}

struct XboardWatcher {
    panel: Arc<Xboard>,
    node_id: u64,
}

impl NodeWatcher for XboardWatcher {
    fn watch<'a>(
        &'a mut self,
        on_event: &'a mut (dyn FnMut(XboardEvent) + Send),
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async move { self.panel.watch_node(self.node_id, |event| on_event(event)).await })
    }

    fn invalidate_devices(&self) {
        self.panel.invalidate_devices(self.node_id);
    }
}

async fn watch_node(
    panel: Arc<Xboard>,
    node_id: u64,
    name: String,
    refresh: Arc<Notify>,
    stop: CancellationToken,
) {
    let watcher = XboardWatcher { panel, node_id };
    let clock = RealClock {
        started: Instant::now(),
    };
    watch_node_with(watcher, clock, name, refresh, stop).await;
}

async fn watch_node_with<W: NodeWatcher, C: WatchClock>(
    mut watcher: W,
    clock: C,
    name: String,
    refresh: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut backoff = WS_BACKOFF_INITIAL;
    loop {
        let mut ready = false;
        let mut connected_at: Option<Duration> = None;
        let result = {
            let clock = clock.clone();
            let mut on_event = |event: XboardEvent| match event {
                XboardEvent::Ready => {
                    ready = true;
                    if connected_at.is_none() {
                        connected_at = Some(clock.now());
                    }
                    refresh.notify_one();
                }
                XboardEvent::Node(_) | XboardEvent::Nodes => refresh.notify_one(),
            };
            tokio::select! {
                _ = stop.cancelled() => return,
                result = watcher.watch(&mut on_event) => result,
            }
        };
        if ready {
            // A previously established WebSocket dropped: compensate once via
            // REST and refresh device counts. A disabled WebSocket (`Ok(false)`)
            // stays silent and waits for the slower re-detection interval.
            refresh.notify_one();
            watcher.invalidate_devices();
            if connected_at.is_some_and(|at| clock.now().saturating_sub(at) >= WS_HEALTHY_RESET) {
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
            _ = clock.sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        pin::Pin,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use panel_adapters::XboardEvent;
    use tokio::sync::{Notify, oneshot};
    use tokio_util::sync::CancellationToken;

    use super::{NodeWatcher, WatchClock, inspect_task, supervise_node_tasks, watch_node_with};

    #[derive(Default)]
    struct FakeClockState {
        now: Duration,
        waiters: Vec<(Duration, oneshot::Sender<()>)>,
    }

    #[derive(Clone, Default)]
    struct FakeClock {
        state: Arc<Mutex<FakeClockState>>,
    }

    impl WatchClock for FakeClock {
        fn now(&self) -> Duration {
            self.state.lock().unwrap().now
        }

        fn sleep(&self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            let (tx, rx) = oneshot::channel();
            {
                let mut state = self.state.lock().unwrap();
                if delay.is_zero() {
                    let _ = tx.send(());
                } else {
                    let deadline = state.now + delay;
                    state.waiters.push((deadline, tx));
                }
            }
            Box::pin(async move {
                let _ = rx.await;
            })
        }
    }

    impl FakeClock {
        async fn advance(&self, delta: Duration) {
            let ready = {
                let mut state = self.state.lock().unwrap();
                state.now += delta;
                let now = state.now;
                let mut remaining = Vec::new();
                let mut ready = Vec::new();
                for (deadline, tx) in state.waiters.drain(..) {
                    if deadline <= now {
                        ready.push(tx);
                    } else {
                        remaining.push((deadline, tx));
                    }
                }
                state.waiters = remaining;
                ready
            };
            for tx in ready {
                let _ = tx.send(());
            }
            // Yield a few times so woken tasks progress to their next await point.
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
    }

    enum ScriptStep {
        Disabled,
        Error,
        ConnectedThenDrop(Duration),
    }

    struct ScriptedWatcher {
        clock: FakeClock,
        steps: VecDeque<ScriptStep>,
        calls: Arc<Mutex<Vec<Duration>>>,
        invalidations: Arc<AtomicUsize>,
    }

    impl NodeWatcher for ScriptedWatcher {
        fn watch<'a>(
            &'a mut self,
            on_event: &'a mut (dyn FnMut(XboardEvent) + Send),
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'a>> {
            self.calls.lock().unwrap().push(self.clock.now());
            let step = self.steps.pop_front().unwrap_or(ScriptStep::Disabled);
            let clock = self.clock.clone();
            Box::pin(async move {
                match step {
                    ScriptStep::Disabled => Ok(false),
                    ScriptStep::Error => Err(anyhow::anyhow!("ws failed")),
                    ScriptStep::ConnectedThenDrop(stay) => {
                        on_event(XboardEvent::Ready);
                        clock.sleep(stay).await;
                        Ok(true)
                    }
                }
            })
        }

        fn invalidate_devices(&self) {
            self.invalidations.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn inspect_task_handles_normal_and_panicked_tasks() {
        let ok = tokio::spawn(async {}).await;
        inspect_task("test", "normal", ok, false);
        let panicked = tokio::spawn(async { panic!("drill panic") }).await;
        assert!(panicked.is_err());
        inspect_task("test", "panicked", panicked, false);
    }

    #[tokio::test]
    async fn supervise_ws_panic_triggers_refresh_and_keeps_rest_node_running() {
        let stop = CancellationToken::new();
        let node_stop = stop.child_token();
        let ws_stop = stop.child_token();
        let refresh = Arc::new(Notify::new());
        let refreshed = Arc::new(AtomicUsize::new(0));
        let node_finished = Arc::new(AtomicUsize::new(0));

        let node_refresh = refresh.clone();
        let node_refreshed = refreshed.clone();
        let node_done_flag = node_finished.clone();
        let node_cancel = node_stop.clone();
        let node_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = node_cancel.cancelled() => break,
                    _ = node_refresh.notified() => {
                        node_refreshed.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            node_done_flag.fetch_add(1, Ordering::SeqCst);
        });

        let ws_task = Some(tokio::spawn(async move {
            panic!("simulated websocket worker panic");
        }));

        let supervisor_stop = stop.clone();
        let supervisor = tokio::spawn(async move {
            supervise_node_tasks(
                "test/node/12",
                node_task,
                node_stop,
                ws_task,
                ws_stop,
                refresh,
                supervisor_stop,
            )
            .await;
        });

        // Wait until the WS panic is caught and triggers a REST refresh.
        tokio::time::timeout(Duration::from_secs(3), async {
            while refreshed.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("WS panic must trigger a REST refresh");

        // Supervisor and REST node task must remain alive after WS panic.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !supervisor.is_finished(),
            "supervisor must stay running after WS panic"
        );
        assert_eq!(
            node_finished.load(Ordering::SeqCst),
            0,
            "REST node task must remain running after WS panic"
        );

        // Shutting down cancels the REST node task and exits supervisor cleanly.
        stop.cancel();
        supervisor
            .await
            .expect("supervisor must not panic when WS task panics");
        assert_eq!(node_finished.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn supervise_node_panic_cancels_ws_and_exits_cleanly() {
        let stop = CancellationToken::new();
        let node_stop = stop.child_token();
        let ws_stop = stop.child_token();
        let refresh = Arc::new(Notify::new());
        let ws_cancelled = Arc::new(AtomicUsize::new(0));
        let ws_cancel_flag = ws_cancelled.clone();
        let ws_token = ws_stop.clone();

        let node_task = tokio::spawn(async move {
            panic!("simulated node task panic");
        });
        let ws_task = Some(tokio::spawn(async move {
            ws_token.cancelled().await;
            ws_cancel_flag.fetch_add(1, Ordering::SeqCst);
        }));

        supervise_node_tasks(
            "test/node/12",
            node_task,
            node_stop,
            ws_task,
            ws_stop,
            refresh,
            stop,
        )
        .await;
        assert_eq!(ws_cancelled.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn watch_node_disabled_redetects_after_300s_without_extra_refresh() {
        let clock = FakeClock::default();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let invalidations = Arc::new(AtomicUsize::new(0));
        let refresh = Arc::new(Notify::new());
        let refreshed = Arc::new(AtomicUsize::new(0));
        let stop = CancellationToken::new();

        let refresh_counter = refreshed.clone();
        let refresh_waiter = refresh.clone();
        let refresh_stop = stop.clone();
        let counter_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = refresh_stop.cancelled() => break,
                    _ = refresh_waiter.notified() => {
                        refresh_counter.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        let watcher = ScriptedWatcher {
            clock: clock.clone(),
            steps: VecDeque::from([
                ScriptStep::Disabled,
                ScriptStep::Disabled,
                ScriptStep::Disabled,
            ]),
            calls: calls.clone(),
            invalidations: invalidations.clone(),
        };
        let task = tokio::spawn(watch_node_with(
            watcher,
            clock.clone(),
            "test/node/12".into(),
            refresh.clone(),
            stop.clone(),
        ));

        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(refreshed.load(Ordering::SeqCst), 0);
        assert_eq!(invalidations.load(Ordering::SeqCst), 0);

        // 299s later: still no second handshake and no extra refresh.
        clock.advance(Duration::from_secs(299)).await;
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(refreshed.load(Ordering::SeqCst), 0);
        assert_eq!(invalidations.load(Ordering::SeqCst), 0);

        // At 300s: re-detect runs once, still no refresh or invalidation.
        clock.advance(Duration::from_secs(1)).await;
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_eq!(calls.lock().unwrap()[1], Duration::from_secs(300));
        assert_eq!(refreshed.load(Ordering::SeqCst), 0);
        assert_eq!(invalidations.load(Ordering::SeqCst), 0);

        // Another 300s -> third re-detect at 600s.
        clock.advance(Duration::from_secs(300)).await;
        assert_eq!(calls.lock().unwrap().len(), 3);
        assert_eq!(calls.lock().unwrap()[2], Duration::from_secs(600));

        stop.cancel();
        task.await.unwrap();
        counter_task.await.unwrap();
    }

    #[tokio::test]
    async fn watch_node_backoff_resets_only_after_120s_healthy_connection() {
        let clock = FakeClock::default();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let invalidations = Arc::new(AtomicUsize::new(0));
        let refresh = Arc::new(Notify::new());
        let stop = CancellationToken::new();

        let watcher = ScriptedWatcher {
            clock: clock.clone(),
            steps: VecDeque::from([
                // 1) Ready then immediate drop after 1s (< 120s): delay=2s, next backoff=4s.
                ScriptStep::ConnectedThenDrop(Duration::from_secs(1)),
                // 2) Ready then immediate drop after 1s (< 120s): delay=4s (NOT reset to 2s!), next backoff=8s.
                ScriptStep::ConnectedThenDrop(Duration::from_secs(1)),
                // 3) Error: delay=8s, next backoff=16s.
                ScriptStep::Error,
                // 4) Ready and stays healthy for 120s (>= 120s): resets backoff to 2s!
                ScriptStep::ConnectedThenDrop(Duration::from_secs(120)),
                // 5) Should fire 2s after #4 drops.
                ScriptStep::Disabled,
            ]),
            calls: calls.clone(),
            invalidations: invalidations.clone(),
        };
        let task = tokio::spawn(watch_node_with(
            watcher,
            clock.clone(),
            "test/node/12".into(),
            refresh,
            stop.clone(),
        ));

        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // Call 1 starts at t=0, drops at t=1s, sleeps 2s -> Call 2 at t=3s.
        clock.advance(Duration::from_secs(1)).await;
        assert_eq!(invalidations.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(2)).await;
        assert_eq!(calls.lock().unwrap().len(), 2);

        // Call 2 drops at t=4s. Must wait 4s (t=8s), NOT 2s (t=6s).
        clock.advance(Duration::from_secs(1)).await;
        assert_eq!(invalidations.load(Ordering::SeqCst), 2);
        clock.advance(Duration::from_secs(3)).await;
        assert_eq!(
            calls.lock().unwrap().len(),
            2,
            "instant disconnect (< 120s) must not reset backoff to 2s"
        );
        clock.advance(Duration::from_secs(1)).await;
        assert_eq!(calls.lock().unwrap().len(), 3);

        // Call 3 fails immediately at t=8s, sleeps 8s -> Call 4 at t=16s.
        clock.advance(Duration::from_secs(8)).await;
        assert_eq!(calls.lock().unwrap().len(), 4);

        // Call 4 stays healthy for 120s (until t=136s), then drops -> backoff resets to 2s!
        clock.advance(Duration::from_secs(120)).await;
        assert_eq!(invalidations.load(Ordering::SeqCst), 3);
        clock.advance(Duration::from_secs(2)).await;
        let recorded = calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 5, "healthy >= 120s must reset backoff to 2s");
        let offsets: Vec<u64> = recorded.iter().map(Duration::as_secs).collect();
        assert_eq!(offsets, vec![0, 3, 8, 16, 138]);

        stop.cancel();
        task.await.unwrap();
    }
}
