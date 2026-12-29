//! Bounded pull queue shared by IPC and embedded callers.
use super::*;
use std::{collections::VecDeque, pin::Pin};
use tokio::sync::{Semaphore, mpsc};

pub(super) type Work = Pin<Box<dyn Future<Output = Result<Value>> + Send>>;
struct Job {
    total: usize,
    delivered: usize,
    results: mpsc::Receiver<Value>,
    worker: tokio::task::JoinHandle<()>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.worker.abort();
    }
}
pub(super) struct Jobs {
    jobs: BTreeMap<String, Job>,
    slots: Arc<Semaphore>,
}
impl Default for Jobs {
    fn default() -> Self {
        Self {
            jobs: BTreeMap::new(),
            slots: Arc::new(Semaphore::new(16)),
        }
    }
}
impl Jobs {
    pub fn submit(&mut self, id: String, work: Vec<Work>, concurrency: usize) -> Result<Value> {
        ensure!(
            (1..=128).contains(&id.len()) && !self.jobs.contains_key(&id),
            "invalid or duplicate request_id"
        );
        ensure!((1..=16).contains(&concurrency), "concurrency must be 1..16");
        let total = work.len();
        ensure!(
            self.jobs.len() < 32
                && self.jobs.values().map(|j| j.total).sum::<usize>() + total <= 1024,
            "task queue full"
        );
        let (tx, results) = mpsc::channel(16);
        let slots = self.slots.clone();
        let worker = tokio::spawn(async move {
            let mut pending = VecDeque::from_iter(work.into_iter().enumerate());
            let mut active = JoinSet::new();
            loop {
                while active.len() < concurrency {
                    let Some((index, task)) = pending.pop_front() else {
                        break;
                    };
                    let slots = slots.clone();
                    active.spawn(async move {
                        let _permit = slots.acquire().await.expect("permanent task semaphore");
                        match task.await {
                            Ok(data) => json!({"index":index,"ok":true,"data":data}),
                            Err(e) => json!({"index":index,"ok":false,"error":format!("{e:#}")}),
                        }
                    });
                }
                let Some(item) = active.join_next().await else {
                    break;
                };
                if tx
                    .send(item.unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()})))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        self.jobs.insert(
            id.clone(),
            Job {
                total,
                delivered: 0,
                results,
                worker,
            },
        );
        Ok(json!({"request_id":id,"total":total}))
    }
    pub fn poll(&mut self, id: &str) -> Result<Value> {
        let job = self.jobs.get_mut(id).context("unknown request_id")?;
        let mut items = Vec::new();
        while items.len() < 16 {
            let Ok(value) = job.results.try_recv() else {
                break;
            };
            items.push(value);
        }
        job.delivered += items.len();
        let done = job.delivered == job.total;
        let response = json!({"request_id":id,"total":job.total,"completed":job.delivered,"done":done,"items":items});
        if done {
            self.jobs.remove(id);
        }
        Ok(response)
    }
    pub async fn cancel(&mut self, id: &str) -> Result<()> {
        let mut job = self.jobs.remove(id).context("unknown request_id")?;
        job.worker.abort();
        let _ = (&mut job.worker).await;
        Ok(())
    }
    pub async fn stop(&mut self) {
        for (_, mut job) in std::mem::take(&mut self.jobs) {
            job.worker.abort();
            let _ = (&mut job.worker).await;
        }
    }
}
