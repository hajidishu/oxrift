use std::{future::poll_fn, task::Poll};

use anyhow::{Result, anyhow};
use tokio::sync::mpsc;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use super::Open;
use crate::Stream;

fn config(limit: usize) -> Config {
    let mut config = Config::default();
    config.set_max_num_streams(limit);
    // The protocol starts each stream with a 256 KiB credit. Cap total
    // credit to that initial allocation times the configured stream limit.
    config.set_max_connection_receive_window(Some(limit * 256 * 1024));
    config
}

pub(super) async fn accept(
    stream: Stream,
    incoming: mpsc::Sender<Stream>,
    limit: usize,
) -> Result<()> {
    let mut connection = Connection::new(stream.compat(), config(limit), Mode::Server);
    while let Some(stream) = poll_fn(|cx| connection.poll_next_inbound(cx)).await {
        let stream = Box::new(stream?.compat()) as Stream;
        if incoming.is_closed() {
            return Ok(());
        }
        let _ = incoming.try_send(stream);
    }
    Ok(())
}

pub(super) async fn connect(
    stream: Stream,
    opens: &mut mpsc::Receiver<Open>,
    limit: usize,
) -> Result<()> {
    // The pool limits live streams. Allow the library to finish sending
    // closes for released streams while the pool assigns their slots again.
    let mut connection = Connection::new(stream.compat(), config(2 * limit), Mode::Client);
    let mut pending: Option<Open> = None;
    loop {
        let opened = poll_fn(|cx| {
            match connection.poll_next_inbound(cx) {
                Poll::Ready(None) => return Poll::Ready(Ok(false)),
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error.into())),
                Poll::Ready(Some(Ok(_))) => {
                    return Poll::Ready(Err(anyhow!("unexpected yamux server stream")));
                }
                Poll::Pending => {}
            }
            if pending.as_ref().is_some_and(|open| open.is_closed()) {
                pending = None;
            }
            while pending.is_none() {
                match opens.poll_recv(cx) {
                    Poll::Ready(Some(open)) if open.is_closed() => continue,
                    Poll::Ready(Some(open)) => pending = Some(open),
                    Poll::Ready(None) => return Poll::Ready(Ok(false)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let stream = match connection.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => stream,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => return Poll::Pending,
            };
            let open = pending.take().expect("have a yamux open request");
            let _ = open.send(Ok(Box::new(stream.compat())));
            Poll::Ready(Ok(true))
        })
        .await?;
        if !opened {
            return Ok(());
        }
    }
}
