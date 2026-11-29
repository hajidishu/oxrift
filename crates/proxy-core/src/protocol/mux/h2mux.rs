use anyhow::Result;
use http::{Method, Request, Response, StatusCode, Uri};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Open;
use crate::{Stream, transport::http2};

const STREAM_WINDOW: u32 = 64 * 1024;
const CONNECTION_WINDOW: u32 = 256 * 1024;
const HEADER_LIMIT: u32 = 4096;

pub(super) async fn accept(
    stream: Stream,
    incoming: mpsc::Sender<Stream>,
    limit: usize,
) -> Result<()> {
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(limit as u32)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_header_list_size(HEADER_LIMIT)
        .handshake(stream)
        .await?;
    while let Some(result) = connection.accept().await {
        let (request, mut response) = result?;
        if request.method() != Method::CONNECT {
            let reply = Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(())?;
            let _ = response.send_response(reply, true);
            continue;
        }
        let Ok(slot) = incoming.try_reserve() else {
            response.send_reset(h2::Reason::REFUSED_STREAM);
            continue;
        };
        if let Ok(writer) = response.send_response(Response::new(()), false) {
            slot.send(http2::accepted_stream(request.into_body(), writer));
        }
    }
    Ok(())
}

pub(super) async fn connect(
    stream: Stream,
    opens: &mut mpsc::Receiver<Open>,
    cancel: CancellationToken,
) -> Result<()> {
    let (sender, connection) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_header_list_size(HEADER_LIMIT)
        .handshake(stream)
        .await?;
    let guard = cancel.clone().drop_guard();
    let lifetime = cancel.clone();
    tokio::spawn(async move {
        let _guard = guard;
        tokio::select! {
            _ = lifetime.cancelled() => {},
            _ = connection => {},
        }
    });
    let authority = Uri::builder().authority("localhost").build()?;
    while let Some(open) = opens.recv().await {
        if open.is_closed() {
            continue;
        }
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(authority.clone())
            .body(())?;
        let result = async {
            let (response, writer) = sender.clone().ready().await?.send_request(request, false)?;
            Ok(http2::request_stream(response, writer))
        }
        .await;
        let _ = open.send(result);
    }
    Ok(())
}
