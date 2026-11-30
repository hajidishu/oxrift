mod body;
mod client;
mod h3;
mod http;
mod server;
mod session;
mod wire;

use std::{sync::Arc, time::Duration};

use proxy_config::HttpVersion;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::IncomingStream;
use crate::Stream;

pub(super) use client::Client;
pub(super) use server::Server;

pub(super) fn serve_tcp(
    stream: Stream,
    version: HttpVersion,
    server: Arc<Server>,
    timeout: Duration,
    authenticated: Arc<CancellationToken>,
) -> mpsc::Receiver<IncomingStream> {
    let (output, streams) = mpsc::channel(32);
    http::serve(stream, version, server, output, timeout, authenticated);
    streams
}

pub(super) fn serve_h3(
    connection: quinn::Connection,
    server: Arc<Server>,
) -> mpsc::Receiver<IncomingStream> {
    let (output, streams) = mpsc::channel(32);
    h3::serve(connection, server, output);
    streams
}
