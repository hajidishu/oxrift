use std::future::poll_fn;

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use h3::ConnectionState;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use tokio::{sync::mpsc, task::JoinSet};

use crate::Stream;

use super::capsules::{self, Capsule, Decoder};

const QUEUE: usize = 64;

pub(super) struct Pipe {
    pub read: mpsc::Receiver<Capsule>,
    pub write: mpsc::Sender<Capsule>,
}

fn pipes() -> (Pipe, Pipe) {
    let (to_wire, from_stack) = mpsc::channel(QUEUE);
    let (to_stack, from_wire) = mpsc::channel(QUEUE);
    (
        Pipe {
            read: from_wire,
            write: to_wire,
        },
        Pipe {
            read: from_stack,
            write: to_stack,
        },
    )
}

pub(super) fn request(uri: Uri, headers: HeaderMap) -> Result<Request<()>> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())?;
    *request.headers_mut() = headers;
    request
        .headers_mut()
        .insert("capsule-protocol", "?1".parse()?);
    Ok(request)
}

fn check_response(response: &Response<impl Sized>) -> Result<()> {
    ensure!(
        response.status().is_success(),
        "MASQUE upstream returned {}",
        response.status()
    );
    Ok(())
}

fn response(status: StatusCode) -> Result<Response<()>> {
    let mut response = Response::builder().status(status);
    if status.is_success() {
        response = response.header("capsule-protocol", "?1");
    } else if status == StatusCode::UNAUTHORIZED {
        response = response.header("www-authenticate", r#"Basic realm="masque""#);
    }
    Ok(response.body(())?)
}

pub(super) struct Wire {
    pub pipe: Pipe,
    pub tasks: JoinSet<Result<()>>,
}

pub(super) async fn dial_h2(stream: Stream, mut request: Request<()>) -> Result<Wire> {
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-ip"));
    let (sender, driver) = h2::client::handshake(stream).await?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { Ok(driver.await?) });
    let (reply, send) = sender.ready().await?.send_request(request, false)?;
    let reply = reply.await?;
    check_response(&reply)?;
    let pipe = h2_pipe(send, reply.into_body(), &mut tasks);
    Ok(Wire { pipe, tasks })
}

pub(super) async fn accept_h2(
    stream: Stream,
    verify: impl FnOnce(&Request<()>) -> StatusCode,
) -> Result<Wire> {
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .max_header_list_size(16 * 1024);
    let mut driver = builder.handshake::<_, Bytes>(stream).await?;
    let (request, mut send) = driver.accept().await.context("MASQUE HTTP/2 closed")??;
    let status = if request
        .extensions()
        .get::<h2::ext::Protocol>()
        .is_some_and(|p| p.as_str() == "connect-ip")
    {
        verify(&Request::from_parts(request_parts(&request), ()))
    } else {
        StatusCode::BAD_REQUEST
    };
    let stream = send.send_response(response(status)?, !status.is_success())?;
    if !status.is_success() {
        driver.graceful_shutdown();
        while let Some(request) = driver.accept().await {
            let (_, mut send) = request?;
            send.send_response(response(status)?, true)?;
        }
        anyhow::bail!("MASQUE request rejected with {status}");
    }
    let mut tasks = JoinSet::new();
    let pipe = h2_pipe(stream, request.into_body(), &mut tasks);
    tasks.spawn(async move {
        while let Some(next) = driver.accept().await {
            let (_, mut send) = next?;
            send.send_response(response(StatusCode::TOO_MANY_REQUESTS)?, true)?;
        }
        Ok(())
    });
    Ok(Wire { pipe, tasks })
}

fn request_parts<T>(request: &Request<T>) -> http::request::Parts {
    let (mut parts, _) = Request::new(()).into_parts();
    parts.method = request.method().clone();
    parts.uri = request.uri().clone();
    parts.headers = request.headers().clone();
    parts
}

fn h2_pipe(
    mut send: h2::SendStream<Bytes>,
    mut receive: h2::RecvStream,
    tasks: &mut JoinSet<Result<()>>,
) -> Pipe {
    let (application, mut io) = pipes();
    tasks.spawn(async move {
        let upload = async {
            while let Some(frame) = io.read.recv().await {
                let mut bytes = frame.encode();
                while !bytes.is_empty() {
                    send.reserve_capacity(bytes.len());
                    let available = poll_fn(|cx| send.poll_capacity(cx))
                        .await
                        .context("MASQUE HTTP/2 send stream closed")??;
                    if available != 0 {
                        let amount = available.min(bytes.len());
                        send.send_data(bytes.split_to(amount), false)?;
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            let mut decoder = Decoder::default();
            while let Some(data) = receive.data().await {
                let data = data?;
                let length = data.len();
                ingest(&mut decoder, data, &io.write).await?;
                receive.flow_control().release_capacity(length)?;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! { result = upload => result, result = download => result }
    });
    application
}

pub(super) async fn dial_h3(
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    mut request: Request<()>,
) -> Result<Wire> {
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_IP);
    let (mut driver, mut sender) = h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let mut tasks = JoinSet::new();
    let keepalive = sender.clone();
    tasks.spawn(async move {
        let _endpoint = endpoint;
        let _sender = keepalive;
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        Ok(())
    });
    let mut stream = sender.send_request(request).await?;
    check_response(&stream.recv_response().await?)?;
    let index = stream.id().index();
    let (mut send, mut receive) = stream.split();
    let (pipe, mut io) = pipes();
    tasks.spawn(async move {
        let upload = async {
            while let Some(frame) = io.read.recv().await {
                if let Some(frame) = datagram_or_capsule(
                    &connection,
                    index,
                    send.settings().enable_datagram(),
                    frame,
                )? {
                    send.send_data(frame).await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            let mut decoder = Decoder::default();
            loop {
                tokio::select! {
                    data = receive.recv_data() => match data? {
                        Some(data) => ingest(&mut decoder, data, &io.write).await?,
                        None => return Ok::<_, anyhow::Error>(()),
                    },
                    data = connection.read_datagram() => datagram_from(data?, index, &io.write)?,
                }
            }
        };
        tokio::select! { result = upload => result, result = download => result }
    });
    Ok(Wire { pipe, tasks })
}

pub(super) async fn accept_h3(
    connection: quinn::Connection,
    verify: impl FnOnce(&Request<()>) -> StatusCode,
) -> Result<Wire> {
    let mut driver = h3::server::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let request = driver.accept().await?.context("MASQUE HTTP/3 closed")?;
    let (request, mut stream) = request.resolve_request().await?;
    let status = if request.extensions().get::<h3::ext::Protocol>()
        == Some(&h3::ext::Protocol::CONNECT_IP)
    {
        verify(&request)
    } else {
        StatusCode::BAD_REQUEST
    };
    stream.send_response(response(status)?).await?;
    if !status.is_success() {
        stream.finish().await?;
        anyhow::bail!("MASQUE request rejected with {status}");
    }
    let index = stream.id().index();
    let (mut send, mut receive) = stream.split();
    let (pipe, mut io) = pipes();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(next) = driver.accept().await? {
            let (_, mut stream) = next.resolve_request().await?;
            stream
                .send_response(response(StatusCode::TOO_MANY_REQUESTS)?)
                .await?;
            stream.finish().await?;
        }
        Ok(())
    });
    tasks.spawn(async move {
        let upload = async {
            while let Some(frame) = io.read.recv().await {
                if let Some(frame) = datagram_or_capsule(
                    &connection,
                    index,
                    send.settings().enable_datagram(),
                    frame,
                )? {
                    send.send_data(frame).await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async {
            let mut decoder = Decoder::default();
            loop {
                tokio::select! {
                    data = receive.recv_data() => match data? {
                        Some(data) => ingest(&mut decoder, data, &io.write).await?,
                        None => return Ok::<_, anyhow::Error>(()),
                    },
                    data = connection.read_datagram() => datagram_from(data?, index, &io.write)?,
                }
            }
        };
        tokio::select! { result = upload => result, result = download => result }
    });
    Ok(Wire { pipe, tasks })
}

fn datagram_or_capsule(
    connection: &quinn::Connection,
    index: u64,
    datagrams_negotiated: bool,
    frame: Capsule,
) -> Result<Option<Bytes>> {
    let Capsule::Packet(packet) = frame else {
        return Ok(Some(frame.encode()));
    };
    let mut payload = BytesMut::with_capacity(packet.len() + 9);
    capsules::put_varint(&mut payload, index);
    capsules::put_varint(&mut payload, 0);
    if !datagrams_negotiated
        || connection
            .max_datagram_size()
            .is_none_or(|size| payload.len() + packet.len() > size)
    {
        // IPv6 endpoints must be able to send 1280-byte IP packets even on a small QUIC path.
        return Ok(Some(Capsule::Packet(packet).encode()));
    }
    payload.extend_from_slice(&packet);
    connection.send_datagram(payload.freeze())?;
    Ok(None)
}

fn datagram_from(mut data: Bytes, index: u64, output: &mpsc::Sender<Capsule>) -> Result<()> {
    let mut head = &data[..];
    if capsules::varint(&mut head).context("truncated MASQUE HTTP/3 datagram")? != index {
        return Ok(());
    }
    let length = data.len() - head.len();
    data.advance(length);
    if let Some(packet) = capsules::packet(data)? {
        let _ = output.try_send(Capsule::Packet(packet));
    }
    Ok(())
}

async fn ingest(
    decoder: &mut Decoder,
    data: impl Buf,
    output: &mpsc::Sender<Capsule>,
) -> Result<()> {
    decoder.append(data)?;
    while let Some(frame) = decoder.next()? {
        output.send(frame).await?;
    }
    Ok(())
}
