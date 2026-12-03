use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use hickory_proto::op::Message;
use http::{Request, Uri, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::task::JoinHandle;

pub(super) const MEDIA_TYPE: &str = "application/dns-message";
pub(super) const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

struct HttpConnection(JoinHandle<()>);

impl Drop for HttpConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn query<T>(
    stream: T,
    use_h2: bool,
    uri: &Uri,
    packet: Vec<u8>,
) -> Result<(Message, u32)>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let mut request = Request::post(uri.clone())
        .header(header::CONTENT_TYPE, MEDIA_TYPE)
        .header(header::ACCEPT, MEDIA_TYPE)
        .body(Full::new(Bytes::from(packet)))?;
    if use_h2 {
        *request.version_mut() = Version::HTTP_2;
        let (mut send, connection) = http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(16 * 1024)
            .handshake(io)
            .await?;
        let _connection = HttpConnection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        send.ready().await?;
        read_https_response(send.send_request(request).await?).await
    } else {
        request.headers_mut().insert(
            header::HOST,
            uri.authority().expect("DoH authority").as_str().parse()?,
        );
        *request.uri_mut() = uri.path_and_query().expect("DoH path").as_str().parse()?;
        let (mut send, connection) = http1::Builder::new()
            .max_buf_size(16 * 1024)
            .handshake(io)
            .await?;
        let _connection = HttpConnection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        read_https_response(send.send_request(request).await?).await
    }
}

async fn read_https_response(
    result: http::Response<hyper::body::Incoming>,
) -> Result<(Message, u32)> {
    let age = response_age(result.status(), result.headers())?;
    let mut body = result.into_body();
    let mut message = BytesMut::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            ensure!(
                message.len() + data.len() <= MAX_DNS_MESSAGE,
                "DoH response is too large"
            );
            message.extend_from_slice(&data);
        }
    }
    Ok((Message::from_vec(&message)?, age))
}

pub(super) fn response_age(status: http::StatusCode, headers: &http::HeaderMap) -> Result<u32> {
    ensure!(status.is_success(), "DoH returned HTTP {}", status);
    ensure!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value
                .split(';')
                .next()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case(MEDIA_TYPE))),
        "invalid DoH content type"
    );
    Ok(headers
        .get(header::AGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0))
}
