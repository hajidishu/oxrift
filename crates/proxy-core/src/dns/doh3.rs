use std::future::poll_fn;

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use hickory_proto::op::Message;
use http::{Request, Uri, Version, header};
use tokio::task::JoinHandle;

use super::doh::{MAX_DNS_MESSAGE, MEDIA_TYPE, response_age};

const MAX_HEADER_BYTES: u64 = 16 * 1024;

pub(super) struct Session {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: JoinHandle<()>,
}

impl Session {
    pub(super) async fn new(connection: &quinn::Connection) -> Result<Self> {
        let (mut connection, sender) = h3::client::builder()
            .max_field_section_size(MAX_HEADER_BYTES)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        let driver = tokio::spawn(async move {
            let _ = poll_fn(|cx| connection.poll_close(cx)).await;
        });
        Ok(Self { sender, driver })
    }

    pub(super) async fn query(&self, uri: &Uri, packet: Bytes) -> Result<(Message, u32)> {
        let request = Request::post(uri.clone())
            .version(Version::HTTP_3)
            .header(header::CONTENT_TYPE, MEDIA_TYPE)
            .header(header::ACCEPT, MEDIA_TYPE)
            .header(header::CONTENT_LENGTH, packet.len())
            .body(())?;
        let mut stream = self.sender.clone().send_request(request).await?;
        stream.send_data(packet).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let age = response_age(response.status(), response.headers())?;
        let mut message = BytesMut::new();
        while let Some(mut data) = stream.recv_data().await? {
            ensure!(
                message.len() + data.remaining() <= MAX_DNS_MESSAGE,
                "DoH response is too large"
            );
            while data.has_remaining() {
                let chunk = data.chunk();
                message.extend_from_slice(chunk);
                data.advance(chunk.len());
            }
        }
        Ok((Message::from_vec(&message)?, age))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
