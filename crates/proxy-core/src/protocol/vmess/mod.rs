mod chunks;
mod crypto;
mod header;
mod stream;

use anyhow::Result;
use uuid::Uuid;

use crate::{Stream, protocol::Destination};

pub use header::{Cipher, Server};

pub enum Command {
    Tcp(Destination),
    Udp(Destination),
    Xudp,
}

pub struct Request {
    pub user: Uuid,
    header: header::Header,
}

impl Server {
    pub async fn request(&self, stream: &mut Stream) -> Result<(Request, Command)> {
        let (user, header, command) = self.read(stream).await?;
        Ok((Request { user, header }, command))
    }
}

impl Request {
    pub async fn accept(self, mut stream: Stream) -> Result<Stream> {
        header::write_response(
            &mut stream,
            self.header.keys.response(),
            self.header.response,
        )
        .await?;
        Ok(stream::Body::wrap(stream, &self.header, false))
    }
}

pub async fn connect(
    mut stream: Stream,
    uuid: Uuid,
    target: &Destination,
    cipher: Cipher,
    udp: bool,
) -> Result<Stream> {
    let header = header::write(&mut stream, uuid, target, cipher, udp).await?;
    Ok(stream::Body::wrap(stream, &header, true))
}
