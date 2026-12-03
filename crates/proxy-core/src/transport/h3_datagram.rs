use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use h3::proto::varint::VarInt;
use quinn::{Connection, SendDatagramError};

const MAX_QUARTER_STREAM_ID: u64 = VarInt::MAX.into_inner() / 4;
const H3_DATAGRAM_ERROR: u32 = 0x33;

/// HTTP/3 datagrams associated with a request that defines datagram semantics.
pub(crate) struct Datagrams {
    connection: Connection,
    request: VarInt,
}

impl Datagrams {
    pub fn new(connection: Connection, quarter_stream_id: u64) -> Result<Self> {
        ensure!(
            quarter_stream_id <= MAX_QUARTER_STREAM_ID,
            "HTTP/3 datagram stream ID exceeds its limit"
        );
        Ok(Self {
            connection,
            request: VarInt::from_u64(quarter_stream_id).expect("bounded request stream ID"),
        })
    }

    /// The caller can use a reliable capsule when datagrams are unavailable
    /// or the current path cannot carry the payload.
    pub fn send(&self, negotiated: bool, prefix: &[u8], payload: &[u8]) -> Result<bool> {
        let length = self.request.size() + prefix.len() + payload.len();
        if !negotiated
            || self
                .connection
                .max_datagram_size()
                .is_none_or(|size| length > size)
        {
            return Ok(false);
        }
        let mut datagram = BytesMut::with_capacity(length);
        self.request.encode(&mut datagram);
        datagram.extend_from_slice(prefix);
        datagram.extend_from_slice(payload);
        match self.connection.send_datagram(datagram.freeze()) {
            Ok(()) => Ok(true),
            Err(
                SendDatagramError::TooLarge
                | SendDatagramError::UnsupportedByPeer
                | SendDatagramError::Disabled,
            ) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        let mut datagram = self.connection.read_datagram().await?;
        let request = VarInt::decode(&mut datagram)
            .ok()
            .context("truncated HTTP/3 datagram stream ID")
            .and_then(|id| {
                ensure!(
                    id.into_inner() <= MAX_QUARTER_STREAM_ID,
                    "invalid HTTP/3 datagram stream ID"
                );
                Ok(id)
            });
        if request.is_err() {
            self.connection
                .close(H3_DATAGRAM_ERROR.into(), b"invalid datagram stream ID");
        }
        Ok((request? == self.request).then_some(datagram))
    }
}
