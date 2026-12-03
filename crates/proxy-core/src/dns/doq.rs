use anyhow::{Result, bail};
use hickory_proto::{
    op::{Edns, Message},
    rr::{
        RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};

const DNS_HEADER: usize = 12;
const MAX_MESSAGE: usize = u16::MAX as usize;
const PADDING_BLOCK: usize = 128;
const PROTOCOL_ERROR: quinn::VarInt = quinn::VarInt::from_u32(2);
const CANCELLED: quinn::VarInt = quinn::VarInt::from_u32(3);

pub(super) fn packet(request: &mut Message) -> Result<Vec<u8>> {
    if request
        .queries
        .iter()
        .any(|query| matches!(query.query_type(), RecordType::AXFR | RecordType::IXFR))
    {
        bail!("DoQ upstream does not handle zone transfers");
    }
    request.metadata.id = 0;
    let options = request.edns.get_or_insert_with(Edns::new).options_mut();
    options.remove(EdnsCode::Keepalive);
    options.remove(EdnsCode::Padding);
    let unpadded = request.to_vec()?;
    // RFC 9250 section 5.4 and RFC 8467 section 4.1.1 recommend 128-byte query blocks.
    let length = (unpadded.len() + 4).next_multiple_of(PADDING_BLOCK) - unpadded.len() - 4;
    request
        .edns
        .as_mut()
        .expect("EDNS configured")
        .options_mut()
        .insert(EdnsOption::Unknown(
            u16::from(EdnsCode::Padding),
            vec![0; length],
        ));
    Ok(request.to_vec()?)
}

pub(super) async fn query(connection: &quinn::Connection, packet: &[u8]) -> Result<Message> {
    let (send, receive) = connection.open_bi().await?;
    let mut stream = QueryStream {
        send,
        receive,
        finished: false,
    };
    let length = u16::try_from(packet.len())?;
    stream.send.write_all(&length.to_be_bytes()).await?;
    stream.send.write_all(packet).await?;
    stream.send.finish()?;
    stream.finished = true;

    let reply = match stream.receive.read_to_end(MAX_MESSAGE + 2).await {
        Ok(reply) => reply,
        Err(quinn::ReadToEndError::TooLong) => return protocol_error(connection),
        Err(error) => return Err(error.into()),
    };
    if reply.len() < 2 + DNS_HEADER
        || reply.len() - 2 != u16::from_be_bytes([reply[0], reply[1]]) as usize
    {
        return protocol_error(connection);
    }
    let Ok(mut reply) = Message::from_vec(&reply[2..]) else {
        return protocol_error(connection);
    };
    if reply.metadata.id != 0
        || reply
            .edns
            .as_ref()
            .is_some_and(|edns| edns.options().get(EdnsCode::Keepalive).is_some())
    {
        return protocol_error(connection);
    }
    if let Some(edns) = &mut reply.edns {
        edns.options_mut().remove(EdnsCode::Padding);
    }
    Ok(reply)
}

fn protocol_error<T>(connection: &quinn::Connection) -> Result<T> {
    connection.close(PROTOCOL_ERROR, b"invalid DoQ response");
    bail!("invalid DoQ response");
}

struct QueryStream {
    send: quinn::SendStream,
    receive: quinn::RecvStream,
    finished: bool,
}

impl Drop for QueryStream {
    fn drop(&mut self) {
        let _ = self.receive.stop(CANCELLED);
        // A finished request must stay finished. Reset only if cancellation interrupted the write.
        if !self.finished {
            let _ = self.send.reset(CANCELLED);
        }
    }
}
