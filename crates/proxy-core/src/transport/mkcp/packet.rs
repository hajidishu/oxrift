use std::io;

use bytes::BufMut;

pub(super) const MAX_DATAGRAM: usize = 4096;
pub(super) const DATA_HEADER: usize = 18;
pub(super) const MAX_ACKS: usize = 128;
const ACK_HEADER: usize = 17;
const CONTROL_HEADER: usize = 16;

const ACK: u8 = 0;
const DATA: u8 = 1;
const TERMINATE: u8 = 2;
const PING: u8 = 3;

pub(super) struct Segment<'a> {
    pub conversation: u16,
    pub closing: bool,
    pub message: Message<'a>,
}

pub(super) enum Message<'a> {
    Data {
        stamp: u32,
        sequence: u32,
        payload: &'a [u8],
    },
    Ack {
        window_end: u32,
        delivered: u32,
        stamp: u32,
        confirmed: &'a [u8],
    },
    Ping {
        delivered: u32,
        terminate: bool,
    },
}

pub(super) fn next<'a>(packet: &mut &'a [u8]) -> io::Result<Option<Segment<'a>>> {
    let data = *packet;
    if data.is_empty() {
        return Ok(None);
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid mKCP segment");
    let header = data.get(..4).ok_or_else(invalid)?;
    let conversation = u16::from_be_bytes([header[0], header[1]]);
    let closing = header[3] & 1 != 0;
    let u32_at = |offset: usize| {
        u32::from_be_bytes(data[offset..offset + 4].try_into().expect("checked header"))
    };
    let (length, message) = match header[2] {
        DATA if data.len() >= DATA_HEADER => {
            let length = usize::from(u16::from_be_bytes([data[16], data[17]])) + DATA_HEADER;
            let payload = data
                .get(DATA_HEADER..length)
                .filter(|data| !data.is_empty())
                .ok_or_else(invalid)?;
            (
                length,
                Message::Data {
                    stamp: u32_at(4),
                    sequence: u32_at(8),
                    payload,
                },
            )
        }
        ACK if data.len() >= ACK_HEADER => {
            let length = ACK_HEADER + usize::from(data[16]) * 4;
            let confirmed = data.get(ACK_HEADER..length).ok_or_else(invalid)?;
            (
                length,
                Message::Ack {
                    window_end: u32_at(4),
                    delivered: u32_at(8),
                    stamp: u32_at(12),
                    confirmed,
                },
            )
        }
        kind @ (TERMINATE | PING) if data.len() >= CONTROL_HEADER => (
            CONTROL_HEADER,
            Message::Ping {
                delivered: u32_at(8),

                terminate: kind == TERMINATE,
            },
        ),
        _ => return Err(invalid()),
    };
    *packet = &data[length..];
    Ok(Some(Segment {
        conversation,
        closing,
        message,
    }))
}

fn begin(output: &mut Vec<u8>, conversation: u16, command: u8, closing: bool) {
    output.clear();
    output.put_u16(conversation);
    output.put_u8(command);
    output.put_u8(u8::from(closing));
}

pub(super) fn data(output: &mut Vec<u8>, conversation: u16, numbers: [u32; 3], payload: &[u8]) {
    begin(output, conversation, DATA, false);
    for number in numbers {
        output.put_u32(number);
    }
    output.put_u16(payload.len() as u16);
    output.extend_from_slice(payload);
}

pub(super) fn ack(
    output: &mut Vec<u8>,
    conversation: u16,
    window_end: u32,
    delivered: u32,
    stamp: u32,
    confirmed: &[u32],
) {
    begin(output, conversation, ACK, false);
    output.put_u32(window_end);
    output.put_u32(delivered);
    output.put_u32(stamp);
    output.put_u8(confirmed.len() as u8);
    for &number in confirmed {
        output.put_u32(number);
    }
}

pub(super) fn control(
    output: &mut Vec<u8>,
    conversation: u16,
    sent: u32,
    received: u32,
    rto_ms: u32,
    terminate: bool,
) {
    begin(
        output,
        conversation,
        if terminate { TERMINATE } else { PING },
        terminate,
    );
    output.put_u32(sent);
    output.put_u32(received);
    output.put_u32(rto_ms);
}
