const RECORD_HEADER: usize = 5;
const MAX_RECORD: usize = (1 << 14) + 2048;
const MAX_HELLO: usize = 8192;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Default)]
pub(super) struct Handshake {
    client_hello: bool,
    server_tls13: Option<bool>,
}

impl Handshake {
    pub fn is_tls(&self) -> bool {
        self.client_hello || self.server_tls13.is_some()
    }

    pub fn can_switch(&self) -> bool {
        self.client_hello && self.server_tls13 == Some(true)
    }
}

#[derive(Default)]
pub(super) struct Records {
    header: [u8; RECORD_HEADER],
    header_len: usize,
    left: usize,
    invalid: bool,
    hello: Vec<u8>,
}

impl Records {
    pub fn invalid(&self) -> bool {
        self.invalid
    }

    pub fn observe(
        &mut self,
        mut bytes: &[u8],
        client: bool,
        handshake: &mut Handshake,
        find_cutover: bool,
    ) -> Option<usize> {
        let original_length = bytes.len();
        while !bytes.is_empty() && !self.invalid {
            if self.header_len < RECORD_HEADER {
                let count = (RECORD_HEADER - self.header_len).min(bytes.len());
                self.header[self.header_len..self.header_len + count]
                    .copy_from_slice(&bytes[..count]);
                self.header_len += count;
                bytes = &bytes[count..];
                if self.header_len < RECORD_HEADER {
                    break;
                }
                self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if !matches!(self.header[..], [20..=23, 3, 0..=3, _, _]) || self.left > MAX_RECORD {
                    self.invalid = true;
                    break;
                }
            }
            let count = self.left.min(bytes.len());
            let kind = self.header[0];
            if kind == 22 && count != 0 {
                if client && !handshake.client_hello {
                    handshake.client_hello = bytes[0] == 1;
                    self.invalid = !handshake.client_hello;
                } else if !client && handshake.server_tls13.is_none() {
                    self.server_hello(&bytes[..count], handshake);
                }
            }
            bytes = &bytes[count..];
            self.left -= count;
            if self.left == 0 {
                self.header_len = 0;
                if kind == 23 && find_cutover && handshake.can_switch() {
                    return Some(original_length - bytes.len());
                }
            }
        }
        None
    }

    fn server_hello(&mut self, bytes: &[u8], handshake: &mut Handshake) {
        let count = (MAX_HELLO - self.hello.len()).min(bytes.len());
        self.hello.extend_from_slice(&bytes[..count]);
        if self.hello.len() < 4 {
            return;
        }
        let size = 4 + usize::from(u16::from_be_bytes([self.hello[2], self.hello[3]]));
        if self.hello[0] != 2 || self.hello[1] != 0 || size > MAX_HELLO {
            self.invalid = true;
        } else if let Some(message) = self.hello.get(4..size) {
            if message.get(2..34) != Some(&HELLO_RETRY_RANDOM) {
                handshake.server_tls13 = Some(is_tls13_server_hello(message));
            }
            self.hello = Vec::new();
        }
        if self.invalid {
            self.hello = Vec::new();
        }
    }
}

fn is_tls13_server_hello(message: &[u8]) -> bool {
    let Some(&session_length) = message.get(34) else {
        return false;
    };
    if session_length > 32 || message.get(..2) != Some(&[3, 3]) {
        return false;
    }
    let start = 35 + usize::from(session_length);
    let Some(header) = message.get(start..start + 5) else {
        return false;
    };
    let [0x13, 1..=4, 0, upper, lower] = header else {
        return false;
    };
    let length = usize::from(u16::from_be_bytes([*upper, *lower]));
    let Some(mut extensions) = message.get(start + 5..start + 5 + length) else {
        return false;
    };
    while let Some(header) = extensions.get(..4) {
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let Some(value) = extensions.get(4..4 + length) else {
            return false;
        };
        if header[..2] == [0, 43] {
            return value == [3, 4];
        }
        extensions = &extensions[4 + length..];
    }
    false
}
