use std::{collections::BTreeMap, io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
    time::{Instant, sleep_until},
};

use super::{
    Config,
    packet::{self, MAX_ACKS, MAX_DATAGRAM, Message},
};

const ACK_DELAY: Duration = Duration::from_millis(8);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) enum Input {
    Socket,
    Listener(mpsc::Receiver<Bytes>),
}

pub(super) struct Peer {
    pub socket: Arc<UdpSocket>,
    pub address: SocketAddr,
    pub conversation: u16,
    pub input: Input,
}

struct Pending {
    data: Bytes,
    due: Instant,
    misses: u8,
}

struct SendWindow {
    next: u32,
    peer_end: u32,
    segments: BTreeMap<u32, Pending>,
    retransmit: Option<Instant>,
    rtt: Option<(Duration, Duration)>,
    rto: Duration,
    budget: usize,
    refill: Instant,
}

impl SendWindow {
    fn new(now: Instant, config: &Config) -> Self {
        Self {
            next: 0,
            peer_end: config.send_burst.min(32) as u32,
            segments: BTreeMap::new(),
            retransmit: None,
            rtt: None,
            rto: Duration::from_millis(200),
            budget: config.send_burst,
            refill: now + config.tti,
        }
    }

    fn acknowledge(&mut self, received: u32) {
        if received <= self.next {
            while self
                .segments
                .first_key_value()
                .is_some_and(|(&seq, _)| seq < received)
            {
                self.segments.pop_first();
            }
        }
    }

    fn sample_rtt(&mut self, sample: Duration, tti: Duration) {
        let (mean, variance) = self.rtt.map_or((sample, sample / 2), |(mean, variance)| {
            (
                (7 * mean + sample) / 8,
                (3 * variance + mean.abs_diff(sample)) / 4,
            )
        });
        self.rtt = Some((mean, variance));
        self.rto =
            (mean + 4 * variance).clamp(tti.max(Duration::from_millis(60)), Duration::from_secs(3));
    }

    fn unacknowledged(&self) -> u32 {
        self.segments
            .first_key_value()
            .map_or(self.next, |(&seq, _)| seq)
    }

    fn can_send(&self, config: &Config) -> bool {
        self.budget != 0
            && self.next < self.peer_end
            && self.next < u32::MAX
            && self.segments.len() < config.send_window
    }

    fn schedule(&mut self, due: Instant) {
        self.retransmit = Some(self.retransmit.map_or(due, |old| old.min(due)));
    }

    fn tick(&mut self, now: Instant, config: &Config) {
        if now >= self.refill {
            self.refill = now + config.tti;
            self.budget = config.send_burst;
        }
    }
}

#[derive(Default)]
struct ReceiveWindow {
    next: u32,
    offset: usize,
    segments: BTreeMap<u32, (Bytes, u32)>,
    stamp: u32,
    ack_due: Option<Instant>,
}

impl ReceiveWindow {
    fn schedule_ack(&mut self, now: Instant) {
        self.ack_due.get_or_insert(now + ACK_DELAY);
    }
}

pub(super) async fn run(config: Arc<Config>, mut peer: Peer, io: DuplexStream) -> io::Result<()> {
    let (mut app_input, mut app_output) = tokio::io::split(io);
    let mut datagram = [0; MAX_DATAGRAM];
    let mut app_data = [0; 1460];
    let mut wire = DatagramWriter {
        segment: Vec::new(),
        wrapped: Vec::new(),
        counter: 0,
    };
    let start = Instant::now();
    let mut tx = SendWindow::new(start, &config);
    let mut rx = ReceiveWindow::default();
    let mut last_seen = start;
    let mut next_ping = start + PING_INTERVAL;
    let mut drain = None;
    let mut peer_terminated = false;
    let mut terminate_sent = None;
    let mut next_terminate = None;

    loop {
        let now = Instant::now();
        if now >= last_seen + IDLE_TIMEOUT || drain.is_some_and(|when| now >= when + DRAIN_TIMEOUT)
        {
            return Ok(());
        }
        tx.tick(now, &config);

        if rx.ack_due.is_some_and(|due| now >= due) {
            write_ack(&mut wire, &peer, &config, &rx).await?;
            rx.ack_due = if rx.segments.is_empty() {
                None
            } else {
                Some(now + tx.rto / 2)
            };
        }

        if peer_terminated {
            if !rx.segments.contains_key(&rx.next) {
                return Ok(());
            }
        } else if drain.is_some_and(|when| now >= when) && tx.segments.is_empty() {
            let sent = *terminate_sent.get_or_insert(now);
            if now >= sent + Duration::from_secs(1) {
                return Ok(());
            }
            if next_terminate.is_none_or(|time| now >= time) {
                wire.control(&peer, &config, &tx, &rx, true).await?;
                next_terminate = Some(now + Duration::from_millis(250));
            }
        } else if now >= next_ping {
            wire.control(&peer, &config, &tx, &rx, false).await?;
            next_ping = now + PING_INTERVAL;
        }

        if !peer_terminated && tx.budget > 0 && tx.retransmit.is_some_and(|due| now >= due) {
            let first = tx.unacknowledged();
            let stamp = timestamp(start, now);
            let mut next = None;
            for (&sequence, pending) in &mut tx.segments {
                if pending.due <= now && tx.budget > 0 {
                    packet::data(
                        &mut wire.segment,
                        peer.conversation,
                        [stamp, sequence, first],
                        &pending.data,
                    );
                    wire.send(&peer, &config).await?;
                    pending.due = now + tx.rto;
                    pending.misses = 0;
                    tx.budget -= 1;
                }
                next = Some(next.map_or(pending.due, |due: Instant| due.min(pending.due)));
            }
            tx.retransmit = next;
        }

        let deadline = if peer_terminated {
            let deadline = last_seen + DRAIN_TIMEOUT;
            if deadline <= now {
                return Ok(());
            }
            deadline
        } else if let (Some(sent), Some(retry)) = (terminate_sent, next_terminate) {
            retry.min(sent + Duration::from_secs(1))
        } else {
            let retransmit = if tx.budget == 0 {
                Some(tx.refill)
            } else {
                tx.retransmit
            };
            let drain_deadline = drain.map(|when| {
                if now >= when {
                    when + DRAIN_TIMEOUT
                } else {
                    when
                }
            });
            [rx.ack_due, retransmit, drain_deadline]
                .into_iter()
                .flatten()
                .fold((last_seen + IDLE_TIMEOUT).min(next_ping), Instant::min)
        };
        let deliver = rx
            .segments
            .get(&rx.next)
            .map(|(data, _)| &data[rx.offset..]);
        tokio::select! {
            result = receive(&peer.socket, &mut peer.input, &mut datagram, &config), if !peer_terminated => {
                let Some(mut input) = result? else { continue; };
                while let Ok(Some(segment)) = packet::next(&mut input) {
                    if segment.conversation != peer.conversation { break; }
                    let now = Instant::now();
                    last_seen = now;
                    match segment.message {
                        Message::Data { stamp, sequence, payload } => {
                            if sequence < rx.next.saturating_add(config.receive_window) {
                                if sequence >= rx.next {
                                    rx.segments.entry(sequence).or_insert_with(|| (Bytes::copy_from_slice(payload), stamp));
                                }
                                rx.stamp = stamp;
                                rx.schedule_ack(now);
                            }
                        }
                        Message::Ack { window_end, delivered, stamp, confirmed } => {
                            if delivered <= tx.next {
                                tx.peer_end = tx.peer_end.max(window_end);
                                tx.acknowledge(delivered);
                                let mut largest = None;
                                for value in confirmed.chunks_exact(4) {
                                    let seq = u32::from_be_bytes(value.try_into().expect("ACK number size"));
                                    if tx.segments.remove(&seq).is_some() {
                                        largest = largest.max(Some(seq));
                                    }
                                }
                                if let Some(largest) = largest {
                                    let sample = timestamp(start, now).wrapping_sub(stamp);
                                    if sample < 10_000 {
                                        tx.sample_rtt(Duration::from_millis(sample.into()), config.tti);
                                    }
                                    let mut fast = false;
                                    for (_, pending) in tx.segments.range_mut(..largest) {
                                        pending.misses = pending.misses.saturating_add(1);
                                        if pending.misses >= 3 {
                                            pending.due = now;
                                            fast = true;
                                        }
                                    }
                                    if fast { tx.schedule(now); }
                                }
                            }
                        }
                        Message::Ping { delivered, terminate } => {
                            tx.acknowledge(delivered);
                            if terminate {
                                if terminate_sent.is_none() { wire.control(&peer, &config, &tx, &rx, true).await?; }
                                peer_terminated = true;
                            } else {
                                rx.schedule_ack(now);
                                // A close announcement is followed by the terminate command.
                                if segment.closing {
                                    rx.ack_due = Some(now);
                                }
                            }
                        }
                    }
                }
            }
            result = app_input.read(&mut app_data[..config.mss]), if drain.is_none() && !peer_terminated && tx.can_send(&config) => {
                let length = result?;
                let now = Instant::now();
                if length == 0 {
                    drain = Some(now + Duration::from_millis(150));
                } else {
                    let sequence = tx.next;
                    let first = tx.unacknowledged();
                    packet::data(&mut wire.segment, peer.conversation, [timestamp(start, now), sequence, first], &app_data[..length]);
                    wire.send(&peer, &config).await?;
                    let due = now + tx.rto;
                    tx.segments.insert(sequence, Pending {
                        data: Bytes::copy_from_slice(&app_data[..length]), due, misses: 0,
                    });
                    tx.schedule(due);
                    tx.next += 1;
                    tx.budget -= 1;
                }
            }
            result = app_output.write(deliver.unwrap_or_default()), if deliver.is_some() => {
                let count = result?;
                if count == 0 { return Ok(()); }
                rx.offset += count;
                let (data, stamp) = &rx.segments[&rx.next];
                if rx.offset == data.len() {
                    rx.stamp = *stamp;
                    rx.segments.remove(&rx.next);
                    rx.next = rx.next.saturating_add(1);
                    rx.offset = 0;
                    rx.schedule_ack(Instant::now());
                }
            }
            _ = sleep_until(deadline) => {}
        }
    }
}

fn timestamp(start: Instant, now: Instant) -> u32 {
    now.duration_since(start).as_millis() as u32
}

async fn receive<'a>(
    socket: &UdpSocket,
    input: &mut Input,
    buffer: &'a mut [u8],
    config: &Config,
) -> io::Result<Option<&'a [u8]>> {
    match input {
        Input::Socket => {
            let length = socket.recv(buffer).await?;
            Ok(config.format.open(&mut buffer[..length]))
        }
        Input::Listener(queue) => {
            let packet = queue
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "mKCP listener closed"))?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(Some(&buffer[..packet.len()]))
        }
    }
}

async fn write_ack(
    wire: &mut DatagramWriter,
    peer: &Peer,
    config: &Config,
    rx: &ReceiveWindow,
) -> io::Result<()> {
    let window_end = rx.next.saturating_add(config.receive_window);
    let limit = ((config.mss + 1) / 4).clamp(1, MAX_ACKS);
    let mut acknowledged = [0; MAX_ACKS];
    let mut keys = rx.segments.keys();
    loop {
        let mut count = 0;
        for (&seq, number) in keys.by_ref().zip(acknowledged[..limit].iter_mut()) {
            *number = seq;
            count += 1;
        }
        packet::ack(
            &mut wire.segment,
            peer.conversation,
            window_end,
            rx.next,
            rx.stamp,
            &acknowledged[..count],
        );
        wire.send(peer, config).await?;
        if count < limit {
            return Ok(());
        }
    }
}

struct DatagramWriter {
    segment: Vec<u8>,
    wrapped: Vec<u8>,
    counter: u32,
}

impl DatagramWriter {
    async fn send(&mut self, peer: &Peer, config: &Config) -> io::Result<()> {
        self.counter = self.counter.wrapping_add(1);
        let data = config.format.seal(
            &self.segment,
            &mut self.wrapped,
            self.counter,
            peer.conversation,
        )?;
        match peer.input {
            Input::Socket => peer.socket.send(data).await?,
            Input::Listener(_) => peer.socket.send_to(data, peer.address).await?,
        };
        Ok(())
    }

    async fn control(
        &mut self,
        peer: &Peer,
        config: &Config,
        tx: &SendWindow,
        rx: &ReceiveWindow,
        terminate: bool,
    ) -> io::Result<()> {
        packet::control(
            &mut self.segment,
            peer.conversation,
            tx.unacknowledged(),
            rx.next,
            tx.rto.as_millis() as u32,
            terminate,
        );
        self.send(peer, config).await
    }
}
