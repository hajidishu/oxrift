use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use futures_util::task::AtomicWaker;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::protocol::{
    Destination,
    datagram::{DatagramBuffer, DatagramLink},
};

const QUEUE_SIZE: usize = 32;
pub(super) const MAX_PACKET: usize = 1200;

pub(super) struct Socket {
    local: SocketAddr,
    peer: SocketAddr,
    output: mpsc::Sender<DatagramBuffer>,
    input: Mutex<mpsc::Receiver<DatagramBuffer>>,
    writable: Arc<AtomicWaker>,
    relay: JoinHandle<()>,
}

impl Socket {
    pub(super) fn new(
        local: SocketAddr,
        peer: SocketAddr,
        target: Destination,
        mut link: DatagramLink,
    ) -> Arc<Self> {
        let (output, mut outgoing) = mpsc::channel::<DatagramBuffer>(QUEUE_SIZE);
        let (incoming, input) = mpsc::channel(QUEUE_SIZE);
        let writable = Arc::new(AtomicWaker::new());
        let notify = writable.clone();
        let relay = tokio::spawn(async move {
            loop {
                tokio::select! {
                    packet = outgoing.recv() => {
                        notify.wake();
                        let Some(packet) = packet else { break; };
                        if link.send(&target, &packet).await.is_err() {
                            break;
                        }
                    }
                    received = link.receive_from() => {
                        let Ok((packet, source)) = received else { break; };
                        if packet.len() <= MAX_PACKET
                            && !packet.is_empty()
                            && source.is_none_or(|source| source == target)
                        {
                            // Preserve UDP loss semantics when Quinn cannot drain the queue.
                            let _ = incoming.try_send(packet);
                        }
                    }
                }
            }
            drop(outgoing);
            notify.wake();
        });
        Arc::new(Self {
            local,
            peer,
            output,
            input: Mutex::new(input),
            writable,
            relay,
        })
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsQuicSocket")
            .field("peer", &self.peer)
            .finish()
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WriteReady(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer || transmit.contents.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS QUIC datagram",
            ));
        }
        let permit = self.output.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
        })?;
        permit.send(DatagramBuffer::copy(transmit.contents));
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut input = self.input.lock().expect("DNS QUIC receive lock poisoned");
        let packet = ready!(input.poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)?;
        buffers[0][..packet.len()].copy_from_slice(&packet);
        meta[0] = RecvMeta {
            addr: self.peer,
            len: packet.len(),
            stride: packet.len(),
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

#[derive(Debug)]
struct WriteReady(Arc<Socket>);

impl UdpPoller for WriteReady {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // This socket belongs to one Quinn endpoint and has one writer.
        self.0.writable.register(cx.waker());
        if self.0.output.is_closed() {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else if self.0.output.capacity() == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}
