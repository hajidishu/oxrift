use std::{io, sync::Arc};
use tokio::sync::{Mutex, mpsc};

/// Bidirectional host port. A packet always starts with an IPv4 or IPv6 header.
pub struct PacketPort {
    input: mpsc::Sender<Vec<u8>>,
    output: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    mtu: usize,
}
impl PacketPort {
    pub fn inject(&self, packet: &[u8]) -> bool {
        !packet.is_empty()
            && packet.len() <= self.mtu
            && matches!(packet[0] >> 4, 4 | 6)
            && self.input.try_reserve().is_ok_and(|slot| {
                slot.send(packet.to_vec());
                true
            })
    }
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() < self.mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match self.output.lock().expect("packet output").try_recv() {
            Ok(data) => {
                buf[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            }
            Err(mpsc::error::TryRecvError::Empty) => Ok(0),
            Err(_) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}
pub(super) enum Device {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    Native(Arc<tun_rs::AsyncDevice>),
    Packets {
        input: Mutex<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<Vec<u8>>,
    },
    #[cfg(unix)]
    Fd(tokio::io::unix::AsyncFd<std::fs::File>),
}
impl Device {
    pub(super) fn packets(mtu: usize) -> (Self, Arc<PacketPort>) {
        let (input, rx) = mpsc::channel(64);
        let (tx, output) = mpsc::channel(64);
        (
            Self::Packets {
                input: Mutex::new(rx),
                output: tx,
            },
            Arc::new(PacketPort {
                input,
                output: std::sync::Mutex::new(output),
                mtu,
            }),
        )
    }
    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            Self::Native(device) => device.recv(buf).await,
            Self::Packets { input, .. } => {
                let data = input
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(io::ErrorKind::BrokenPipe)?;
                buf[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            }
            #[cfg(unix)]
            Self::Fd(fd) => {
                use std::io::Read;
                let size = fd
                    .async_io(tokio::io::Interest::READABLE, |mut f| f.read(buf))
                    .await?;
                if size == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(size)
            }
        }
    }
    pub(super) async fn send(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            Self::Native(device) => device.send(data).await,
            Self::Packets { output, .. } => {
                match output.try_reserve() {
                    Ok(slot) => slot.send(data.to_vec()),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    // Packet interfaces drop on congestion instead of blocking the entire stack.
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
                Ok(data.len())
            }
            #[cfg(unix)]
            Self::Fd(fd) => {
                use std::io::Write;
                fd.async_io(tokio::io::Interest::WRITABLE, |mut f| f.write(data))
                    .await
            }
        }
    }
}
