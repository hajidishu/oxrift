use anyhow::{Context, Result};
use bytes::Bytes;

use super::capsules::Capsule;

pub(super) const MTU: usize = 1280;
pub(super) const MAX_FLOWS: usize = 256;

pub(super) fn flush(
    output: &tokio::sync::mpsc::Sender<Capsule>,
    packets: Vec<Bytes>,
) -> Result<()> {
    for packet in packets {
        match output.try_send(Capsule::Packet(packet)) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
            Err(error) => return Err(error).context("MASQUE tunnel closed"),
        }
    }
    Ok(())
}
