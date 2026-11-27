use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use zeroize::Zeroizing;

use super::cipher::random;

pub type TicketId = [u8; 16];
pub type ForwardSecret = Zeroizing<[u8; 64]>;

const MAX_TICKETS: usize = 32_768;
const MAX_REPLAYS: usize = 131_072;
const MAX_PER_TICKET: usize = 4_096;

#[derive(Clone, Default)]
pub struct ClientCache(Arc<Mutex<Option<CachedTicket>>>);

#[derive(Clone)]
pub struct CachedTicket {
    pub id: TicketId,
    pub secret: ForwardSecret,
    expires: Instant,
}

impl ClientCache {
    pub fn get(&self) -> Option<CachedTicket> {
        let mut current = self.0.lock().expect("client ticket cache lock poisoned");
        if current
            .as_ref()
            .is_some_and(|ticket| ticket.expires <= Instant::now())
        {
            *current = None;
        }
        current.clone()
    }

    pub fn remember(&self, id: TicketId, secret: ForwardSecret) {
        let seconds = u16::from_be_bytes([id[0], id[1]]);
        if seconds != 0 {
            let ticket = CachedTicket {
                id,
                secret,
                expires: Instant::now() + Duration::from_secs(u64::from(seconds)),
            };
            *self.0.lock().expect("client ticket cache lock poisoned") = Some(ticket);
        }
    }

    pub fn discard(&self, id: TicketId) {
        let mut current = self.0.lock().expect("client ticket cache lock poisoned");
        if current.as_ref().is_some_and(|ticket| ticket.id == id) {
            *current = None;
        }
    }
}

#[derive(Default)]
struct TicketStore {
    tickets: HashMap<TicketId, ServerTicket>,
    expiry: BinaryHeap<Reverse<(Instant, TicketId)>>,
    replays: usize,
}

struct ServerTicket {
    secret: ForwardSecret,
    seen: HashSet<[u8; 32]>,
}

#[derive(Default)]
pub struct ServerCache(Mutex<TicketStore>);

pub enum Resume {
    Accepted(ForwardSecret),
    Stale,
    Duplicate,
}

impl ServerCache {
    pub fn issue(&self, seconds: u16, secret: ForwardSecret) -> Result<TicketId> {
        let mut store = self.0.lock().expect("server ticket cache lock poisoned");
        let now = Instant::now();
        store.expire(now);
        let seconds = if store.tickets.len() >= MAX_TICKETS || store.replays >= MAX_REPLAYS {
            0
        } else {
            seconds
        };
        let mut id = random::<16>()?;
        id[..2].copy_from_slice(&seconds.to_be_bytes());
        if seconds != 0 {
            while store.tickets.contains_key(&id) {
                id = random::<16>()?;
                id[..2].copy_from_slice(&seconds.to_be_bytes());
            }
            store.tickets.insert(
                id,
                ServerTicket {
                    secret,
                    seen: HashSet::new(),
                },
            );
            store
                .expiry
                .push(Reverse((now + Duration::from_secs(u64::from(seconds)), id)));
        }
        Ok(id)
    }

    pub fn claim(&self, id: TicketId, shared: &[u8; 32]) -> Resume {
        let mut store = self.0.lock().expect("server ticket cache lock poisoned");
        store.expire(Instant::now());
        let full = store.replays >= MAX_REPLAYS;
        let Some(ticket) = store.tickets.get_mut(&id) else {
            return Resume::Stale;
        };
        if full || ticket.seen.len() >= MAX_PER_TICKET {
            return Resume::Stale;
        }
        if !ticket.seen.insert(*blake3::hash(shared).as_bytes()) {
            return Resume::Duplicate;
        }
        let secret = ticket.secret.clone();
        store.replays += 1;
        Resume::Accepted(secret)
    }
}

impl TicketStore {
    fn expire(&mut self, now: Instant) {
        while let Some(&Reverse((deadline, id))) = self.expiry.peek() {
            if deadline > now {
                break;
            }
            self.expiry.pop();
            if let Some(removed) = self.tickets.remove(&id) {
                self.replays -= removed.seen.len();
            }
        }
    }
}
