//! Many datagrams for many sessions in one call.
//!
//! A server tells hundreds of players what happened around them at once. One
//! crossing from JS per datagram, each with a buffer object of its own, costs
//! the calling thread more than everything else it does to send them. Here it
//! makes one call with one buffer, and names the sessions by number.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, RwLock};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

/// Tasks that send, each with its own share of the sessions, so a server with
/// thousands of them is not held to what one core encrypts and queues.
const LANES: usize = 4;

/// Datagrams waiting for the sending tasks. Past this they are dropped, as a
/// datagram is when the transport's own buffer is full.
const MAX_WAITING: usize = 262_144;

/// Sessions by number. A session is here from the first time its number is
/// asked for until its JS handle goes.
fn sessions() -> &'static RwLock<HashMap<u32, wt_core::Session>> {
    static SESSIONS: OnceLock<RwLock<HashMap<u32, wt_core::Session>>> = OnceLock::new();
    SESSIONS.get_or_init(Default::default)
}

/// Gives a session its number, never 0 and never one in use.
pub(crate) fn number(session: &wt_core::Session) -> u32 {
    static LAST: AtomicU32 = AtomicU32::new(0);
    let mut sessions = sessions().write().unwrap_or_else(|e| e.into_inner());
    loop {
        let id = LAST.fetch_add(1, Relaxed).wrapping_add(1);
        if id != 0 && !sessions.contains_key(&id) {
            sessions.insert(id, session.clone());
            return id;
        }
    }
}

/// The session's JS handle is gone: nothing is sent to its number any more.
pub(crate) fn forget(id: u32) {
    let gone = sessions()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    // Dropped with the lock released.
    drop(gone);
}

struct Bulk {
    data: Arc<Vec<u8>>,
    /// Session, start and length of each datagram.
    parts: Vec<(u32, u32, u32)>,
}

static WAITING: AtomicUsize = AtomicUsize::new(0);

fn lanes() -> &'static [UnboundedSender<Bulk>] {
    static SENDERS: OnceLock<Vec<UnboundedSender<Bulk>>> = OnceLock::new();
    SENDERS.get_or_init(|| {
        (0..LANES)
            .map(|_| {
                let (sender, mut receiver) = unbounded_channel::<Bulk>();
                spawn(async move {
                    while let Some(bulk) = receiver.recv().await {
                        send(&bulk);
                        WAITING.fetch_sub(bulk.parts.len(), Relaxed);
                    }
                });
                sender
            })
            .collect()
    })
}

fn send(bulk: &Bulk) {
    let targets: Vec<Option<wt_core::Session>> = {
        let sessions = sessions().read().unwrap_or_else(|e| e.into_inner());
        bulk.parts
            .iter()
            .map(|(id, _, _)| sessions.get(id).cloned())
            .collect()
    };
    for (session, (_, start, length)) in targets.iter().zip(&bulk.parts) {
        if let Some(session) = session {
            let start = *start as usize;
            // Unreliable: one that cannot be sent is lost.
            let _ = session.send_datagram(&bulk.data[start..start + *length as usize]);
        }
    }
}

/// Sends datagrams that lie one after the other in `data`: the first
/// `lengths[0]` bytes go to session `sessions[0]`, and so on. Copies `data`.
/// Returns how many were taken for sending.
#[napi]
pub fn send_datagrams_to(
    sessions: Uint32Array,
    lengths: Uint32Array,
    data: Uint8Array,
) -> Result<u32> {
    if sessions.len() != lengths.len() {
        return Err(Error::new(
            Status::InvalidArg,
            "there must be one length for each session",
        ));
    }
    let total: usize = lengths.iter().map(|length| *length as usize).sum();
    if total > data.len() || u32::try_from(total).is_err() {
        return Err(Error::new(
            Status::InvalidArg,
            "the lengths add up to more bytes than there are",
        ));
    }
    let count = sessions.len();
    if count == 0 || WAITING.fetch_add(count, Relaxed) + count > MAX_WAITING {
        WAITING.fetch_sub(count, Relaxed);
        return Ok(0);
    }
    let bytes = Arc::new(data[..total].to_vec());
    let mut parts: [Vec<(u32, u32, u32)>; LANES] =
        std::array::from_fn(|_| Vec::with_capacity(count / LANES + 8));
    let mut start = 0u32;
    for (id, length) in sessions.iter().zip(lengths.iter()) {
        parts[*id as usize % LANES].push((*id, start, *length));
        start += *length;
    }
    for (lane, parts) in lanes().iter().zip(parts) {
        if !parts.is_empty() {
            let _ = lane.send(Bulk {
                data: bytes.clone(),
                parts,
            });
        }
    }
    Ok(count as u32)
}
