//! Sending off the JS thread.
//!
//! Starting a stream write through a napi promise costs the calling thread a
//! threadsafe function, a spawned task and a woken runtime worker, and sending
//! a datagram there takes the connection's lock while the network threads hold
//! it. For a server sending tens of thousands of messages a second from one JS
//! thread that is most of what the thread does. Here the JS thread only copies
//! the bytes and puts them in a queue; one task on the addon's runtime takes
//! them out, and what finished is reported back in batches.
//!
//! Waking that task is itself a system call, so what is queued waits until the
//! JS side flushes (once per task of its event loop) or `FLUSH_AT` of it wait.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

/// Datagrams waiting for the sending task. Past this they are dropped, as a
/// datagram is when the transport's own buffer is full.
const MAX_WAITING_DATAGRAMS: usize = 65_536;

/// How much is held at most before it is handed over without a flush, so a
/// long task of the event loop does not keep back what it sent at its start.
const FLUSH_AT: usize = 128;

enum Outgoing {
    Datagram(wt_core::Session, Vec<u8>),
    Write {
        stream: Arc<wt_core::SendStream>,
        bytes: Vec<u8>,
        token: u32,
        done: Arc<Done>,
    },
    /// The writes of one `writeMany`, their bytes one after the other.
    Writes {
        data: Vec<u8>,
        parts: Vec<Part>,
        done: Arc<Done>,
    },
}

struct Part {
    stream: Arc<wt_core::SendStream>,
    length: usize,
    token: u32,
}

/// Streams by number, from the first time it is asked for until the JS handle
/// goes.
static STREAMS: Mutex<Option<HashMap<u32, Arc<wt_core::SendStream>>>> = Mutex::new(None);

/// Gives a stream its number, never 0 and never one in use.
pub(crate) fn number_stream(stream: &Arc<wt_core::SendStream>) -> u32 {
    static LAST: AtomicU32 = AtomicU32::new(0);
    let mut streams = STREAMS.lock().unwrap_or_else(|e| e.into_inner());
    let streams = streams.get_or_insert_with(Default::default);
    loop {
        let id = LAST.fetch_add(1, Relaxed).wrapping_add(1);
        if id != 0 && !streams.contains_key(&id) {
            streams.insert(id, stream.clone());
            return id;
        }
    }
}

/// The stream's JS handle is gone. What it has queued is still written.
pub(crate) fn forget_stream(id: u32) {
    let gone = STREAMS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
        .and_then(|streams| streams.remove(&id));
    // Dropped with the lock released.
    drop(gone);
}

/// Its own task: a write waits for as long as its peer's window is full, and
/// must hold up nobody else's.
fn write(stream: Arc<wt_core::SendStream>, bytes: Vec<u8>, token: u32, done: Arc<Done>) {
    tokio::spawn(async move {
        let error = stream.write_all(&bytes).await.err();
        done.finished(
            token,
            error.map(|e| crate::to_napi_err(e).reason.to_string()),
        );
    });
}

/// Finished writes of one JS context, not yet told to it.
struct Done {
    waiting: Mutex<Finished>,
    wake: ThreadsafeFunction<(), Unknown<'static>, (), Status, false, true, 0>,
}

#[derive(Default)]
struct Finished {
    tokens: Vec<u32>,
    failed: Vec<FailedWrite>,
}

/// A write that did not go through, and why.
#[napi(object)]
pub struct FailedWrite {
    pub token: u32,
    pub message: String,
}

/// The writes that ended since the last time they were taken.
#[napi(object)]
pub struct FinishedWrites {
    pub tokens: Uint32Array,
    pub failed: Vec<FailedWrite>,
}

impl Done {
    fn finished(&self, token: u32, error: Option<String>) {
        let first = {
            let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            let first = waiting.tokens.is_empty() && waiting.failed.is_empty();
            match error {
                None => waiting.tokens.push(token),
                Some(message) => waiting.failed.push(FailedWrite { token, message }),
            }
            first
        };
        // JS takes everything that waits, so only the first has to wake it.
        if first {
            self.wake.call((), ThreadsafeFunctionCallMode::NonBlocking);
        }
    }
}

/// Queued and not yet handed over.
static QUEUED: Mutex<Vec<Outgoing>> = Mutex::new(Vec::new());

static WAITING_DATAGRAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The queue every JS context of the process sends through.
fn outbox() -> &'static UnboundedSender<Vec<Outgoing>> {
    static OUTBOX: OnceLock<UnboundedSender<Vec<Outgoing>>> = OnceLock::new();
    OUTBOX.get_or_init(|| {
        let (sender, mut receiver) = unbounded_channel::<Vec<Outgoing>>();
        spawn(async move {
            while let Some(batch) = receiver.recv().await {
                for next in batch {
                    match next {
                        Outgoing::Datagram(session, bytes) => {
                            WAITING_DATAGRAMS.fetch_sub(1, Relaxed);
                            // Unreliable: one that cannot be sent is lost.
                            let _ = session.send_datagram(&bytes);
                        }
                        Outgoing::Write {
                            stream,
                            bytes,
                            token,
                            done,
                        } => write(stream, bytes, token, done),
                        Outgoing::Writes { data, parts, done } => {
                            let mut start = 0;
                            for part in parts {
                                // A copy each, so one slow peer does not keep
                                // the bytes of all the others.
                                let bytes = data[start..start + part.length].to_vec();
                                start += part.length;
                                write(part.stream, bytes, part.token, done.clone());
                            }
                        }
                    }
                }
            }
        });
        sender
    })
}

fn queue(next: Outgoing) {
    let mut queued = QUEUED.lock().unwrap_or_else(|e| e.into_inner());
    queued.push(next);
    if queued.len() >= FLUSH_AT {
        hand_over(&mut queued);
    }
}

/// Called with the queue locked, so two contexts cannot swap their batches.
fn hand_over(queued: &mut Vec<Outgoing>) {
    if !queued.is_empty() {
        let _ = outbox().send(std::mem::replace(queued, Vec::with_capacity(FLUSH_AT)));
    }
}

/// Hands over what is queued. Without it, up to `FLUSH_AT` entries stay.
#[napi]
pub fn flush_outbox() {
    hand_over(&mut QUEUED.lock().unwrap_or_else(|e| e.into_inner()));
}

/// Queues a datagram. False when too many wait already.
pub(crate) fn queue_datagram(session: &wt_core::Session, payload: &[u8]) -> bool {
    if WAITING_DATAGRAMS.fetch_add(1, Relaxed) >= MAX_WAITING_DATAGRAMS {
        WAITING_DATAGRAMS.fetch_sub(1, Relaxed);
        return false;
    }
    queue(Outgoing::Datagram(session.clone(), payload.to_vec()));
    true
}

/// The stream writes of one JS context.
#[napi]
pub struct WriteQueue {
    done: Arc<Done>,
}

#[napi]
impl WriteQueue {
    /// `wake` is called when writes have ended; `take` then says which.
    #[napi(constructor)]
    pub fn new(wake: Function<'_, (), Unknown<'static>>) -> Result<Self> {
        let wake = wake
            .build_threadsafe_function::<()>()
            .weak::<true>()
            .callee_handled::<false>()
            .build()?;
        Ok(Self {
            done: Arc::new(Done {
                waiting: Mutex::default(),
                wake,
            }),
        })
    }

    /// Queues a write. The chunk is copied: JS may change it afterwards. The
    /// caller sends a stream's next write once this one has ended, which is
    /// what keeps a stream's bytes in order.
    #[napi]
    pub fn write(&self, stream: &crate::WtSendStream, chunk: Uint8Array, token: u32) {
        queue(Outgoing::Write {
            stream: stream.inner.clone(),
            bytes: chunk.as_ref().to_vec(),
            token,
            done: self.done.clone(),
        });
    }

    /// Queues a write to each of `streams` (their numbers) in one call: the
    /// first `lengths[0]` bytes of `data` go to `streams[0]`, and so on. As
    /// `write` otherwise, and hands over what is queued.
    #[napi]
    pub fn write_many(
        &self,
        streams: Uint32Array,
        lengths: Uint32Array,
        tokens: Uint32Array,
        data: Uint8Array,
    ) -> Result<()> {
        let total: usize = lengths.iter().map(|length| *length as usize).sum();
        if streams.len() != lengths.len() || streams.len() != tokens.len() || total > data.len() {
            return Err(Error::new(
                Status::InvalidArg,
                "there must be a length and a token for each stream, and the bytes of all",
            ));
        }
        let mut bytes = Vec::with_capacity(total);
        let mut parts = Vec::with_capacity(streams.len());
        let mut gone = Vec::new();
        {
            let numbered = STREAMS.lock().unwrap_or_else(|e| e.into_inner());
            let mut start = 0;
            for i in 0..streams.len() {
                let (length, token) = (lengths[i] as usize, tokens[i]);
                match numbered.as_ref().and_then(|all| all.get(&streams[i])) {
                    Some(stream) => {
                        bytes.extend_from_slice(&data[start..start + length]);
                        parts.push(Part {
                            stream: stream.clone(),
                            length,
                            token,
                        });
                    }
                    None => gone.push(token),
                }
                start += length;
            }
        }
        for token in gone {
            self.done
                .finished(token, Some("the stream is closed".to_string()));
        }
        let mut queued = QUEUED.lock().unwrap_or_else(|e| e.into_inner());
        queued.push(Outgoing::Writes {
            data: bytes,
            parts,
            done: self.done.clone(),
        });
        hand_over(&mut queued);
        Ok(())
    }

    /// Takes the writes that ended.
    #[napi]
    pub fn take(&self) -> FinishedWrites {
        let finished =
            std::mem::take(&mut *self.done.waiting.lock().unwrap_or_else(|e| e.into_inner()));
        FinishedWrites {
            tokens: Uint32Array::new(finished.tokens),
            failed: finished.failed,
        }
    }
}
