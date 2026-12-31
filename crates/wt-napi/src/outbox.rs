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
                            WAITING_DATAGRAMS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                            // Unreliable: one that cannot be sent is lost.
                            let _ = session.send_datagram(&bytes);
                        }
                        // Its own task: a write waits for as long as its peer's
                        // window is full, and must hold up nobody else's.
                        Outgoing::Write {
                            stream,
                            bytes,
                            token,
                            done,
                        } => {
                            tokio::spawn(async move {
                                let error = stream.write_all(&bytes).await.err();
                                done.finished(
                                    token,
                                    error.map(|e| crate::to_napi_err(e).reason.to_string()),
                                );
                            });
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
    use std::sync::atomic::Ordering::Relaxed;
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
