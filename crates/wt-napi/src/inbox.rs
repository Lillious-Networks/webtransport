//! Reading streams without a promise for each chunk.
//!
//! A pulled read costs the JS thread a promise, a threadsafe function and a
//! callback, for the few bytes a player sends at a time. Here each stream is
//! read by a task of the addon, and JS takes everything that has arrived on
//! all of them in one call.

use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use tokio::sync::Semaphore;

/// Bytes of one stream that may wait for JS. Past this the stream is not read
/// on, so its peer is held back by flow control as with a pulled read.
const MAX_WAITING_PER_STREAM: usize = 65_536;

struct Inbox {
    waiting: Mutex<Arrived>,
    wake: ThreadsafeFunction<(), Unknown<'static>, (), Status, false, true, 0>,
}

#[derive(Default)]
struct Arrived {
    tokens: Vec<u32>,
    lengths: Vec<u32>,
    data: Vec<u8>,
    ended: Vec<EndedRead>,
    /// Room to give back to each stream once JS has its bytes.
    room: Vec<(Arc<Semaphore>, usize)>,
}

/// A stream that ended, and why when it did not end well.
#[napi(object)]
pub struct EndedRead {
    pub token: u32,
    pub message: Option<String>,
}

/// What arrived since the last time it was taken: `data` holds the chunks one
/// after the other. A stream in `ended` has no more after the ones here.
#[napi(object)]
pub struct ArrivedChunks {
    pub tokens: Uint32Array,
    pub lengths: Uint32Array,
    pub data: Uint8Array,
    pub ended: Vec<EndedRead>,
}

impl Inbox {
    fn put(&self, add: impl FnOnce(&mut Arrived)) {
        let first = {
            let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            let first = waiting.tokens.is_empty() && waiting.ended.is_empty();
            add(&mut waiting);
            first
        };
        // JS takes everything that waits, so only the first has to wake it.
        if first {
            self.wake.call((), ThreadsafeFunctionCallMode::NonBlocking);
        }
    }
}

/// The streams one JS context reads.
#[napi]
pub struct ReadQueue {
    inbox: Arc<Inbox>,
}

#[napi]
impl ReadQueue {
    /// `wake` is called when something has arrived; `take` then gives it.
    #[napi(constructor)]
    pub fn new(wake: Function<'_, (), Unknown<'static>>) -> Result<Self> {
        let wake = wake
            .build_threadsafe_function::<()>()
            .weak::<true>()
            .callee_handled::<false>()
            .build()?;
        Ok(Self {
            inbox: Arc::new(Inbox {
                waiting: Mutex::default(),
                wake,
            }),
        })
    }

    /// Reads the stream to its end. What it brings carries `token`.
    #[napi]
    pub fn read(&self, stream: &crate::WtRecvStream, token: u32) {
        let inbox = self.inbox.clone();
        let stream = stream.inner.clone();
        let room = Arc::new(Semaphore::new(MAX_WAITING_PER_STREAM));
        spawn(async move {
            let message = loop {
                match stream.read_chunk(None).await {
                    Ok(Some(chunk)) => {
                        let size = chunk.len().min(MAX_WAITING_PER_STREAM);
                        // Never closed, so this only fails if that changes.
                        let Ok(taken) = room.acquire_many(size as u32).await else {
                            break None;
                        };
                        taken.forget();
                        inbox.put(|waiting| {
                            waiting.tokens.push(token);
                            waiting.lengths.push(chunk.len() as u32);
                            waiting.data.extend_from_slice(&chunk);
                            waiting.room.push((room.clone(), size));
                        });
                    }
                    Ok(None) => break None,
                    Err(e) => break Some(crate::to_napi_err(e).reason.to_string()),
                }
            };
            inbox.put(|waiting| waiting.ended.push(EndedRead { token, message }));
        });
    }

    /// Takes what has arrived.
    #[napi]
    pub fn take(&self) -> ArrivedChunks {
        let arrived =
            std::mem::take(&mut *self.inbox.waiting.lock().unwrap_or_else(|e| e.into_inner()));
        for (room, size) in arrived.room {
            room.add_permits(size);
        }
        ArrivedChunks {
            tokens: Uint32Array::new(arrived.tokens),
            lengths: Uint32Array::new(arrived.lengths),
            data: Uint8Array::new(arrived.data),
            ended: arrived.ended,
        }
    }
}
