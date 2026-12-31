//! Telling JS which sessions have ended, all in one call.
//!
//! A promise that waits for a session's end lives as long as the session, and
//! making it costs the JS thread a threadsafe function: more than all else it
//! does to take a session in.

use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;

/// How a session ended.
#[napi(object)]
pub struct SessionEnding {
    pub token: u32,
    pub close_code: u32,
    pub reason: String,
}

struct Endings {
    waiting: Mutex<Vec<SessionEnding>>,
    wake: ThreadsafeFunction<(), Unknown<'static>, (), Status, false, true, 0>,
}

/// The sessions one JS context waits for.
#[napi]
pub struct EndingQueue {
    endings: Arc<Endings>,
}

#[napi]
impl EndingQueue {
    /// `wake` is called when a session has ended; `take` then says which.
    #[napi(constructor)]
    pub fn new(wake: Function<'_, (), Unknown<'static>>) -> Result<Self> {
        let wake = wake
            .build_threadsafe_function::<()>()
            .weak::<true>()
            .callee_handled::<false>()
            .build()?;
        Ok(Self {
            endings: Arc::new(Endings {
                waiting: Mutex::default(),
                wake,
            }),
        })
    }

    /// Tells of the session's end under `token`.
    #[napi]
    pub fn watch(&self, session: &crate::WebTransportSession, token: u32) {
        let endings = self.endings.clone();
        let watch = session.inner.session.watch();
        spawn(async move {
            let info = crate::ended(watch).await;
            let first = {
                let mut waiting = endings.waiting.lock().unwrap_or_else(|e| e.into_inner());
                waiting.push(SessionEnding {
                    token,
                    close_code: info.close_code,
                    reason: info.reason,
                });
                waiting.len() == 1
            };
            // JS takes everything that waits, so only the first has to wake it.
            if first {
                endings
                    .wake
                    .call((), ThreadsafeFunctionCallMode::NonBlocking);
            }
        });
    }

    /// Takes the sessions that ended.
    #[napi]
    pub fn take(&self) -> Vec<SessionEnding> {
        std::mem::take(
            &mut *self
                .endings
                .waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }
}
