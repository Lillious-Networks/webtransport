/**
 * What this thread sends through the addon's own threads.
 *
 * Handing something over wakes one of them, which costs more than the handing
 * over itself, so what is sent in one go is handed over together: at the end
 * of the current task, or by the addon once enough of it waits.
 */

import { native as addon, type NativeSendStream } from "./native.ts";

let flushing = false;

/** Has what is queued handed over once the current task is done. */
export function flushSoon(): void {
  if (flushing) return;
  flushing = true;
  queueMicrotask(flush);
}

function flush(): void {
  flushing = false;
  addon.flushOutbox();
}

interface WaitingWrite {
  resolve: () => void;
  reject: (error: Error) => void;
}

/** Stream writes on their way, by token. */
const writes = new Map<number, WaitingWrite>();
let lastToken = 0;

/**
 * One callback tells of all writes that ended, where a native promise each
 * would cost this thread more than the write itself.
 */
const queue = new addon.WriteQueue(() => {
  const { tokens, failed } = queue.take();
  for (const token of tokens) {
    const write = writes.get(token);
    writes.delete(token);
    write?.resolve();
  }
  for (const { token, message } of failed) {
    const write = writes.get(token);
    writes.delete(token);
    write?.reject(new Error(message));
  }
});

/** Writes to a stream. Resolves once the transport has taken every byte. */
export function queueWrite(stream: NativeSendStream, bytes: Uint8Array): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    do lastToken = (lastToken + 1) >>> 0;
    while (writes.has(lastToken));
    writes.set(lastToken, { resolve, reject });
    queue.write(stream, bytes, lastToken);
    flushSoon();
  });
}
