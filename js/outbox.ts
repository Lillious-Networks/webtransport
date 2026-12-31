/**
 * What this thread sends through the addon's own threads.
 *
 * Handing something over wakes one of them, which costs more than the handing
 * over itself, so what is sent in one go is handed over together: at the end
 * of the current task, or by the addon once enough of it waits.
 */

import { native as addon } from "./native.ts";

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

// Writes waiting for the end of the current task: they are handed over in one
// call, as each call costs this thread more than what it carries.
let streams = new Uint32Array(256);
let lengths = new Uint32Array(256);
let tokens = new Uint32Array(256);
let data = new Uint8Array(65_536);
let count = 0;
let used = 0;

/** `data` is never made smaller than this, and halved after so many calls in a row that filled less than a quarter. */
const KEPT_BYTES = 1_048_576;
const ROOMY_FLUSHES = 2_000;
let roomy = 0;

function grown<T extends Uint32Array | Uint8Array>(old: T, size: number): T {
  const larger = new (old.constructor as new (size: number) => T)(size);
  larger.set(old);
  return larger;
}

function flushWrites(): void {
  const [writes, bytes] = [count, used];
  count = 0;
  used = 0;
  queue.writeMany(
    streams.subarray(0, writes),
    lengths.subarray(0, writes),
    tokens.subarray(0, writes),
    data.subarray(0, bytes),
  );
  // What a busy time needed is let go once it has long been too much: making
  // it anew at each large moment costs more than keeping it.
  if (data.length <= KEPT_BYTES || bytes * 4 > data.length) roomy = 0;
  else if (++roomy >= ROOMY_FLUSHES) {
    roomy = 0;
    data = new Uint8Array(data.length / 2);
  }
}

/**
 * Writes to a stream, given by its number. Resolves once the transport has
 * taken every byte.
 */
export function queueWrite(stream: number, bytes: Uint8Array): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    do lastToken = (lastToken + 1) >>> 0;
    while (writes.has(lastToken));
    writes.set(lastToken, { resolve, reject });
    if (count === streams.length) {
      streams = grown(streams, count * 2);
      lengths = grown(lengths, count * 2);
      tokens = grown(tokens, count * 2);
    }
    if (used + bytes.length > data.length) data = grown(data, Math.max(data.length * 2, (used + bytes.length) * 2));
    data.set(bytes, used);
    streams[count] = stream;
    lengths[count] = bytes.length;
    tokens[count] = lastToken;
    used += bytes.length;
    if (++count === 1) queueMicrotask(flushWrites);
  });
}
