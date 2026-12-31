/**
 * Stream reads whose chunks come from the addon together, for all streams at
 * once, where a pulled read costs this thread a promise for each chunk.
 */

import { toWebTransportError } from "./errors.ts";
import { native as addon, type NativeRecvStream } from "./native.ts";

interface Reading {
  onChunk: (chunk: Uint8Array) => void;
  resolve: () => void;
  reject: (error: unknown) => void;
  stream: NativeRecvStream;
}

/** Streams being read, by token. */
const reading = new Map<number, Reading>();
let lastToken = 0;

const queue = new addon.ReadQueue(() => {
  const { tokens, lengths, data, ended } = queue.take();
  let start = 0;
  for (let i = 0; i < tokens.length; i++) {
    const end = start + lengths[i]!;
    const read = reading.get(tokens[i]!);
    if (read) {
      try {
        read.onChunk(data.subarray(start, end));
      } catch (error) {
        // Its reader failed: nobody takes the rest, so the peer is told.
        reading.delete(tokens[i]!);
        read.stream.stop(0).catch(() => {});
        read.reject(error);
      }
    }
    start = end;
  }
  for (const { token, message } of ended) {
    const read = reading.get(token);
    reading.delete(token);
    if (message == null) read?.resolve();
    else read?.reject(toWebTransportError(new Error(message), "stream"));
  }
});

/** Reads a stream to its end. Resolves there, rejects if it fails. */
export function readAll(stream: NativeRecvStream, onChunk: (chunk: Uint8Array) => void): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    do lastToken = (lastToken + 1) >>> 0;
    while (reading.has(lastToken));
    reading.set(lastToken, { onChunk, resolve, reject, stream });
    queue.read(stream, lastToken);
  });
}
