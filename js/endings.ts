/**
 * The ends of all sessions, told together, where a native promise for each
 * would cost this thread more than taking the session in.
 */

import { native as addon, type NativeSession } from "./native.ts";

type Ending = { closeCode: number; reason: string };

/** Who waits for a session's end, by token. */
const waiting = new Map<number, (ending: Ending) => void>();
let lastToken = 0;

const queue = new addon.EndingQueue(() => {
  for (const { token, closeCode, reason } of queue.take()) {
    const tell = waiting.get(token);
    waiting.delete(token);
    tell?.({ closeCode, reason });
  }
});

/** Calls `tell` once the session has ended. */
export function onceEnded(session: NativeSession, tell: (ending: Ending) => void): void {
  do lastToken = (lastToken + 1) >>> 0;
  while (waiting.has(lastToken));
  waiting.set(lastToken, tell);
  queue.watch(session as Parameters<typeof queue.watch>[0], lastToken);
}
