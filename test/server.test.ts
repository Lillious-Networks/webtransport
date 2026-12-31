/**
 * How a server takes in sessions, through the public JS API.
 */

import { expect, test } from "bun:test";
import { WebTransport, generateSelfSigned, serve } from "../js/index.ts";

const { cert, key, hash } = generateSelfSigned(["localhost"]);

test("a server whose event loop turns are long takes in many sessions per turn", async () => {
  const CLIENTS = 48;
  const TURN_MS = 200;
  let taken = 0;
  const server = await serve({ port: 0, hostname: "127.0.0.1", cert, key, session: () => void taken++ });
  const clients = Array.from(
    { length: CLIENTS },
    () => new WebTransport(`https://localhost:${server.port}/`, { serverCertificateHashes: [{ algorithm: "sha-256", value: hash }] }),
  );
  const ready = Promise.all(clients.map((client) => client.ready));

  // Each turn is busy, as a server's is while a crowd joins, and all of them are waiting after the first. The most
  // sessions one turn brought is what counts: one accept brought about half of these, and a crowd outlasted its clients.
  let most = 0;
  for (let turn = 0; taken < CLIENTS && turn < 200; turn++) {
    const before = taken;
    const until = performance.now() + TURN_MS;
    while (performance.now() < until);
    await new Promise((resolve) => setTimeout(resolve, 0));
    most = Math.max(most, taken - before);
  }

  await ready;
  for (const client of clients) client.close();
  await Promise.all(clients.map((client) => client.closed.catch(() => {})));
  await server.stop();
  expect(taken).toBe(CLIENTS);
  expect(most).toBeGreaterThanOrEqual(CLIENTS * 0.85);
}, 20_000);
