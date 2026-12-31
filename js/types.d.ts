/**
 * W3C WebTransport for Bun.
 *
 * Mirrors the WebTransport Candidate Recommendation of 30 July 2026, plus a
 * server API (not in the W3C spec, which covers only the client) and a few
 * non-spec additions, each marked where it appears.
 */

export interface WebTransportHash {
  algorithm: string;
  /**
   * The digest bytes.
   *
   * Typed as ArrayBufferView rather than BufferSource so a plain
   * `Uint8Array`, including what `generateSelfSigned` returns, is accepted
   * under configurations that distinguish ArrayBuffer from ArrayBufferLike.
   */
  value: ArrayBufferView | ArrayBuffer;
}

export type WebTransportCongestionControl = "default" | "throughput" | "low-latency";
export type WebTransportReliabilityMode = "pending" | "reliable-only" | "supports-unreliable";
export type WebTransportErrorSource = "stream" | "session";

export interface WebTransportOptions {
  /** Share a QUIC connection with other sessions to the same origin. */
  allowPooling?: boolean;
  requireUnreliable?: boolean;
  headers?: HeadersInit;
  /** Cannot be combined with `allowPooling`; doing so throws NotSupportedError. */
  serverCertificateHashes?: WebTransportHash[];
  congestionControl?: WebTransportCongestionControl;
  anticipatedConcurrentIncomingUnidirectionalStreams?: number | null;
  anticipatedConcurrentIncomingBidirectionalStreams?: number | null;
  protocols?: string[];
  /**
   * `"bytes"` makes `datagrams.readable` a readable byte stream, so BYOB
   * reads work. Note the mismatch the spec calls out: datagrams are discrete
   * messages, so a BYOB view too small for one errors the stream with a
   * RangeError rather than splitting it.
   */
  datagramsReadableType?: "default" | "bytes";
}

export interface WebTransportCloseInfo {
  closeCode?: number;
  reason?: string;
}

export interface WebTransportSendOptions {
  sendGroup?: WebTransportSendGroup | null;
  /** 64-bit; pass a bigint to use the full range. */
  sendOrder?: number | bigint;
}

export interface WebTransportSendStreamOptions extends WebTransportSendOptions {
  /** When false, fails rather than waiting if the peer's stream limit is reached. */
  waitUntilAvailable?: boolean;
}

export interface WebTransportSendStreamStats {
  bytesWritten: bigint;
  bytesSent: bigint;
  /** Absent: the transport exposes no per-stream acknowledgement accounting. */
  bytesAcknowledged?: bigint;
}

export interface WebTransportReceiveStreamStats {
  bytesReceived: bigint;
  bytesRead: bigint;
}

/**
 * Connection statistics.
 *
 * Members the transport cannot source are not zero, so callers can tell "not
 * measured" from "measured as none": `rttVariation` is never present, and
 * `estimatedSendRate` is always null.
 */
/**
 * Datagram counters. Only `droppedIncoming` has a real source: the session's
 * bounded receive queue counts what it discarded. The others need per-datagram
 * expiry and loss accounting the transport does not expose, and report 0.
 */
export interface WebTransportDatagramStats {
  droppedIncoming: number;
  expiredIncoming: number;
  expiredOutgoing: number;
  lostOutgoing: number;
}

export interface WebTransportConnectionStats {
  bytesSent: number;
  bytesReceived: number;
  packetsSent: number;
  packetsReceived: number;
  packetsLost: number;
  bytesLost: number;
  /** Milliseconds. */
  smoothedRtt: number;
  /** Milliseconds. */
  minRtt: number;
  congestionWindow: number;
  estimatedSendRate: number | null;
  atSendCapacity: boolean;
  datagrams: WebTransportDatagramStats;
}

export interface WebTransportErrorOptions {
  source?: WebTransportErrorSource;
  streamErrorCode?: number | null;
}

export class WebTransportError extends DOMException {
  constructor(message?: string, options?: WebTransportErrorOptions);
  readonly source: WebTransportErrorSource;
  readonly streamErrorCode: number | null;
}

export class WebTransportSendGroup {
  private constructor();
  getStats(): Promise<WebTransportSendStreamStats>;
}

export class WebTransportSendStream extends WritableStream<ArrayBufferView | ArrayBuffer> {
  private constructor();
  sendGroup: WebTransportSendGroup | null;
  /**
   * The IDL's `long long`, which WebIDL maps to a Number. Accepts a bigint so
   * the full 64-bit range reaches the scheduler; the value reads back as a
   * Number and loses precision beyond 2**53.
   */
  get sendOrder(): number;
  set sendOrder(value: number | bigint);
  getStats(): Promise<WebTransportSendStreamStats>;
  getWriter(): WebTransportWriter;
}

export class WebTransportReceiveStream extends ReadableStream<Uint8Array> {
  private constructor();
  /**
   * Reads the stream to its end, calling `onChunk` with each chunk as it comes.
   * Not in the spec: the cheapest way to read many streams that bring little at
   * a time. Resolves at the end of the stream, rejects when it fails or with
   * what `onChunk` threw. A chunk is a view of a buffer it shares with others.
   */
  readTo(onChunk: (chunk: Uint8Array) => void): Promise<void>;
  getStats(): Promise<WebTransportReceiveStreamStats>;
}

export class WebTransportWriter extends WritableStreamDefaultWriter<ArrayBufferView | ArrayBuffer> {
  private constructor();
  /** Rejects unless the chunk fits entirely in the current flow-control window. */
  atomicWrite(chunk?: ArrayBufferView | ArrayBuffer): Promise<void>;
  commit(): void;
}

export class WebTransportBidirectionalStream {
  private constructor();
  readonly readable: WebTransportReceiveStream;
  readonly writable: WebTransportSendStream;
}

export class WebTransportDatagramsWritable extends WritableStream<ArrayBufferView | ArrayBuffer> {
  private constructor();
  sendGroup: WebTransportSendGroup | null;
  /** See {@link WebTransportSendStream.sendOrder}. */
  get sendOrder(): number;
  set sendOrder(value: number | bigint);
}

export class WebTransportDatagramDuplexStream {
  private constructor();
  readonly readable: ReadableStream<Uint8Array>;
  createWritable(options?: WebTransportSendOptions): WebTransportDatagramsWritable;
  readonly maxDatagramSize: number;
  incomingMaxAge: number | null;
  outgoingMaxAge: number | null;
  incomingMaxBufferedDatagrams: number;
  outgoingMaxBufferedDatagrams: number;

  /**
   * Sends one datagram without the writer machinery. Not in the spec.
   *
   * Datagrams are unreliable and the enqueue never blocks, so an application
   * sending tens of thousands a second can skip the per-datagram promise.
   * Returns whether it was accepted for sending.
   */
  sendSync(payload: ArrayBufferView | ArrayBuffer): boolean;

  /**
   * Sends one datagram from the transport's own threads. Not in the spec.
   *
   * The cheapest way for the calling thread, which only copies the bytes.
   * Returns whether it was taken for sending.
   */
  sendQueued(payload: ArrayBufferView | ArrayBuffer): boolean;

  /**
   * This session's number for `sendDatagramsTo`. Not in the spec. 0 before the
   * handshake completes and once the session has ended.
   */
  readonly sessionNumber: number;

  /**
   * Sends several datagrams in one crossing into the transport. Not in the
   * spec. Returns how many were accepted.
   */
  sendSyncBatch(payloads: Array<ArrayBufferView | ArrayBuffer>): number;
}

export class WebTransport {
  constructor(url: string, options?: WebTransportOptions);

  readonly ready: Promise<undefined>;
  readonly closed: Promise<WebTransportCloseInfo>;
  readonly draining: Promise<undefined>;
  readonly reliability: WebTransportReliabilityMode;
  readonly congestionControl: WebTransportCongestionControl;
  readonly datagrams: WebTransportDatagramDuplexStream;
  readonly protocol: string;
  readonly responseHeaders: Headers | null;

  anticipatedConcurrentIncomingUnidirectionalStreams: number | null;
  anticipatedConcurrentIncomingBidirectionalStreams: number | null;

  createBidirectionalStream(
    options?: WebTransportSendStreamOptions,
  ): Promise<WebTransportBidirectionalStream>;
  createUnidirectionalStream(
    options?: WebTransportSendStreamOptions,
  ): Promise<WebTransportSendStream>;

  readonly incomingBidirectionalStreams: ReadableStream<WebTransportBidirectionalStream>;
  readonly incomingUnidirectionalStreams: ReadableStream<WebTransportReceiveStream>;

  createSendGroup(): WebTransportSendGroup;
  /** Empty once the session has ended, since there is no connection to measure. */
  getStats(): Promise<Partial<WebTransportConnectionStats>>;
  exportKeyingMaterial(
    label: ArrayBufferView | ArrayBuffer,
    context: ArrayBufferView | ArrayBuffer,
    outputLength: number,
  ): Promise<Uint8Array>;
  close(closeInfo?: WebTransportCloseInfo): void;

  /**
   * Bytes queued for sending but not yet taken by the transport. Not in the
   * spec: an application broadcasting to many peers uses this to shed load for
   * one that has stopped keeping up.
   */
  readonly queuedBytes: bigint;

  static readonly supportsReliableOnly: boolean;
}

/** A session as seen by the server. Same shape as a client `WebTransport`. */
export class WebTransportServerSession {
  private constructor();
  /** The CONNECT stream id identifying this session on its connection. */
  readonly id: bigint;
  readonly datagrams: WebTransportDatagramDuplexStream;
  readonly closed: Promise<WebTransportCloseInfo>;
  readonly reliability: WebTransportReliabilityMode;
  readonly state: string;
  readonly incomingBidirectionalStreams: ReadableStream<WebTransportBidirectionalStream>;
  readonly incomingUnidirectionalStreams: ReadableStream<WebTransportReceiveStream>;
  /** Bytes queued for sending but not yet taken by the transport. */
  readonly queuedBytes: bigint;
  /**
   * Datagrams dropped because the receive queue was full.
   *
   * Not in the spec. Exposed because a server shedding load needs to know it
   * is happening.
   */
  readonly datagramsDropped: bigint;
  /**
   * UDP packets received on this session's connection.
   *
   * Not in the spec; the transport-level counterpart of {@link datagramsDropped},
   * which distinguishes datagrams lost in the network from ones dropped here.
   */
  readonly udpPacketsReceived: bigint;

  /**
   * Begins draining: the peer is asked to stop opening new streams while the
   * ones already open finish. Lets a server shed sessions before shutdown
   * without cutting work short.
   */
  drain(): void;

  createBidirectionalStream(
    options?: WebTransportSendStreamOptions,
  ): Promise<WebTransportBidirectionalStream>;
  createUnidirectionalStream(
    options?: WebTransportSendStreamOptions,
  ): Promise<WebTransportSendStream>;
  close(closeInfo?: WebTransportCloseInfo): void;
  getStats(): Promise<Partial<WebTransportConnectionStats>>;
}

/** The extended CONNECT request that opened a session. */
export class WebTransportSessionRequest {
  private constructor();
  readonly path: string;
  readonly authority: string;
  readonly headers: Headers;
  /** Subprotocols the client offered, in preference order. */
  readonly protocols: string[];
}

export interface ServeOptions {
  port: number;
  hostname?: string;
  /** PEM certificate chain. */
  cert: string;
  /** PEM private key. */
  key: string;
  maxSessions?: number;
  /**
   * Concurrent QUIC streams per direction, per connection. Defaults to 2000.
   *
   * The transport reserves bookkeeping proportional to this, roughly 0.36 KiB
   * per permitted stream, so raising it buys headroom at the cost of memory on
   * every connection the server holds.
   */
  maxConcurrentStreams?: number;
  /** Returning accepts the session; throwing rejects it. */
  session: (
    session: WebTransportServerSession,
    request: WebTransportSessionRequest,
  ) => unknown;
  error?: (err: unknown) => unknown;
}

export interface WebTransportServer {
  readonly port: number;
  /** Stops accepting. Resolves once the server's accept and error loops have finished. */
  stop(): Promise<void>;
}

/** Starts a WebTransport server. */
export function serve(options: ServeOptions): Promise<WebTransportServer>;

/**
 * Sends datagrams to many sessions in one crossing. Not in the spec.
 *
 * They lie one after the other in `data`: the first `lengths[0]` bytes go to
 * the session whose `datagrams.sessionNumber` is `sessions[0]`, and so on.
 * Returns how many were taken for sending.
 */
export function sendDatagramsTo(sessions: Uint32Array, lengths: Uint32Array, data: Uint8Array): number;

/**
 * Generates a self-signed certificate for local development, with the SHA-256
 * hash a client passes as `serverCertificateHashes`.
 */
export function generateSelfSigned(hostnames?: string[]): {
  cert: string;
  key: string;
  hash: Uint8Array;
};

/**
 * Mints a throwaway root CA and a server certificate signed by it.
 *
 * Safari on iOS offers no click-through for an untrusted certificate, and its
 * full-trust toggle lists only CAs, so a self-signed leaf cannot be used there
 * however it is installed. Install `caCert` on the device and serve `cert`
 * alone: browsers chain it to the root they now trust, and Chromium rejects a
 * QUIC chain that carries its own root in-band.
 */
export function generateCaSigned(hostnames?: string[]): {
  cert: string;
  key: string;
  caCert: string;
  caKey: string;
  hash: Uint8Array;
};

/**
 * Signs a fresh server certificate with a CA from `generateCaSigned`, so a
 * device that installed and trusted that root keeps working across restarts.
 */
export function signWithCa(
  hostnames: string[],
  caKeyPem: string,
  caCertPem: string,
): {
  cert: string;
  key: string;
  caCert: string;
  caKey: string;
  hash: Uint8Array;
};
