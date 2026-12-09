import http from "node:http";
import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";

import {
  EnclaveConnectionError,
  EnclaveError,
  EnclaveProtocolError,
} from "./errors.js";
import { requestTarget, type TlsOptions } from "./remote.js";
import { segment } from "./transport.js";

const UPGRADE_PROTOCOL = "enclave-stream/1";
const MAX_FRAME_PAYLOAD = 64 * 1024;

const FRAME_STDOUT = 0x01;
const FRAME_STDERR = 0x02;
const FRAME_EXIT = 0x04;
const FRAME_ERROR = 0x05;
const FRAME_CONTROL = 0x06;
const FRAME_EVENT = 0x08;
const FRAME_WINDOW = 0x09;
const FRAME_META = 0x0a;
const INITIAL_WINDOW_BYTES = 1024 * 1024;

export type FramedMessage =
  | { type: "meta"; value: Record<string, unknown> }
  | { type: "stdout"; data: Uint8Array }
  | { type: "stderr"; data: Uint8Array }
  | { type: "event"; value: unknown }
  | { type: "error"; message: string }
  | { type: "exit"; exitCode: number };

interface QueuedMessage {
  message: FramedMessage;
  bytes: number;
}

type Waiter = {
  resolve: (value: IteratorResult<FramedMessage>) => void;
  reject: (error: unknown) => void;
};

interface OpenOptions {
  socketPath: string;
  clientName: string;
  project?: string;
  tls?: TlsOptions;
  token?: string;
  path: string;
  signal?: AbortSignal;
}

export class FrameStream implements AsyncIterable<FramedMessage> {
  private readonly socket: Socket;
  private readonly socketPath: string;
  private readonly messages: QueuedMessage[] = [];
  private readonly waiters: Waiter[] = [];
  private buffer: Buffer;
  private ended = false;
  private failure: unknown;

  constructor(socket: Socket, head: Buffer, socketPath: string) {
    this.socket = socket;
    this.socketPath = socketPath;
    this.buffer = head;
    this.grant(INITIAL_WINDOW_BYTES);
    socket.on("data", (chunk: Buffer) => this.push(chunk));
    socket.on("close", () =>
      this.failIfOpen(new EnclaveConnectionError(socketPath, "stream closed")),
    );
    socket.on("error", (error: Error) => this.failIfOpen(new EnclaveConnectionError(socketPath, error)));
    if (head.length > 0) {
      this.buffer = Buffer.alloc(0);
      this.push(head);
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<FramedMessage> {
    return { next: () => this.nextMessage() };
  }

  cancel(): void {
    this.writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({ cancel: true })));
  }

  close(): void {
    this.ended = true;
    this.socket.destroy();
  }

  private writeFrame(type: number, payload: Buffer): void {
    if (this.ended) {
      throw new EnclaveProtocolError("stream has already ended");
    }
    if (payload.length > MAX_FRAME_PAYLOAD) {
      throw new EnclaveProtocolError(`frame payload exceeds ${MAX_FRAME_PAYLOAD} bytes`);
    }
    const frame = Buffer.alloc(5 + payload.length);
    frame[0] = type;
    frame.writeUInt32BE(payload.length, 1);
    payload.copy(frame, 5);
    this.socket.write(frame);
  }

  private push(chunk: Buffer): void {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length >= 5) {
      const length = this.buffer.readUInt32BE(1);
      if (length > MAX_FRAME_PAYLOAD) {
        this.fail(new EnclaveProtocolError(`frame payload exceeds ${MAX_FRAME_PAYLOAD} bytes`));
        return;
      }
      if (this.buffer.length < 5 + length) {
        return;
      }
      const type = this.buffer[0] ?? 0;
      const payload = this.buffer.subarray(5, 5 + length);
      this.buffer = this.buffer.subarray(5 + length);
      try {
        this.handleFrame(type, payload);
      } catch (error) {
        this.fail(
          new EnclaveProtocolError(
            `malformed frame: ${error instanceof Error ? error.message : String(error)}`,
          ),
        );
        return;
      }
      if (this.ended) {
        return;
      }
    }
  }

  private grant(bytes: number): void {
    if (this.ended) return;
    const payload = Buffer.alloc(4);
    payload.writeUInt32BE(Math.min(bytes, 0xffffffff), 0);
    try {
      this.writeFrame(FRAME_WINDOW, payload);
    } catch {
      // A finite stream may have closed before the grant is written.
    }
  }

  private handleFrame(type: number, payload: Buffer): void {
    if (type === FRAME_META) {
      this.pushMessage(
        {
          type: "meta",
          value: JSON.parse(payload.toString("utf8")) as Record<string, unknown>,
        },
        0,
      );
      return;
    }
    if (type === FRAME_STDOUT || type === FRAME_STDERR) {
      this.pushMessage(
        {
          type: type === FRAME_STDOUT ? "stdout" : "stderr",
          data: new Uint8Array(payload),
        },
        payload.length,
      );
      return;
    }
    if (type === FRAME_EVENT) {
      this.pushMessage(
        { type: "event", value: JSON.parse(payload.toString("utf8")) },
        payload.length,
      );
      return;
    }
    if (type === FRAME_EXIT) {
      const exit = JSON.parse(payload.toString("utf8")) as { exit_code?: number };
      this.pushMessage({ type: "exit", exitCode: exit.exit_code ?? 0 }, 0);
      this.finish();
      return;
    }
    if (type === FRAME_ERROR) {
      let message = payload.toString("utf8");
      try {
        const parsed = JSON.parse(message) as { message?: string };
        message = parsed.message ?? message;
      } catch {
        // The payload is already the message.
      }
      this.pushMessage({ type: "error", message }, 0);
      this.finish();
    }
  }

  private pushMessage(message: FramedMessage, bytes: number): void {
    const waiter = this.waiters.shift();
    if (waiter) {
      this.grant(bytes);
      waiter.resolve({ done: false, value: message });
    } else {
      this.messages.push({ message, bytes });
      if (this.messages.length >= 64) {
        this.socket.pause();
      }
    }
  }

  private nextMessage(): Promise<IteratorResult<FramedMessage>> {
    const queued = this.messages.shift();
    if (queued !== undefined) {
      if (this.messages.length < 32) {
        this.socket.resume();
      }
      if (!this.ended) {
        this.grant(queued.bytes);
      }
      return Promise.resolve({ done: false, value: queued.message });
    }
    if (this.failure !== undefined) {
      return Promise.reject(this.failure);
    }
    if (this.ended) {
      return Promise.resolve({ done: true, value: undefined });
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  private finish(): void {
    if (this.ended) return;
    this.ended = true;
    for (const waiter of this.waiters.splice(0)) {
      waiter.resolve({ done: true, value: undefined });
    }
    this.socket.destroy();
  }

  private failIfOpen(error: unknown): void {
    if (!this.ended) {
      this.fail(error);
    }
  }

  private fail(error: unknown): void {
    if (this.ended) return;
    this.ended = true;
    this.failure = error;
    for (const waiter of this.waiters.splice(0)) {
      waiter.reject(error);
    }
    this.socket.destroy();
  }
}

export function openFrameStream(options: OpenOptions): Promise<FrameStream> {
  return new Promise((resolve, reject) => {
    let stream: FrameStream | undefined;
    const onAbort = (): void => {
      if (stream === undefined) {
        request.destroy(new Error("framed stream aborted"));
      } else {
        stream.cancel();
      }
    };
    const target = requestTarget(options.tls, options.socketPath);
    const peer = options.tls === undefined ? options.socketPath : options.tls.address;
    const request = target.request(
      {
        ...target.options,
        path: options.path,
        method: "GET",
        headers: {
          "Enclave-Protocol": "1",
          "Enclave-Client": options.clientName,
          ...(options.token === undefined ? {} : { Authorization: `Bearer ${options.token}` }),
          ...(options.project === undefined ? {} : { "Enclave-Project": options.project }),
          Upgrade: UPGRADE_PROTOCOL,
          Connection: "Upgrade",
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          const payload = Buffer.concat(chunks);
          try {
            const envelope = JSON.parse(payload.toString("utf8")) as {
              error?: {
                code: string;
                message: string;
                retryable: boolean;
                retry_after_ms?: number;
                details?: unknown;
                hint?: string;
              };
              operation_id?: string;
            };
            if (envelope.error !== undefined) {
              reject(
                new EnclaveError(
                  {
                    code: envelope.error.code as never,
                    message: envelope.error.message,
                    retryable: envelope.error.retryable,
                    ...(envelope.error.retry_after_ms === undefined
                      ? {}
                      : { retry_after_ms: envelope.error.retry_after_ms }),
                    ...(envelope.error.details === undefined
                      ? {}
                      : { details: envelope.error.details }),
                    ...(envelope.error.hint === undefined ? {} : { hint: envelope.error.hint }),
                  },
                  envelope.operation_id,
                ),
              );
              return;
            }
            reject(
              new EnclaveProtocolError(
                `daemon returned HTTP ${response.statusCode ?? 0} for a framed stream`,
              ),
            );
          } catch (error) {
            reject(new EnclaveProtocolError(`invalid upgrade error: ${String(error)}`));
          }
        });
      },
    );
    request.on("upgrade", (response: IncomingMessage, socket: Socket, head: Buffer) => {
      if (response.statusCode !== 101) {
        socket.destroy();
        reject(
          new EnclaveProtocolError(
            `daemon returned HTTP ${response.statusCode ?? 0} for a framed stream`,
          ),
        );
        return;
      }
      stream = new FrameStream(socket, head, peer);
      options.signal?.addEventListener("abort", onAbort, { once: true });
      resolve(stream);
    });
    request.on("error", (error: Error) =>
      reject(new EnclaveConnectionError(peer, error)),
    );
    if (options.signal !== undefined) {
      if (options.signal.aborted) {
        request.destroy(new Error("framed stream aborted"));
      } else {
        options.signal.addEventListener("abort", onAbort, { once: true });
      }
    }
    request.end();
  });
}

export function workspaceStreamPath(sandbox: string, workspace: string): string {
  return `/v1/sandboxes/${segment(sandbox)}/workspaces/${segment(workspace)}`;
}
