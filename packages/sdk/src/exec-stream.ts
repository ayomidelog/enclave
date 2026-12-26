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
const FRAME_STDIN = 0x03;
const FRAME_EXIT = 0x04;
const FRAME_ERROR = 0x05;
const FRAME_CONTROL = 0x06;
const FRAME_PING = 0x07;
const FRAME_WINDOW = 0x09;
const FRAME_META = 0x0a;
const INITIAL_WINDOW_BYTES = 1024 * 1024;

export interface ExecStreamOptions {
  cwd?: string;
  pty?: boolean;
  rows?: number;
  cols?: number;
  signal?: AbortSignal;
  /** Environment for the command (daemon validates like buffered exec). */
  env?: Record<string, string>;
  /** Per-command secret references (name → source), scrubbed from output. */
  secrets?: Record<string, string>;
}

export interface ExecStreamChunk {
  stream: "stdout" | "stderr";
  data: Uint8Array;
}

export interface ExecStreamMeta {
  job_id: string;
  sandbox_id: string;
  workspace_id: string;
  operation_id: string;
  pty: boolean;
}

export interface ExecStreamResult {
  exitCode: number;
  durationMs: number;
}

interface QueuedChunk {
  chunk: ExecStreamChunk;
  bytes: number;
}

type Waiter = {
  resolve: (value: IteratorResult<ExecStreamChunk>) => void;
  reject: (error: unknown) => void;
};

interface OpenOptions {
  socketPath: string;
  clientName: string;
  project?: string;
  tls?: TlsOptions;
  token?: string;
  sandbox: string;
  workspace: string;
  argv: string[];
  cwd: string;
  pty: boolean;
  rows: number;
  cols: number;
  signal?: AbortSignal;
  env?: Record<string, string>;
  secrets?: Record<string, string>;
}

export class ExecStream implements AsyncIterable<ExecStreamChunk> {
  readonly jobId: string;
  readonly meta: Promise<ExecStreamMeta>;
  readonly result: Promise<ExecStreamResult>;

  private readonly socket: Socket;
  private readonly socketPath: string;
  private readonly chunks: QueuedChunk[] = [];
  private readonly waiters: Waiter[] = [];
  private buffer: Buffer;
  private ended = false;
  private failure: unknown;
  private resolveMeta!: (meta: ExecStreamMeta) => void;
  private rejectMeta!: (error: unknown) => void;
  private resolveResult!: (result: ExecStreamResult) => void;
  private rejectResult!: (error: unknown) => void;

  constructor(socket: Socket, head: Buffer, socketPath: string, jobId: string) {
    this.socket = socket;
    this.socketPath = socketPath;
    this.jobId = jobId;
    this.buffer = head;
    this.grant(INITIAL_WINDOW_BYTES);
    this.meta = new Promise((resolve, reject) => {
      this.resolveMeta = resolve;
      this.rejectMeta = reject;
    });
    void this.meta.catch(() => {});
    this.result = new Promise((resolve, reject) => {
      this.resolveResult = resolve;
      this.rejectResult = reject;
    });
    void this.result.catch(() => {});
    socket.on("data", (chunk: Buffer) => this.push(chunk));
    socket.on("close", () => this.failIfOpen(new EnclaveConnectionError(socketPath, "stream closed")));
    socket.on("error", (error: Error) => this.failIfOpen(new EnclaveConnectionError(socketPath, error)));
    if (this.buffer.length > 0) {
      const buffered = this.buffer;
      this.buffer = Buffer.alloc(0);
      this.push(buffered);
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<ExecStreamChunk> {
    return { next: () => this.nextChunk() };
  }

  writeStdin(data: string | Uint8Array): void {
    const bytes = typeof data === "string" ? Buffer.from(data) : Buffer.from(data);
    this.writeFrame(FRAME_STDIN, bytes);
  }

  endStdin(): void {
    this.writeFrame(FRAME_STDIN, Buffer.alloc(0));
  }

  cancel(): void {
    this.sendControl({ cancel: true });
  }

  signal(name: string): void {
    this.sendControl({ signal: name });
  }

  resize(cols: number, rows: number): void {
    this.sendControl({ resize: { cols, rows } });
  }

  private sendControl(control: Record<string, unknown>): void {
    this.writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify(control)));
  }

  private writeFrame(type: number, payload: Buffer): void {
    if (this.ended) {
      throw new EnclaveProtocolError("exec stream has already ended");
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
    switch (type) {
      case FRAME_PING:
        // The daemon cancels streams whose client goes silent past its
        // liveness deadline; answering its Ping (any frame counts as proof
        // of life) keeps an idle-but-attached stream alive.
        try {
          this.writeFrame(FRAME_PING, Buffer.from(payload));
        } catch {
          // The stream is ending; the daemon sees the close anyway.
        }
        return;
      case FRAME_META:
        this.resolveMeta(JSON.parse(payload.toString("utf8")) as ExecStreamMeta);
        return;
      case FRAME_STDOUT:
      case FRAME_STDERR: {
        const chunk: ExecStreamChunk = {
          stream: type === FRAME_STDOUT ? "stdout" : "stderr",
          data: new Uint8Array(payload),
        };
        const waiter = this.waiters.shift();
        if (waiter) {
          this.grant(payload.length);
          waiter.resolve({ done: false, value: chunk });
        } else {
          this.chunks.push({ chunk, bytes: payload.length });
          if (this.chunks.length >= 64) {
            this.socket.pause();
          }
        }
        return;
      }
      case FRAME_EXIT: {
        const exit = JSON.parse(payload.toString("utf8")) as {
          exit_code: number;
          duration_ms: number;
        };
        this.finish({ exitCode: exit.exit_code, durationMs: exit.duration_ms });
        return;
      }
      case FRAME_ERROR: {
        let message = payload.toString("utf8");
        try {
          const parsed = JSON.parse(message) as { code?: string; message?: string };
          message = parsed.message ?? message;
        } catch {
          // The payload is already the message.
        }
        this.fail(new EnclaveProtocolError(message));
        return;
      }
      default:
        return;
    }
  }

  private nextChunk(): Promise<IteratorResult<ExecStreamChunk>> {
    const queued = this.chunks.shift();
    if (queued !== undefined) {
      if (this.chunks.length < 32) {
        this.socket.resume();
      }
      if (!this.ended) {
        this.grant(queued.bytes);
      }
      return Promise.resolve({ done: false, value: queued.chunk });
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

  private finish(result: ExecStreamResult): void {
    if (this.ended) return;
    this.ended = true;
    for (const waiter of this.waiters.splice(0)) {
      waiter.resolve({ done: true, value: undefined });
    }
    this.socket.end();
    this.resolveResult(result);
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
    this.rejectMeta(error);
    this.rejectResult(error);
  }
}

export function openExecStream(options: OpenOptions): Promise<ExecStream> {
  return new Promise((resolve, reject) => {
    let stream: ExecStream | undefined;
    const onAbort = (): void => {
      if (stream === undefined) {
        request.destroy(new Error("exec stream aborted"));
      } else {
        stream.cancel();
      }
    };
    const body = Buffer.from(
      JSON.stringify({
        argv: options.argv,
        cwd: options.cwd,
        pty: options.pty,
        rows: options.rows,
        cols: options.cols,
        ...(options.env === undefined ? {} : { env: options.env }),
        ...(options.secrets === undefined
          ? {}
          : {
              secrets: Object.entries(options.secrets).map(([name, source]) => ({
                name,
                source,
              })),
            }),
      }),
    );
    const target = requestTarget(options.tls, options.socketPath);
    const peer = options.tls === undefined ? options.socketPath : options.tls.address;
    const request = target.request(
      {
        ...target.options,
        path: `/v1/sandboxes/${segment(options.sandbox)}/workspaces/${segment(options.workspace)}/exec/stream`,
        method: "POST",
        headers: {
          "Enclave-Protocol": "1",
          "Enclave-Client": options.clientName,
          ...(options.token === undefined ? {} : { Authorization: `Bearer ${options.token}` }),
          ...(options.project === undefined ? {} : { "Enclave-Project": options.project }),
          "Content-Type": "application/json",
          "Content-Length": String(body.length),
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
              ok?: boolean;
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
                `daemon returned HTTP ${response.statusCode ?? 0} for an exec stream`,
              ),
            );
          } catch (error) {
            reject(new EnclaveProtocolError(`invalid upgrade error: ${String(error)}`));
          }
        });
        response.on("error", (error: Error) =>
          reject(new EnclaveConnectionError(peer, error)),
        );
      },
    );
    request.on("upgrade", (response: IncomingMessage, socket: Socket, head: Buffer) => {
      if (response.statusCode !== 101) {
        socket.destroy();
        reject(
          new EnclaveProtocolError(`daemon returned HTTP ${response.statusCode ?? 0} for an exec stream`),
        );
        return;
      }
      const jobId = String(response.headers["enclave-job-id"] ?? "");
      stream = new ExecStream(socket, head, peer, jobId);
      options.signal?.addEventListener("abort", onAbort, { once: true });
      resolve(stream);
    });
    request.on("error", (error: Error) =>
      reject(new EnclaveConnectionError(peer, error)),
    );
    if (options.signal !== undefined) {
      if (options.signal.aborted) {
        request.destroy(new Error("exec stream aborted"));
      } else {
        options.signal.addEventListener("abort", onAbort, { once: true });
      }
    }
    request.end(body);
  });
}
