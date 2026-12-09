import http from "node:http";
import type { IncomingMessage } from "node:http";
import https from "node:https";
import { randomUUID } from "node:crypto";

import {
  EnclaveConnectionError,
  EnclaveError,
  EnclaveProtocolError,
} from "./errors.js";
import { requestTarget, tlsFromEnv, type RequestFunction, type TlsOptions } from "./remote.js";
import type { Envelope } from "./types.js";

export interface TransportOptions {
  socketPath: string;
  clientName?: string;
  timeoutMs?: number;
  project?: string;
  tls?: TlsOptions;
  token?: string;
  /** Pooled connections kept alive per transport (default 8). */
  maxSockets?: number;
  /** Retries for idempotent requests after a connection error (default 2). */
  retries?: number;
  /** Base retry delay in ms, doubled per attempt (default 100). */
  retryDelayMs?: number;
}

export interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

export class Transport {
  readonly socketPath: string;
  readonly clientName: string;
  readonly timeoutMs: number;
  readonly project: string | undefined;
  readonly tls: TlsOptions | undefined;
  readonly token: string | undefined;
  readonly retries: number;
  readonly retryDelayMs: number;
  private readonly agent: http.Agent | https.Agent;

  constructor(options: TransportOptions) {
    this.socketPath = options.socketPath;
    this.clientName = options.clientName ?? "enclave-sdk-ts/0.1.0";
    this.timeoutMs = options.timeoutMs ?? 300_000;
    this.project = options.project ?? process.env["ENCLAVE_PROJECT"];
    const fromEnv = options.tls === undefined ? tlsFromEnv() : undefined;
    this.tls = options.tls ?? fromEnv?.tls;
    const token = options.token ?? fromEnv?.token ?? process.env["ENCLAVE_TOKEN"];
    this.token = token === undefined || token === "" ? undefined : token;
    this.retries = options.retries ?? 2;
    this.retryDelayMs = options.retryDelayMs ?? 100;
    // One pooled agent for the transport's lifetime: every request used to
    // pay a fresh connection (and a fresh TLS handshake when remote).
    const maxSockets = options.maxSockets ?? 8;
    this.agent =
      this.tls === undefined
        ? new http.Agent({ keepAlive: true, maxSockets })
        : new https.Agent({ keepAlive: true, maxSockets });
  }

  /** Destroy pooled connections. Call when the client is discarded. */
  close(): void {
    this.agent.destroy();
  }

  /** Where reads fail from: the TLS address when remote, else the socket. */
  private peer(): string {
    return this.tls === undefined ? this.socketPath : this.tls.address;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    return {
      ...(this.token === undefined ? {} : { Authorization: `Bearer ${this.token}` }),
      ...(this.project === undefined ? {} : { "Enclave-Project": this.project }),
      ...extra,
    };
  }

  async request<T>(
    method: string,
    path: string,
    body?: unknown,
    idempotencyKey?: string,
    signal?: AbortSignal,
  ): Promise<T> {
    // Retry only where replay is safe: idempotent methods, or any request
    // carrying an idempotency key (the daemon dedupes by key). A fresh
    // connection is made per attempt by the agent pool, so a dropped
    // connection recovers transparently; application errors never retry.
    const retryable =
      method === "GET" || method === "HEAD" || idempotencyKey !== undefined;
    let attempt = 0;
    for (;;) {
      try {
        const response = await this.raw(
          method,
          path,
          body === undefined ? undefined : Buffer.from(JSON.stringify(body)),
          idempotencyKey,
          signal,
        );
        return parseEnvelope<T>(response);
      } catch (error) {
        if (!retryable || !(error instanceof EnclaveConnectionError) || attempt >= this.retries) {
          throw error;
        }
        attempt += 1;
        await new Promise((resolve) =>
          setTimeout(resolve, this.retryDelayMs * 2 ** (attempt - 1)),
        );
      }
    }
  }

  async postBytes<T>(path: string, data: Uint8Array): Promise<T> {
    const headers = this.headers({
      "Enclave-Protocol": "1",
      "Enclave-Client": this.clientName,
      "Content-Type": "application/octet-stream",
      "Content-Length": String(data.length),
    });
    const response = await this.send("POST", path, headers, Buffer.from(data), undefined);
    return parseEnvelope<T>(response);
  }

  async raw(
    method: string,
    path: string,
    body?: Buffer,
    idempotencyKey?: string,
    signal?: AbortSignal,
  ): Promise<RawResponse> {
    const headers = this.headers({
      "Enclave-Protocol": "1",
      "Enclave-Client": this.clientName,
      "Content-Type": "application/json",
      "Content-Length": String(body?.length ?? 0),
      ...(idempotencyKey === undefined ? {} : { "Idempotency-Key": idempotencyKey }),
    });
    const response = await this.send(method, path, headers, body, signal);
    return response;
  }

  async requestHeld<T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<{ value: T; drop(): void }> {
    const target = requestTarget(this.tls, this.socketPath);
    const agent =
      this.tls === undefined
        ? new http.Agent({ keepAlive: true, maxSockets: 1 })
        : new https.Agent({ keepAlive: true, maxSockets: 1 });
    const peer = this.peer();
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const headers = this.headers({
      "Enclave-Protocol": "1",
      "Enclave-Client": this.clientName,
      "Content-Type": "application/json",
      "Content-Length": String(payload?.length ?? 0),
    });
    return new Promise((resolve, reject) => {
      const request = target.request(
        { ...target.options, path, method, agent, headers },
        (response) => {
          const chunks: Buffer[] = [];
          response.on("data", (chunk: Buffer) => chunks.push(chunk));
          response.on("end", () => {
            try {
              const value = parseEnvelope<T>({
                status: response.statusCode ?? 0,
                headers: response.headers,
                body: Buffer.concat(chunks),
              });
              resolve({
                value,
                drop: () => {
                  agent.destroy();
                },
              });
            } catch (error) {
              agent.destroy();
              reject(error);
            }
          });
          response.on("error", (error: Error) => {
            agent.destroy();
            reject(new EnclaveConnectionError(peer, error));
          });
        },
      );
      request.setTimeout(this.timeoutMs, () => {
        agent.destroy();
        request.destroy(new Error(`request timed out after ${this.timeoutMs} ms`));
      });
      request.on("error", (error: Error) => {
        agent.destroy();
        reject(new EnclaveConnectionError(peer, error));
      });
      if (payload !== undefined) request.write(payload);
      request.end();
    });
  }

  async stream(
    method: string,
    path: string,
    signal?: AbortSignal,
  ): Promise<IncomingMessage> {
    const target = requestTarget(this.tls, this.socketPath);
    const peer = this.peer();
    return new Promise((resolve, reject) => {
      const request = target.request(
        {
          ...target.options,
          path,
          method,
          headers: this.headers({
            "Enclave-Protocol": "1",
            "Enclave-Client": this.clientName,
            Accept: "text/event-stream",
          }),
          signal,
          agent: this.agent,
        },
        (response) => resolve(response),
      );
      request.on("error", (error: Error) =>
        reject(new EnclaveConnectionError(peer, error)),
      );
      request.end();
    });
  }

  /**
   * Open a framed upgrade (101 Switching Protocols) and resolve with the
   * raw socket plus any head bytes the server already sent. Used by the
   * framed file upload; exec streams manage their own upgrade.
   */
  async upgrade(
    path: string,
    extraHeaders: Record<string, string> = {},
  ): Promise<{ socket: import("node:net").Socket; head: Buffer; operationId: string | undefined }> {
    const target = requestTarget(this.tls, this.socketPath);
    const peer = this.peer();
    return new Promise((resolve, reject) => {
      const request = target.request(
        {
          ...target.options,
          path,
          method: "POST",
          headers: this.headers({
            "Enclave-Protocol": "1",
            "Enclave-Client": this.clientName,
            "Content-Length": "0",
            Upgrade: "enclave-stream/1",
            Connection: "Upgrade",
            ...extraHeaders,
          }),
          agent: false,
        },
        (response) => {
          const chunks: Buffer[] = [];
          response.on("data", (chunk: Buffer) => chunks.push(chunk));
          response.on("end", () => {
            const payload = Buffer.concat(chunks);
            let message = `daemon returned HTTP ${response.statusCode ?? 0} for a framed stream`;
            try {
              const envelope = JSON.parse(payload.toString("utf8")) as {
                error?: { message?: string };
              };
              if (envelope.error?.message !== undefined) message = envelope.error.message;
            } catch {
              // keep the generic message
            }
            reject(new EnclaveProtocolError(message));
          });
          response.on("error", (error: Error) =>
            reject(new EnclaveConnectionError(peer, error)),
          );
        },
      );
      request.on("upgrade", (response: IncomingMessage, socket: import("node:net").Socket, head: Buffer) => {
        if (response.statusCode !== 101) {
          socket.destroy();
          reject(
            new EnclaveProtocolError(
              `daemon returned HTTP ${response.statusCode ?? 0} for a framed stream`,
            ),
          );
          return;
        }
        resolve({
          socket,
          head,
          operationId: response.headers["enclave-operation-id"] as string | undefined,
        });
      });
      request.on("error", (error: Error) => reject(new EnclaveConnectionError(peer, error)));
      request.end();
    });
  }

  private send(
    method: string,
    path: string,
    headers: Record<string, string>,
    body: Buffer | undefined,
    signal?: AbortSignal,
  ): Promise<RawResponse> {
    const target = requestTarget(this.tls, this.socketPath);
    const peer = this.peer();
    return new Promise((resolve, reject) => {
      const request = target.request(
        {
          ...target.options,
          path,
          method,
          headers,
          signal,
          agent: this.agent,
        },
        (response) => {
          const chunks: Buffer[] = [];
          response.on("data", (chunk: Buffer) => chunks.push(chunk));
          response.on("end", () =>
            resolve({
              status: response.statusCode ?? 0,
              headers: response.headers,
              body: Buffer.concat(chunks),
            }),
          );
          response.on("error", (error: Error) =>
            reject(new EnclaveConnectionError(peer, error)),
          );
        },
      );
      request.setTimeout(this.timeoutMs, () => {
        request.destroy(new Error(`request timed out after ${this.timeoutMs} ms`));
      });
      request.on("error", (error: Error) =>
        reject(new EnclaveConnectionError(peer, error)),
      );
      if (body !== undefined) {
        request.write(body);
      }
      request.end();
    });
  }
}

export function newIdempotencyKey(): string {
  return randomUUID();
}

function parseEnvelope<T>(response: RawResponse): T {
  let envelope: Envelope<T>;
  try {
    envelope = JSON.parse(response.body.toString("utf8")) as Envelope<T>;
  } catch (error) {
    throw new EnclaveProtocolError(
      `invalid response (HTTP ${response.status}): ${String(error)}`,
    );
  }
  if (envelope.schema_version !== 1) {
    throw new EnclaveProtocolError(
      `unsupported protocol schema version ${String(envelope.schema_version)}`,
    );
  }
  if (!envelope.ok) {
    if (envelope.error === undefined) {
      throw new EnclaveProtocolError(
        `daemon returned HTTP ${response.status} without an error body`,
      );
    }
    throw new EnclaveError(envelope.error, envelope.operation_id);
  }
  if (response.status < 200 || response.status >= 300) {
    throw new EnclaveProtocolError(
      `daemon returned HTTP ${response.status} with a success envelope`,
    );
  }
  return envelope.data as T;
}

export function segment(value: string): string {
  return encodeURIComponent(value);
}

export function query(values: Record<string, string | number | boolean | undefined>): string {
  const pairs = Object.entries(values)
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(String(value))}`);
  return pairs.length === 0 ? "" : `?${pairs.join("&")}`;
}
