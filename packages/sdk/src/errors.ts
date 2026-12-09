import type { ErrorCode } from "./generated.js";

export interface ApiErrorPayload {
  code: ErrorCode;
  message: string;
  retryable: boolean;
  retry_after_ms?: number;
  details?: unknown;
  hint?: string;
}

export class EnclaveError extends Error {
  readonly code: ErrorCode;
  readonly retryable: boolean;
  readonly retryAfterMs: number | undefined;
  readonly operationId: string | undefined;
  readonly details: unknown;
  readonly hint: string | undefined;

  constructor(payload: ApiErrorPayload, operationId?: string) {
    super(payload.message);
    this.name = "EnclaveError";
    this.code = payload.code;
    this.retryable = payload.retryable;
    this.retryAfterMs = payload.retry_after_ms;
    this.operationId = operationId;
    this.details = payload.details;
    this.hint = payload.hint;
  }
}

export class EnclaveConnectionError extends Error {
  readonly socketPath: string;

  constructor(socketPath: string, cause: unknown) {
    super(`cannot connect to the Enclave daemon at ${socketPath}`);
    this.name = "EnclaveConnectionError";
    this.socketPath = socketPath;
    this.cause = cause;
  }
}

export class EnclaveProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EnclaveProtocolError";
  }
}

export function isRetryable(error: unknown): boolean {
  return error instanceof EnclaveError && error.retryable;
}

export interface RetryOptions {
  attempts?: number;
  signal?: AbortSignal;
}

export async function withRetry<T>(
  action: () => Promise<T>,
  options: RetryOptions = {},
): Promise<T> {
  const attempts = options.attempts ?? 3;
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await action();
    } catch (error) {
      lastError = error;
      if (!isRetryable(error) || attempt + 1 >= attempts) {
        throw error;
      }
      if (options.signal?.aborted) {
        throw error;
      }
      const delay =
        error instanceof EnclaveError && error.retryAfterMs
          ? error.retryAfterMs
          : 100 * 2 ** attempt;
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
  throw lastError;
}
