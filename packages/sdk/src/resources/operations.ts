import { EnclaveError } from "../errors.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { Operation } from "../types.js";

/** Lifecycle operation inspection, waits, and cancellation. */
export class OperationsResource {
  constructor(private readonly transport: Transport) {}

  /** List recent operations with optional filters. */
  async list(filters: { limit?: number; kind?: string; state?: string; target?: string } = {}): Promise<Operation[]> {
    return this.transport.request<Operation[]>(
      "GET",
      `/v1/operations${query(filters)}`,
    );
  }

  /** Read one operation with its phases and result. */
  async get(id: string): Promise<Operation> {
    return this.transport.request<Operation>(
      "GET",
      `/v1/operations/${segment(id)}`,
    );
  }

  /** Block until the operation leaves queued/running, or the timeout passes. */
  async wait(id: string, timeoutMs = 30_000): Promise<Operation> {
    return this.transport.request<Operation>(
      "GET",
      `/v1/operations/${segment(id)}/wait${query({ timeout_ms: timeoutMs })}`,
    );
  }

  /** Request cooperative cancellation at the next checkpoint. */
  async cancel(id: string): Promise<Operation> {
    return this.transport.request<Operation>(
      "POST",
      `/v1/operations/${segment(id)}/cancel`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Poll until terminal, reporting progress on each new phase. */
  async waitFor(
    id: string,
    options: {
      timeoutMs?: number;
      pollMs?: number;
      onProgress?: (operation: Operation) => void;
    } = {},
  ): Promise<Operation> {
    const timeoutMs = options.timeoutMs ?? 30_000;
    const pollMs = options.pollMs ?? 250;
    const started = Date.now();
    let seen = -1;
    for (;;) {
      const operation = await this.get(id);
      if (operation.phases.length !== seen) {
        seen = operation.phases.length;
        options.onProgress?.(operation);
      }
      if (operation.state !== "queued" && operation.state !== "running") {
        return operation;
      }
      if (Date.now() - started >= timeoutMs) {
        throw new EnclaveError(
          {
            code: "OPERATION_TIMEOUT",
            message: `operation ${id} did not finish within ${timeoutMs} ms`,
            retryable: true,
          },
          id,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }
}
