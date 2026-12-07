import { newIdempotencyKey, segment, Transport } from "../transport.js";
import type { Lease, LeaseSpec } from "../types.js";

export class LeasesResource {
  constructor(private readonly transport: Transport) {}

  async list(): Promise<Lease[]> {
    return this.transport.request<Lease[]>("GET", "/v1/leases");
  }

  async get(id: string): Promise<Lease> {
    return this.transport.request<Lease>("GET", `/v1/leases/${segment(id)}`);
  }

  async acquire(spec: LeaseSpec = {}): Promise<Lease> {
    const body: Record<string, unknown> = {};
    if (spec.target !== undefined) body["target"] = spec.target;
    if (spec.holder !== undefined) body["holder"] = spec.holder;
    if (spec.ttlMs !== undefined) body["ttl_ms"] = spec.ttlMs;
    if (spec.onRelease !== undefined) body["on_release"] = spec.onRelease;
    return this.transport.request<Lease>(
      "POST",
      "/v1/leases",
      body,
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async renew(id: string, ttlMs = 60_000): Promise<Lease> {
    return this.transport.request<Lease>(
      "POST",
      `/v1/leases/${segment(id)}/renew`,
      { ttl_ms: ttlMs },
      newIdempotencyKey(),
    );
  }

  async release(id: string): Promise<Lease> {
    return this.transport.request<Lease>(
      "DELETE",
      `/v1/leases/${segment(id)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async acquireBound(spec: LeaseSpec = {}): Promise<BoundLease> {
    const body: Record<string, unknown> = { bind: true };
    if (spec.target !== undefined) body["target"] = spec.target;
    if (spec.holder !== undefined) body["holder"] = spec.holder;
    if (spec.ttlMs !== undefined) body["ttl_ms"] = spec.ttlMs;
    if (spec.onRelease !== undefined) body["on_release"] = spec.onRelease;
    const held = await this.transport.requestHeld<Lease>("POST", "/v1/leases", body);
    return new BoundLease(this.transport, held.value, held.drop);
  }
}

export class BoundLease {
  readonly lease: Lease;
  private readonly transport: Transport;
  private readonly drop: () => void;
  private released = false;

  constructor(transport: Transport, lease: Lease, drop: () => void) {
    this.transport = transport;
    this.lease = lease;
    this.drop = drop;
  }

  get leaseId(): string {
    return this.lease.lease_id;
  }

  async release(): Promise<Lease> {
    if (this.released) return this.lease;
    this.released = true;
    try {
      return await this.transport.request<Lease>(
        "DELETE",
        `/v1/leases/${segment(this.lease.lease_id)}`,
        undefined,
        newIdempotencyKey(),
      );
    } finally {
      this.drop();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    if (!this.released) {
      this.released = true;
      this.drop();
    }
  }
}
