import { newIdempotencyKey, segment, Transport } from "../transport.js";
import type { Lease, LeaseReleaseOutcome, LeaseSpec } from "../types.js";

/** TTL lease acquire, renew, release, and inspection. */
export class LeasesResource {
  constructor(private readonly transport: Transport) {}

  /** List live leases. */
  async list(): Promise<Lease[]> {
    return this.transport.request<Lease[]>("GET", "/v1/leases");
  }

  /** Read one lease by id. */
  async get(id: string): Promise<Lease> {
    return this.transport.request<Lease>("GET", `/v1/leases/${segment(id)}`);
  }

  /** Acquire a lease from `spec` (target, holder, TTL, `on_release`). */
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

  /** Extend a lease's TTL. */
  async renew(id: string, ttlMs = 60_000): Promise<Lease> {
    return this.transport.request<Lease>(
      "POST",
      `/v1/leases/${segment(id)}/renew`,
      { ttl_ms: ttlMs },
      newIdempotencyKey(),
    );
  }

  /** Release a lease, applying its `on_release` policy. */
  async release(id: string): Promise<LeaseReleaseOutcome> {
    return this.transport.request<LeaseReleaseOutcome>(
      "DELETE",
      `/v1/leases/${segment(id)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Acquire a lease bound to this connection; it drops on disconnect. */
  async acquireBound(spec: LeaseSpec = {}): Promise<BoundLease> {
    const body: Record<string, unknown> = { bind: true };
    if (spec.target !== undefined) body["target"] = spec.target;
    if (spec.holder !== undefined) body["holder"] = spec.holder;
    if (spec.ttlMs !== undefined) body["ttl_ms"] = spec.ttlMs;
    if (spec.onRelease !== undefined) body["on_release"] = spec.onRelease;
    const held = await this.transport.requestHeld<Lease>("POST", "/v1/leases", body);
    return new BoundLease(this.transport, held.value, held.drop);
  }

  /**
   * Reattach to an existing lease after reconnecting: renews it by id
   * (extending its TTL) so a dropped connection does not lose the hold.
   * Throws the daemon's 404 if the lease is already gone - acquire a
   * fresh one instead in that case.
   */
  async reacquire(id: string, ttlMs?: number): Promise<Lease> {
    const body: Record<string, unknown> = {};
    if (ttlMs !== undefined) body["ttl_ms"] = ttlMs;
    return this.transport.request<Lease>(
      "POST",
      `/v1/leases/${segment(id)}/renew`,
      body,
      newIdempotencyKey(),
    );
  }
}

/** A connection-bound lease; dropping it releases the lease. */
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

  /** Extend this lease (same connection binding retained). */
  async renew(ttlMs?: number): Promise<Lease> {
    const body: Record<string, unknown> = {};
    if (ttlMs !== undefined) body["ttl_ms"] = ttlMs;
    const renewed = await this.transport.request<Lease>(
      "POST",
      `/v1/leases/${segment(this.lease.lease_id)}/renew`,
      body,
      newIdempotencyKey(),
    );
    (this.lease as { ttl_ms: number }).ttl_ms = renewed.ttl_ms;
    return renewed;
  }

  /** Release the bound lease explicitly. */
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
