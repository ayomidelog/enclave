import type { BoundLease, LeasesResource, LeaseSpec } from "@enclave/sdk";

export interface SessionMapperOptions<T> {
  create(sessionId: string): Promise<T>;
  destroy(entry: T, sessionId: string): Promise<void>;
  /** Lease target for a session. With `leases` set, each session holds a bound lease. */
  leaseTarget?(entry: T, sessionId: string): NonNullable<LeaseSpec["target"]>;
  /** Expire sessions idle longer than this. Defaults to 15 minutes. */
  idleMs?: number;
  /** How often idle sessions are swept. Defaults to min(idleMs, 60s). */
  sweepMs?: number;
  leases?: LeasesResource;
  leaseHolder?: string;
  leaseTtlMs?: number;
}

interface Session<T> {
  entry: T;
  lease: BoundLease | undefined;
  lastUsed: number;
}

/**
 * A stable session_id → workspace binding with idle expiry. The first call
 * for an id creates the workspace; later calls resume it. Idle sessions are
 * swept in the background and closed sessions release their lease.
 */
export class SessionMapper<T> {
  private readonly options: SessionMapperOptions<T>;
  private readonly idleMs: number;
  private readonly sessions = new Map<string, Session<T>>();
  private readonly pending = new Map<string, Promise<T>>();
  private timer: ReturnType<typeof setInterval> | undefined;
  private stopped = false;

  constructor(options: SessionMapperOptions<T>) {
    this.options = options;
    this.idleMs = options.idleMs ?? 15 * 60_000;
    const sweepMs = Math.min(options.sweepMs ?? 60_000, this.idleMs);
    this.timer = setInterval(() => {
      void this.closeIdle().catch(() => undefined);
    }, sweepMs);
    if (typeof this.timer.unref === "function") this.timer.unref();
  }

  ids(): string[] {
    return [...this.sessions.keys()];
  }

  has(sessionId: string): boolean {
    return this.sessions.has(sessionId);
  }

  async session(sessionId: string): Promise<T> {
    validateSessionId(sessionId);
    if (this.stopped) {
      throw new Error("session mapper is stopped");
    }
    const live = this.sessions.get(sessionId);
    if (live !== undefined) {
      live.lastUsed = Date.now();
      return live.entry;
    }
    const building = this.pending.get(sessionId);
    if (building !== undefined) {
      return building;
    }
    const created = this.createSession(sessionId).finally(() => {
      this.pending.delete(sessionId);
    });
    this.pending.set(sessionId, created);
    return created;
  }

  /** Close one session. Returns false when the id was unknown. */
  async close(sessionId: string): Promise<boolean> {
    const live = this.sessions.get(sessionId);
    if (live === undefined) return false;
    this.sessions.delete(sessionId);
    await this.destroySession(sessionId, live);
    return true;
  }

  /** Close every session idle longer than the TTL. Returns the closed ids. */
  async closeIdle(now: number = Date.now()): Promise<string[]> {
    const closed: string[] = [];
    for (const [id, live] of this.sessions) {
      if (now - live.lastUsed > this.idleMs) {
        this.sessions.delete(id);
        await this.destroySession(id, live);
        closed.push(id);
      }
    }
    return closed;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    const ids = [...this.sessions.keys()];
    for (const id of ids) {
      await this.close(id);
    }
  }

  private async createSession(sessionId: string): Promise<T> {
    const entry = await this.options.create(sessionId);
    let lease: BoundLease | undefined;
    if (this.options.leases !== undefined && this.options.leaseTarget !== undefined) {
      const spec: LeaseSpec = { target: this.options.leaseTarget(entry, sessionId) };
      if (this.options.leaseHolder !== undefined) spec.holder = this.options.leaseHolder;
      if (this.options.leaseTtlMs !== undefined) spec.ttlMs = this.options.leaseTtlMs;
      try {
        lease = await this.options.leases.acquireBound(spec);
      } catch (caught) {
        await this.options.destroy(entry, sessionId);
        throw caught;
      }
    }
    this.sessions.set(sessionId, { entry, lease, lastUsed: Date.now() });
    return entry;
  }

  private async destroySession(sessionId: string, live: Session<T>): Promise<void> {
    if (live.lease !== undefined) {
      await live.lease.release();
    }
    await this.options.destroy(live.entry, sessionId);
  }
}

export function validateSessionId(sessionId: string): void {
  if (sessionId.length === 0 || sessionId.length > 128) {
    throw new Error("session id must be 1-128 characters");
  }
  if (!/^[\w\-.]+$/.test(sessionId)) {
    throw new Error("session id may only contain letters, digits, _, -, and .");
  }
}
