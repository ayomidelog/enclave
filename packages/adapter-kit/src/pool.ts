import type { BoundLease, LeasesResource, LeaseSpec } from "@enclave/sdk";

export interface PoolHooks<T> {
  create(): Promise<T>;
  reset(entry: T): Promise<void>;
  destroy(entry: T): Promise<void>;
  /** Lease target for an entry. With `leases` set, checkout holds a bound lease. */
  leaseTarget?(entry: T): NonNullable<LeaseSpec["target"]>;
}

export interface WorkspacePoolOptions<T> extends PoolHooks<T> {
  /** Warm idle entries to keep. Defaults to 1. */
  targetSize?: number;
  /** Cap on live entries, idle plus checked out. Defaults to 8. */
  maxSize?: number;
  /** Destroy an entry after this many checkouts. Defaults to never. */
  recycleAfterUses?: number;
  /** Destroy entries idle longer than this. Defaults to never. */
  maxIdleMs?: number;
  /** How long checkout waits for capacity. Defaults to 30_000. */
  acquireTimeoutMs?: number;
  leases?: LeasesResource;
  leaseHolder?: string;
  leaseTtlMs?: number;
}

export interface PooledHandle<T> {
  workspace: T;
  lease: BoundLease | undefined;
  release(): Promise<void>;
}

export interface PoolStats {
  size: number;
  idle: number;
  checkedOut: number;
  created: number;
  destroyed: number;
  checkouts: number;
  checkoutP50Ms: number;
  checkoutP95Ms: number;
  checkoutMaxMs: number;
}

interface IdleEntry<T> {
  entry: T;
  uses: number;
  idleSince: number;
}

const MAX_LATENCY_SAMPLES = 1024;

export class PoolExhaustedError extends Error {
  constructor(readonly timeoutMs: number) {
    super(`no pooled workspace became available within ${timeoutMs} ms`);
    this.name = "PoolExhaustedError";
  }
}

/**
 * A warm pool of workspaces. Checkout hands out an idle entry or creates one
 * up to maxSize, check-in resets the entry (snapshot restore in the usual
 * setup) and parks it for reuse. Entries past their recycle budget or idle
 * TTL are destroyed instead of parked.
 */
export class WorkspacePool<T> {
  private readonly hooks: PoolHooks<T>;
  private readonly targetSize: number;
  private readonly maxSize: number;
  private readonly recycleAfterUses: number | undefined;
  private readonly maxIdleMs: number | undefined;
  private readonly acquireTimeoutMs: number;
  private readonly leases: LeasesResource | undefined;
  private readonly leaseHolder: string | undefined;
  private readonly leaseTtlMs: number | undefined;
  private idle: IdleEntry<T>[] = [];
  private checkedOut = 0;
  private created = 0;
  private destroyed = 0;
  private checkouts = 0;
  private latencies: number[] = [];
  private waiters: Array<() => void> = [];
  private stopped = false;
  private warming: Promise<void> | undefined;

  constructor(options: WorkspacePoolOptions<T>) {
    this.hooks = options;
    this.targetSize = Math.max(0, options.targetSize ?? 1);
    this.maxSize = Math.max(1, options.maxSize ?? 8);
    if (this.targetSize > this.maxSize) {
      throw new Error("targetSize must not exceed maxSize");
    }
    this.recycleAfterUses = options.recycleAfterUses;
    this.maxIdleMs = options.maxIdleMs;
    this.acquireTimeoutMs = options.acquireTimeoutMs ?? 30_000;
    this.leases = options.leases;
    this.leaseHolder = options.leaseHolder;
    this.leaseTtlMs = options.leaseTtlMs;
  }

  get size(): number {
    return this.idle.length + this.checkedOut;
  }

  /** Fill the pool to its target size. Concurrent calls share one fill. */
  start(): Promise<void> {
    if (this.warming === undefined) {
      this.warming = this.fill().finally(() => {
        this.warming = undefined;
      });
    }
    return this.warming;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.notifyAll();
    const entries = this.idle;
    this.idle = [];
    for (const idle of entries) {
      await this.destroyEntry(idle.entry);
    }
  }

  async checkout(): Promise<PooledHandle<T>> {
    if (this.stopped) {
      throw new Error("pool is stopped");
    }
    const started = Date.now();
    const slot = await this.takeSlot();
    try {
      const lease = await this.holdLease(slot.entry);
      this.checkedOut += 1;
      this.checkouts += 1;
      this.recordLatency(Date.now() - started);
      let released = false;
      return {
        workspace: slot.entry,
        lease,
        release: async () => {
          if (released) return;
          released = true;
          await this.checkin(slot.entry, slot.uses + 1, lease);
        },
      };
    } catch (caught) {
      await this.abandon(slot.entry, slot.fresh, slot.uses);
      throw caught;
    }
  }

  stats(): PoolStats {
    const sorted = [...this.latencies].sort((a, b) => a - b);
    const pick = (ratio: number): number => {
      if (sorted.length === 0) return 0;
      const at = Math.min(sorted.length - 1, Math.floor(ratio * sorted.length));
      return sorted[at] ?? 0;
    };
    return {
      size: this.size,
      idle: this.idle.length,
      checkedOut: this.checkedOut,
      created: this.created,
      destroyed: this.destroyed,
      checkouts: this.checkouts,
      checkoutP50Ms: pick(0.5),
      checkoutP95Ms: pick(0.95),
      checkoutMaxMs: sorted.length === 0 ? 0 : (sorted[sorted.length - 1] ?? 0),
    };
  }

  private async fill(): Promise<void> {
    while (!this.stopped && this.size < this.targetSize) {
      const entry = await this.hooks.create();
      this.created += 1;
      this.idle.push({ entry, uses: 0, idleSince: Date.now() });
    }
  }

  private async takeSlot(): Promise<{ entry: T; uses: number; fresh: boolean }> {
    for (;;) {
      this.evictStale();
      const next = this.idle.pop();
      if (next !== undefined) {
        return { entry: next.entry, uses: next.uses, fresh: false };
      }
      if (this.size < this.maxSize) {
        const entry = await this.hooks.create();
        this.created += 1;
        return { entry, uses: 0, fresh: true };
      }
      await this.waitForCapacity();
      if (this.stopped) {
        throw new Error("pool is stopped");
      }
    }
  }

  private async holdLease(entry: T): Promise<BoundLease | undefined> {
    if (this.leases === undefined || this.hooks.leaseTarget === undefined) {
      return undefined;
    }
    const spec: LeaseSpec = { target: this.hooks.leaseTarget(entry) };
    if (this.leaseHolder !== undefined) spec.holder = this.leaseHolder;
    if (this.leaseTtlMs !== undefined) spec.ttlMs = this.leaseTtlMs;
    return this.leases.acquireBound(spec);
  }

  private async checkin(entry: T, uses: number, lease: BoundLease | undefined): Promise<void> {
    this.checkedOut -= 1;
    try {
      await this.hooks.reset(entry);
    } catch (caught) {
      await this.destroyEntry(entry);
      if (lease !== undefined) await lease.release();
      this.notifyAll();
      throw caught;
    }
    if (lease !== undefined) await lease.release();
    const recyclable =
      !this.stopped &&
      (this.recycleAfterUses === undefined || uses < this.recycleAfterUses);
    if (recyclable) {
      this.idle.push({ entry, uses, idleSince: Date.now() });
    } else {
      await this.destroyEntry(entry);
    }
    this.notifyAll();
  }

  private async abandon(entry: T, fresh: boolean, uses: number): Promise<void> {
    // A failed checkout (lease refused) must not leak the entry: fresh ones
    // are destroyed, idle ones go back to the pool with their use count kept.
    if (fresh) {
      await this.destroyEntry(entry);
    } else {
      this.idle.push({ entry, uses, idleSince: Date.now() });
    }
    this.notifyAll();
  }

  private evictStale(): void {
    if (this.maxIdleMs === undefined) return;
    const now = Date.now();
    const kept: IdleEntry<T>[] = [];
    const stale: IdleEntry<T>[] = [];
    for (const entry of this.idle) {
      (now - entry.idleSince > this.maxIdleMs ? stale : kept).push(entry);
    }
    this.idle = kept;
    for (const entry of stale) {
      void this.destroyEntry(entry.entry);
    }
    if (stale.length > 0) this.notifyAll();
  }

  private async destroyEntry(entry: T): Promise<void> {
    this.destroyed += 1;
    await this.hooks.destroy(entry);
  }

  private waitForCapacity(): Promise<void> {
    return new Promise((resolve, reject) => {
      // This timer stays referenced: it settles the checkout, so dropping it
      // would leave the promise pending on an idle event loop.
      const timer = setTimeout(() => {
        const at = this.waiters.indexOf(wake);
        if (at >= 0) this.waiters.splice(at, 1);
        reject(new PoolExhaustedError(this.acquireTimeoutMs));
      }, this.acquireTimeoutMs);
      const wake = (): void => {
        clearTimeout(timer);
        resolve();
      };
      this.waiters.push(wake);
    });
  }

  private notifyAll(): void {
    const waiters = this.waiters;
    this.waiters = [];
    for (const wake of waiters) wake();
  }

  private recordLatency(ms: number): void {
    this.latencies.push(ms);
    if (this.latencies.length > MAX_LATENCY_SAMPLES) {
      this.latencies.splice(0, this.latencies.length - MAX_LATENCY_SAMPLES);
    }
  }
}
