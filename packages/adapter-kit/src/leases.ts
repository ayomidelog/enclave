import type { BoundLease, LeasesResource, LeaseSpec } from "@enclave/sdk";

/**
 * Run `fn` while holding a bound lease. The lease is released when `fn`
 * settles, whether it succeeds or throws.
 */
export async function withLease<T>(
  leases: LeasesResource,
  spec: LeaseSpec,
  fn: (lease: BoundLease) => Promise<T>,
): Promise<T> {
  const lease = await leases.acquireBound(spec);
  try {
    return await fn(lease);
  } finally {
    await lease.release();
  }
}

export interface RenewalOptions {
  ttlMs?: number;
  intervalMs?: number;
  onError?: (error: unknown) => void;
}

/**
 * Keep a bound lease alive until the returned stopper runs. Renewal failures
 * stop the loop and go to `onError`, so a half-dead lease never renews
 * silently in the background.
 */
export function startLeaseRenewal(
  leases: LeasesResource,
  lease: BoundLease,
  options: RenewalOptions = {},
): () => void {
  const ttlMs = options.ttlMs ?? 60_000;
  const intervalMs = options.intervalMs ?? Math.floor(ttlMs / 3);
  let stopped = false;
  const timer = setInterval(() => {
    if (stopped) return;
    void leases
      .renew(lease.leaseId, ttlMs)
      .catch((error: unknown) => {
        stopped = true;
        clearInterval(timer);
        options.onError?.(error);
      });
  }, intervalMs);
  if (typeof timer.unref === "function") timer.unref();
  return () => {
    stopped = true;
    clearInterval(timer);
  };
}
