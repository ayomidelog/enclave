import { query, segment, Transport } from "../transport.js";
import type { UsageHistory } from "../types.js";

/** Options for a usage-history query. */
export interface UsageHistoryOptions {
  /** Range start (RFC 3339). Defaults to 24h before `to`. */
  from?: string;
  /** Range end (RFC 3339). Defaults to now. */
  to?: string;
  /** Bucket samples. Defaults to `hour`. */
  granularity?: "raw" | "minute" | "hour" | "day";
}

/** Project usage snapshots and long-range history. */
export class ProjectsResource {
  constructor(private readonly transport: Transport) {}

  /** Current usage snapshot for a project. */
  async usage(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/projects/${segment(name)}/usage`,
    );
  }

  /** Bucketed usage history for a project over `[from, to)`. */
  async usageHistory(name: string, options: UsageHistoryOptions = {}): Promise<UsageHistory> {
    return this.transport.request<UsageHistory>(
      "GET",
      `/v1/projects/${segment(name)}/usage/history${query({
        from: options.from,
        to: options.to,
        granularity: options.granularity,
      })}`,
    );
  }
}
