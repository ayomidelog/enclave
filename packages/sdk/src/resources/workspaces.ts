import { openExecStream } from "../exec-stream.js";
import type { ExecStream, ExecStreamOptions } from "../exec-stream.js";
import { openFrameStream, workspaceStreamPath } from "../frame-stream.js";
import type { FrameStream } from "../frame-stream.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type {
  Change,
  EnsureResult,
  EventFilter,
  ExecOptions,
  ExecResult,
  Lifecycle,
  Limits,
  WorkspaceListItem,
  WorkspaceNetworkPolicy,
  WorkspaceSpec,
  WorkspaceStatsReport,
  WorkspaceStatusReport,
} from "../types.js";
import { decodeExec, errorFromResponse, lifecycleBody, limitsBody, WorkspaceEnsureData } from "./common.js";
import { FilesResource } from "./files.js";
import { PortsResource } from "./ports.js";
import { SnapshotsResource } from "./snapshots.js";

/** Workspace collection: list and create. */
export class WorkspacesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
  ) {}

  /** List workspaces. */
  async list(): Promise<WorkspaceListItem[]> {
    return this.transport.request<WorkspaceListItem[]>(
      "GET",
      `/v1/sandboxes/${segment(this.sandboxName)}/workspaces`,
    );
  }

  /**
   * Safe eviction candidates in LRU order: not leased, not keep_running,
   * least-recent activity first (process activity, then request activity,
   * then last stop). Running workspaces with no recent activity are
   * included - evicting one means stopping it, which the capacity path
   * already does with WORKSPACE_AT_CAPACITY as the refusal signal.
   */
  async evictionCandidates(): Promise<WorkspaceListItem[]> {
    const items = await this.list();
    const activity = (item: WorkspaceListItem): string =>
      item.last_process_activity_at ?? item.last_request_at ?? item.last_stopped_at ?? "";
    return items
      .filter((item) => !item.leased && !item.keep_running)
      .sort((a, b) => activity(a).localeCompare(activity(b)));
  }

  /** A handle for one workspace. */
  workspace(name: string): WorkspaceResource {
    return new WorkspaceResource(this.transport, this.sandboxName, name);
  }

  /** Create the named workspace from `spec` or converge it to match. */
  ensure(
    name: string,
    spec: WorkspaceSpec = {},
  ): Promise<EnsureResult<WorkspaceStatusReport>> {
    return this.workspace(name).ensure(spec);
  }
}

/** One workspace: lifecycle, exec, files, network, processes, jobs. */
export class WorkspaceResource {
  readonly files: FilesResource;
  readonly ports: PortsResource;
  readonly snapshots: SnapshotsResource;

  constructor(
    private readonly transport: Transport,
    readonly sandboxName: string,
    readonly name: string,
  ) {
    this.files = new FilesResource(transport, sandboxName, name);
    this.ports = new PortsResource(transport, sandboxName, name);
    this.snapshots = new SnapshotsResource(transport, sandboxName, name);
  }

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.name)}`;
  }

  /** Read the workspace record. */
  async get(): Promise<WorkspaceStatusReport> {
    return this.transport.request<WorkspaceStatusReport>("GET", this.base);
  }

  /** Lifecycle status and runtime detail. */
  async status(): Promise<WorkspaceStatusReport> {
    return this.transport.request<WorkspaceStatusReport>("GET", `${this.base}/status`);
  }

  /** CPU, memory, process, network, and I/O counters. */
  async stats(): Promise<WorkspaceStatsReport> {
    return this.transport.request<WorkspaceStatsReport>("GET", `${this.base}/stats`);
  }

  /** Recent daemon-side log lines, optionally tailed. */
  async logs(options: { tail?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/logs`,
      options.tail === undefined ? {} : { tail: options.tail },
    );
  }

  /** Create this workspace from `spec` or converge it to match. */
  async ensure(spec: WorkspaceSpec = {}): Promise<EnsureResult<WorkspaceStatusReport>> {
    const body: Record<string, unknown> = {
      ...limitsBody(spec.limits),
      ...lifecycleBody(spec.lifecycle),
      start: spec.start ?? true,
      allow_restart: spec.allowRestart ?? false,
    };
    if (spec.workspaceDir !== undefined) body["workspace_dir"] = spec.workspaceDir;
    if (spec.auth !== undefined) body["auth"] = spec.auth;
    if (spec.owner !== undefined) body["owner"] = spec.owner;
    if (spec.envTokens !== undefined) body["env_tokens"] = spec.envTokens;
    if (spec.ports !== undefined) body["ports"] = spec.ports;
    if (spec.network !== undefined) body["network"] = spec.network;
    if (spec.wait !== undefined) {
      body["wait"] = {
        condition: spec.wait.condition ?? "running",
        timeout_ms: spec.wait.timeoutMs ?? 30_000,
      };
    }
    const data = await this.transport.request<WorkspaceEnsureData>(
      "PUT",
      this.base,
      body,
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
    return { value: data.workspace, changed: data.changed, changes: data.changes };
  }

  /** Delete the workspace, optionally waiting for leases. */
  async delete(options: { waitForLeasesMs?: number } = {}): Promise<unknown> {
    const body =
      options.waitForLeasesMs === undefined
        ? undefined
        : { wait_for_leases_ms: options.waitForLeasesMs };
    return this.transport.request(
      "DELETE",
      this.base,
      body,
      newIdempotencyKey(),
    );
  }

  /** Start a stopped workspace. */
  async start(): Promise<unknown> {
    return this.action("start");
  }

  /** Stop a running workspace. */
  async stop(): Promise<unknown> {
    return this.action("stop");
  }

  /** Freeze the runtime in place, keeping its processes and memory. */
  async pause(): Promise<unknown> {
    return this.action("pause");
  }

  /** Resume a paused workspace exactly where it froze. */
  async resume(): Promise<unknown> {
    return this.action("resume");
  }

  /** Change limits; `allowRestart` permits a restart when needed. */
  async resize(limits: Limits, allowRestart = false): Promise<unknown> {
    return this.action("resize", { ...limitsBody(limits), allow_restart: allowRestart });
  }

  /** Pin lifecycle behavior (idle windows, retention, keep-running). */
  async keep(lifecycle: Lifecycle): Promise<unknown> {
    return this.action("keep", lifecycleBody(lifecycle));
  }

  /** Read the workspace network policy. */
  async network(): Promise<WorkspaceNetworkPolicy> {
    return this.transport.request<WorkspaceNetworkPolicy>(
      "GET",
      `${this.base}/network`,
    );
  }

  /** Stream decision-log entries (framed) instead of polling `networkLog`. */
  streamNetworkLog(
    options: {
      verdict?: "allow" | "deny" | "would_deny";
      name?: string;
      since?: string;
      sinceSeq?: number;
      signal?: AbortSignal;
    } = {},
  ): Promise<FrameStream> {
    const suffix = query({
      verdict: options.verdict,
      name: options.name,
      since: options.since,
      since_seq: options.sinceSeq,
    });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${workspaceStreamPath(this.sandboxName, this.name)}/network/log/stream${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  /** Replace the workspace network policy live. */
  async setNetwork(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `${this.base}/network`,
      { network: policy },
      newIdempotencyKey(),
    );
  }

  /** Replace the policy document from a bundle. */
  async setNetworkPolicy(
    policy: Record<string, unknown>,
    presetRef?: { name: string; version: number },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `${this.base}/network`,
      {
        policy,
        ...(presetRef === undefined ? {} : { preset_ref: presetRef }),
      },
      newIdempotencyKey(),
    );
  }

  /** Append one rule to the live document. */
  async addNetworkRule(rule: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/rules`,
      { rule },
      newIdempotencyKey(),
    );
  }

  /** Remove one rule by id. */
  async removeNetworkRule(ruleId: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `${this.base}/network/rules/${segment(ruleId)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Switch enforce, monitor, or learn mode. */
  async setNetworkMode(mode: "enforce" | "monitor" | "learn"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/mode`,
      { mode },
      newIdempotencyKey(),
    );
  }

  /** Check a candidate policy without storing it. */
  async validateNetwork(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/validate`,
      { policy },
      newIdempotencyKey(),
    );
  }

  /** Explain one request against a policy. */
  async explainNetwork(spec: {
    target: string;
    method?: string;
    port?: number;
    ip?: string;
    tier?: string;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/explain`,
      {
        target: spec.target,
        ...(spec.method === undefined ? {} : { method: spec.method }),
        ...(spec.port === undefined ? {} : { port: spec.port }),
        ...(spec.ip === undefined ? {} : { ip: spec.ip }),
        ...(spec.tier === undefined ? {} : { tier: spec.tier }),
      },
      newIdempotencyKey(),
    );
  }

  /** Save the current bundle as a named profile. */
  async saveNetworkProfile(name: string, policy?: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `${this.base}/network/profile/${segment(name)}`,
      policy === undefined ? {} : { policy },
      newIdempotencyKey(),
    );
  }

  /** Apply a named profile to the workspace. */
  async useNetworkProfile(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/profile/${segment(name)}/use`,
      {},
      newIdempotencyKey(),
    );
  }

  /** Copy the workspace to a new name. */
  async clone(
    newName: string,
    options: {
      fromSnapshot?: string;
      quiesce?: boolean;
      limits?: Record<string, unknown>;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/clone`,
      {
        as: newName,
        ...(options.fromSnapshot === undefined ? {} : { from_snapshot: options.fromSnapshot }),
        ...(options.quiesce === undefined ? {} : { quiesce: options.quiesce }),
        ...(options.limits === undefined ? {} : { limits: options.limits }),
      },
      newIdempotencyKey(),
    );
  }

  /** Copy to every name with shared options. */
  async cloneMany(
    names: string[],
    options: {
      fromSnapshot?: string;
      quiesce?: boolean;
      keepPartial?: boolean;
      limits?: Record<string, unknown>;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/clone`,
      {
        names,
        ...(options.fromSnapshot === undefined ? {} : { from_snapshot: options.fromSnapshot }),
        ...(options.quiesce === undefined ? {} : { quiesce: options.quiesce }),
        ...(options.keepPartial === undefined ? {} : { keep_partial: options.keepPartial }),
        ...(options.limits === undefined ? {} : { limits: options.limits }),
      },
      newIdempotencyKey(),
    );
  }

  /** Aggregate network decision counts. */
  async networkSummary(top?: number): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/network/summary${query({ top })}`,
    );
  }

  /** Decision log entries with filters. */
  async networkLog(
    options: {
      verdict?: "allow" | "deny" | "would_deny";
      name?: string;
      since?: string;
      sinceSeq?: number;
      limit?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/network/log${query({ verdict: options.verdict, name: options.name, since: options.since, since_seq: options.sinceSeq, limit: options.limit })}`,
    );
  }

  /** Resolve once `condition` holds or the timeout passes. */
  async wait(condition = "running", timeoutMs = 30_000): Promise<unknown> {
    return this.transport.request(
      "GET",
      `${this.base}/wait${query({ condition, timeout_ms: timeoutMs })}`,
    );
  }

  /** Stream one file's bytes with optional follow. */
  streamFile(
    path: string,
    options: { follow?: boolean; offset?: number; signal?: AbortSignal } = {},
  ): Promise<FrameStream> {
    const suffix = query({
      path,
      follow: options.follow ?? false,
      offset: options.offset ?? 0,
    });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${workspaceStreamPath(this.sandboxName, this.name)}/files/stream${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  /** Stream workspace log lines. */
  streamLogs(
    options: { follow?: boolean; tail?: number; signal?: AbortSignal } = {},
  ): Promise<FrameStream> {
    const suffix = query({ follow: options.follow ?? false, tail: options.tail });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${workspaceStreamPath(this.sandboxName, this.name)}/logs/stream${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  /** Stream stat samples on an interval. */
  streamStats(
    options: { intervalMs?: number; signal?: AbortSignal } = {},
  ): Promise<FrameStream> {
    const suffix = query({ interval_ms: options.intervalMs ?? 1000 });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${workspaceStreamPath(this.sandboxName, this.name)}/stats/stream${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  /** Run a command with streaming output, stdin, and cancel. */
  execStream(argv: string[], options: ExecStreamOptions = {}): Promise<ExecStream> {
    return openExecStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      sandbox: this.sandboxName,
      workspace: this.name,
      argv,
      cwd: options.cwd ?? "/home",
      pty: options.pty ?? false,
      rows: options.rows ?? 24,
      cols: options.cols ?? 80,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      ...(options.env === undefined ? {} : { env: options.env }),
      ...(options.secrets === undefined ? {} : { secrets: options.secrets }),
    });
  }

  /** Run a command buffered and return the scrubbed result. */
  async exec(argv: string[], options: ExecOptions = {}): Promise<ExecResult> {
    const body: Record<string, unknown> = { argv };
    if (options.cwd !== undefined) body["cwd"] = options.cwd;
    if (options.env !== undefined) body["env"] = options.env;
    if (options.timeoutMs !== undefined) body["timeout_ms"] = options.timeoutMs;
    if (options.maxOutputBytes !== undefined) body["max_output_bytes"] = options.maxOutputBytes;
    if (options.strictCwd !== undefined) body["strict_cwd"] = options.strictCwd;
    if (options.scrub !== undefined) body["scrub"] = options.scrub;
    if (options.background !== undefined) body["background"] = options.background;
    if (options.keepRunning !== undefined) body["keep_running"] = options.keepRunning;
    if (options.ttlSecs !== undefined) body["ttl_secs"] = options.ttlSecs;
    if (options.stdin !== undefined) {
      body["stdin_base64"] = Buffer.from(options.stdin).toString("base64");
    }
    if (options.secrets !== undefined) {
      body["secrets"] = Object.entries(options.secrets).map(([name, source]) => ({
        name,
        source,
      }));
    }
    const data = await this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/exec`,
      body,
      options.idempotencyKey ?? newIdempotencyKey(),
      options.signal,
    );
    return decodeExec(data);
  }

  /** List processes, optionally detached-only or as a tree. */
  async processes(filters: { detached?: boolean; tree?: boolean } = {}): Promise<Record<string, unknown>[]> {
    return this.transport.request<Record<string, unknown>[]>(
      "GET",
      `${this.base}/processes${query({ detached: filters.detached, tree: filters.tree })}`,
    );
  }

  /** Read one process by pid. */
  async process(pid: number): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/processes/${pid}`,
    );
  }

  /** Deliver a whitelisted signal to one process. */
  async signalProcess(pid: number, signal: string): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/processes/${pid}/signal`,
      { signal },
      newIdempotencyKey(),
    );
  }

  /** Kill one process. */
  async killProcess(pid: number): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/processes/${pid}/kill`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Kill every workspace process after a grace window. */
  async killAllProcesses(graceMs = 3000): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/processes/kill-all`,
      { grace_ms: graceMs },
      newIdempotencyKey(),
    );
  }

  /** List durable jobs. */
  async jobs(): Promise<Record<string, unknown>[]> {
    return this.transport.request<Record<string, unknown>[]>(
      "GET",
      `${this.base}/jobs`,
    );
  }

  /**
   * Adopt one job by id from the workspace's job list (reconnect after a
   * dropped connection: the daemon keeps the durable job records).
   */
  async job(jobId: string): Promise<Record<string, unknown> | undefined> {
    const jobs = await this.jobs();
    return jobs.find((job) => job["id"] === jobId);
  }

  /** Poll a job until it reaches a terminal status or the deadline passes. */
  async waitForJob(
    jobId: string,
    options: { timeoutMs?: number; pollMs?: number; signal?: AbortSignal } = {},
  ): Promise<Record<string, unknown>> {
    const deadline = Date.now() + (options.timeoutMs ?? 30_000);
    for (;;) {
      const job = await this.job(jobId);
      if (job === undefined) {
        throw new Error(`job ${jobId} not found`);
      }
      const status = String(job["status"] ?? "");
      if (status !== "running") return job;
      if (Date.now() >= deadline) return job;
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, options.pollMs ?? 250);
        options.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(options.signal?.reason ?? new Error("waitForJob aborted"));
          },
          { once: true },
        );
      });
    }
  }

  /** Cancel one job. */
  async cancelJob(jobId: string): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/jobs/${segment(jobId)}/cancel`,
      undefined,
      newIdempotencyKey(),
    );
  }

  private async action(action: string, body: Record<string, unknown> = {}): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/${action}`,
      body,
      newIdempotencyKey(),
    );
  }
}
