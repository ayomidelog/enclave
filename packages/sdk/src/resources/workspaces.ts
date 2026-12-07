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
  WorkspaceSpec,
  WorkspaceStatusReport,
} from "../types.js";
import { decodeExec, errorFromResponse, lifecycleBody, limitsBody, WorkspaceEnsureData } from "./common.js";
import { FilesResource } from "./files.js";
import { PortsResource } from "./ports.js";
import { SnapshotsResource } from "./snapshots.js";

export class WorkspacesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
  ) {}

  async list(): Promise<WorkspaceListItem[]> {
    return this.transport.request<WorkspaceListItem[]>(
      "GET",
      `/v1/sandboxes/${segment(this.sandboxName)}/workspaces`,
    );
  }

  workspace(name: string): WorkspaceResource {
    return new WorkspaceResource(this.transport, this.sandboxName, name);
  }

  ensure(
    name: string,
    spec: WorkspaceSpec = {},
  ): Promise<EnsureResult<WorkspaceStatusReport>> {
    return this.workspace(name).ensure(spec);
  }
}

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

  async get(): Promise<WorkspaceStatusReport> {
    return this.transport.request<WorkspaceStatusReport>("GET", this.base);
  }

  async status(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", `${this.base}/status`);
  }

  async stats(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", `${this.base}/stats`);
  }

  async logs(options: { tail?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/logs`,
      options.tail === undefined ? {} : { tail: options.tail },
    );
  }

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

  async start(): Promise<unknown> {
    return this.action("start");
  }

  async stop(): Promise<unknown> {
    return this.action("stop");
  }

  async resize(limits: Limits, allowRestart = false): Promise<unknown> {
    return this.action("resize", { ...limitsBody(limits), allow_restart: allowRestart });
  }

  async keep(lifecycle: Lifecycle): Promise<unknown> {
    return this.action("keep", lifecycleBody(lifecycle));
  }

  async network(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/network`,
    );
  }

  async setNetwork(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `${this.base}/network`,
      { network: policy },
      newIdempotencyKey(),
    );
  }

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

  async addNetworkRule(rule: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/rules`,
      { rule },
      newIdempotencyKey(),
    );
  }

  async removeNetworkRule(ruleId: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `${this.base}/network/rules/${segment(ruleId)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async setNetworkMode(mode: "enforce" | "monitor" | "learn"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/mode`,
      { mode },
      newIdempotencyKey(),
    );
  }

  async validateNetwork(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/validate`,
      { policy },
      newIdempotencyKey(),
    );
  }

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

  async saveNetworkProfile(name: string, policy?: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `${this.base}/network/profile/${segment(name)}`,
      policy === undefined ? {} : { policy },
      newIdempotencyKey(),
    );
  }

  async useNetworkProfile(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/network/profile/${segment(name)}/use`,
      {},
      newIdempotencyKey(),
    );
  }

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

  async networkSummary(top?: number): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/network/summary${query({ top })}`,
    );
  }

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

  async wait(condition = "running", timeoutMs = 30_000): Promise<unknown> {
    return this.transport.request(
      "GET",
      `${this.base}/wait${query({ condition, timeout_ms: timeoutMs })}`,
    );
  }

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
    });
  }

  async exec(argv: string[], options: ExecOptions = {}): Promise<ExecResult> {
    const body: Record<string, unknown> = { argv };
    if (options.cwd !== undefined) body["cwd"] = options.cwd;
    if (options.env !== undefined) body["env"] = options.env;
    if (options.timeoutMs !== undefined) body["timeout_ms"] = options.timeoutMs;
    if (options.maxOutputBytes !== undefined) body["max_output_bytes"] = options.maxOutputBytes;
    if (options.strictCwd !== undefined) body["strict_cwd"] = options.strictCwd;
    if (options.scrub !== undefined) body["scrub"] = options.scrub;
    const data = await this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/exec`,
      body,
      options.idempotencyKey ?? newIdempotencyKey(),
      options.signal,
    );
    return decodeExec(data);
  }

  async processes(filters: { detached?: boolean; tree?: boolean } = {}): Promise<Record<string, unknown>[]> {
    return this.transport.request<Record<string, unknown>[]>(
      "GET",
      `${this.base}/processes${query({ detached: filters.detached, tree: filters.tree })}`,
    );
  }

  async process(pid: number): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `${this.base}/processes/${pid}`,
    );
  }

  async signalProcess(pid: number, signal: string): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/processes/${pid}/signal`,
      { signal },
      newIdempotencyKey(),
    );
  }

  async killProcess(pid: number): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/processes/${pid}/kill`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async killAllProcesses(graceMs = 3000): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `${this.base}/processes/kill-all`,
      { grace_ms: graceMs },
      newIdempotencyKey(),
    );
  }

  async jobs(): Promise<Record<string, unknown>[]> {
    return this.transport.request<Record<string, unknown>[]>(
      "GET",
      `${this.base}/jobs`,
    );
  }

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
