import { EnclaveConnectionError, EnclaveError } from "./errors.js";
import type { RemoteOptions } from "./remote.js";
import { openExecStream } from "./exec-stream.js";
import { openFrameStream, workspaceStreamPath } from "./frame-stream.js";
import type { FrameStream } from "./frame-stream.js";
import type { ExecStream, ExecStreamOptions } from "./exec-stream.js";
import { newIdempotencyKey, query, segment, Transport } from "./transport.js";
import type {
  Change,
  EnsureResult,
  Event,
  EventFilter,
  ExecOptions,
  ExecResult,
  FileEntry,
  Limits,
  Lifecycle,
  Lease,
  LeaseSpec,
  Operation,
  PreflightCheck,
  Template,
  TemplateBuildSpec,
  TemplateBuildFileSpec,
  TemplateExportSpec,
  TemplateFetchSpec,
  TemplateImportSpec,
  TemplateInstantiateSpec,
  SandboxListItem,
  SandboxSpec,
  SandboxStatusReport,
  WorkspaceListItem,
  WorkspaceSpec,
  WorkspaceStatusReport,
} from "./types.js";

interface SandboxEnsureData {
  sandbox: SandboxStatusReport;
  changed: boolean;
  changes: Change[];
}

interface WorkspaceEnsureData {
  workspace: WorkspaceStatusReport;
  changed: boolean;
  changes: Change[];
}

function limitsBody(limits: Limits | undefined): Record<string, number | null> {
  const body: Record<string, number | null> = {};
  if (limits?.memoryMb !== undefined) body["memory_mb"] = limits.memoryMb;
  if (limits?.diskMb !== undefined) body["disk_mb"] = limits.diskMb;
  if (limits?.cpuPercent !== undefined) body["cpu_percent"] = limits.cpuPercent;
  if (limits?.cpuSeconds !== undefined) body["cpu_seconds"] = limits.cpuSeconds;
  if (limits?.maxProcs !== undefined) body["max_procs"] = limits.maxProcs;
  if (limits?.maxOpenFiles !== undefined) body["max_open_files"] = limits.maxOpenFiles;
  return body;
}

function lifecycleBody(lifecycle: Lifecycle | undefined): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (lifecycle?.idleStopAfterSecs !== undefined) {
    body["idle_stop_after_secs"] = lifecycle.idleStopAfterSecs;
  }
  if (lifecycle?.destroyAfterSecs !== undefined) {
    body["destroy_after_secs"] = lifecycle.destroyAfterSecs;
  }
  if (lifecycle?.keepRunning !== undefined) body["keep_running"] = lifecycle.keepRunning;
  if (lifecycle?.clearTmpOnRestart !== undefined) {
    body["clear_tmp_on_restart"] = lifecycle.clearTmpOnRestart;
  }
  return body;
}

export class SandboxesResource {
  constructor(private readonly transport: Transport) {}

  async list(): Promise<SandboxListItem[]> {
    return this.transport.request<SandboxListItem[]>("GET", "/v1/sandboxes");
  }

  sandbox(name: string): SandboxResource {
    return new SandboxResource(this.transport, name);
  }

  async ensure(
    name: string,
    spec: SandboxSpec = {},
  ): Promise<EnsureResult<SandboxStatusReport>> {
    return this.sandbox(name).ensure(spec);
  }
}

export class SandboxResource {
  constructor(
    private readonly transport: Transport,
    readonly name: string,
  ) {}

  async get(): Promise<SandboxStatusReport> {
    return this.transport.request<SandboxStatusReport>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}`,
    );
  }

  async ensure(spec: SandboxSpec = {}): Promise<EnsureResult<SandboxStatusReport>> {
    const body: Record<string, unknown> = {
      ...limitsBody(spec.limits),
      start: spec.start ?? true,
    };
    if (spec.suite !== undefined) body["suite"] = spec.suite;
    if (spec.mirror !== undefined) body["mirror"] = spec.mirror;
    if (spec.bootstrapMethod !== undefined) body["bootstrap_method"] = spec.bootstrapMethod;
    if (spec.image !== undefined) body["image"] = spec.image;
    if (spec.maxRunningWorkspaces !== undefined) {
      body["max_running_workspaces"] = spec.maxRunningWorkspaces;
    }
    const data = await this.transport.request<SandboxEnsureData>(
      "PUT",
      `/v1/sandboxes/${segment(this.name)}`,
      body,
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
    return { value: data.sandbox, changed: data.changed, changes: data.changes };
  }

  async delete(options: { waitForLeasesMs?: number } = {}): Promise<{ changed: boolean }> {
    const body =
      options.waitForLeasesMs === undefined
        ? undefined
        : { wait_for_leases_ms: options.waitForLeasesMs };
    const data = await this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/sandboxes/${segment(this.name)}`,
      body,
      newIdempotencyKey(),
    );
    return { changed: Boolean(data["changed"] ?? true) };
  }

  async start(): Promise<unknown> {
    return this.action("start");
  }

  async stop(): Promise<unknown> {
    return this.action("stop");
  }

  async pause(): Promise<unknown> {
    return this.action("pause");
  }

  async resume(): Promise<unknown> {
    return this.action("resume");
  }

  async resize(limits: Limits): Promise<unknown> {
    return this.action("resize", limitsBody(limits));
  }

  workspace(name: string): WorkspaceResource {
    return new WorkspaceResource(this.transport, this.name, name);
  }

  workspaces(): WorkspacesResource {
    return new WorkspacesResource(this.transport, this, this.name);
  }

  private async action(action: string, body: Record<string, unknown> = {}): Promise<unknown> {
    return this.transport.request(
      "POST",
      `/v1/sandboxes/${segment(this.name)}/${action}`,
      body,
      newIdempotencyKey(),
    );
  }
}

export class WorkspacesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandbox: SandboxResource,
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

export class FilesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}`;
  }

  async read(path: string): Promise<Buffer> {
    const response = await this.transport.raw(
      "GET",
      `${this.base}/files${query({ path })}`,
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    return response.body;
  }

  async write(path: string, bytes: Uint8Array, overwrite = true): Promise<unknown> {
    const response = await this.transport.raw(
      "PUT",
      `${this.base}/files${query({ path, overwrite })}`,
      Buffer.from(bytes),
      newIdempotencyKey(),
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    const envelope = JSON.parse(response.body.toString("utf8"));
    return envelope.data;
  }

  async list(path: string, recursive = false): Promise<FileEntry[]> {
    return this.transport.request<FileEntry[]>(
      "GET",
      `${this.base}/ls${query({ path, recursive })}`,
    );
  }
}

export class PortsResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}/ports`;
  }

  async list(): Promise<unknown[]> {
    return this.transport.request<unknown[]>("GET", this.base);
  }

  async publish(spec: string): Promise<unknown> {
    return this.transport.request("POST", this.base, { spec }, newIdempotencyKey());
  }

  async unpublish(binding: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      this.base,
      { binding },
      newIdempotencyKey(),
    );
  }
}

export class SnapshotsResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}/snapshots`;
  }

  async list(): Promise<unknown[]> {
    return this.transport.request<unknown[]>("GET", this.base);
  }

  async create(name?: string): Promise<unknown> {
    return this.transport.request("POST", this.base, { name }, newIdempotencyKey());
  }

  async restore(name: string): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/${segment(name)}/restore`,
      { snapshot: name },
      newIdempotencyKey(),
    );
  }

  async delete(name: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      `${this.base}/${segment(name)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async verify(name: string): Promise<unknown> {
    return this.transport.request(
      "GET",
      `${this.base}/${segment(name)}/verify`,
    );
  }

  async diff(a: string, b: string): Promise<unknown> {
    return this.transport.request("GET", `${this.base}/diff${query({ a, b })}`);
  }

  downloadArchive(
    name: string,
    options: { offset?: number; signal?: AbortSignal } = {},
  ): Promise<FrameStream> {
    const suffix = query({ offset: options.offset ?? 0 });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${this.base}/${segment(name)}/archive${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  async uploadChunk(options: {
    session: string;
    offset: number;
    finalChunk: boolean;
    data: Uint8Array;
    name?: string;
    replace?: boolean;
  }): Promise<unknown> {
    const path =
      `${this.base}/import-stream` +
      query({
        session: options.session,
        offset: options.offset,
        final: options.finalChunk,
        replace: options.replace ?? false,
        name: options.name,
      });
    return this.transport.postBytes(path, options.data);
  }
}

export class OperationsResource {
  constructor(private readonly transport: Transport) {}

  async list(filters: { limit?: number; kind?: string; state?: string; target?: string } = {}): Promise<Operation[]> {
    return this.transport.request<Operation[]>(
      "GET",
      `/v1/operations${query(filters)}`,
    );
  }

  async get(id: string): Promise<Operation> {
    return this.transport.request<Operation>(
      "GET",
      `/v1/operations/${segment(id)}`,
    );
  }

  async wait(id: string, timeoutMs = 30_000): Promise<Operation> {
    return this.transport.request<Operation>(
      "GET",
      `/v1/operations/${segment(id)}/wait${query({ timeout_ms: timeoutMs })}`,
    );
  }

  async cancel(id: string): Promise<Operation> {
    return this.transport.request<Operation>(
      "POST",
      `/v1/operations/${segment(id)}/cancel`,
      undefined,
      newIdempotencyKey(),
    );
  }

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

export class NetworkResource {
  constructor(private readonly transport: Transport) {}

  async listCatalog(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/lists");
  }

  async listShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/lists/${segment(name)}`,
    );
  }

  async listCreate(spec: {
    name: string;
    format?: string;
    text: string;
    strict?: boolean;
    feed?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/lists",
      {
        name: spec.name,
        ...(spec.format === undefined ? {} : { format: spec.format }),
        text: spec.text,
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
        ...(spec.feed === undefined ? {} : { feed: spec.feed }),
      },
      newIdempotencyKey(),
    );
  }

  async listUpdate(
    name: string,
    spec: { format?: string; text: string; strict?: boolean },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/versions`,
      {
        ...(spec.format === undefined ? {} : { format: spec.format }),
        text: spec.text,
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
      },
      newIdempotencyKey(),
    );
  }

  async listEntries(
    name: string,
    spec: { add?: string[]; remove?: string[]; strict?: boolean },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/entries`,
      {
        ...(spec.add === undefined ? {} : { add: spec.add }),
        ...(spec.remove === undefined ? {} : { remove: spec.remove }),
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
      },
      newIdempotencyKey(),
    );
  }

  async listChannel(name: string, spec: { channel: string; version: string }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/channels`,
      { channel: spec.channel, version: spec.version },
      newIdempotencyKey(),
    );
  }

  async listRefresh(name?: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/lists/refresh",
      name === undefined ? {} : { name },
      newIdempotencyKey(),
    );
  }

  async listDelete(name: string, version?: string): Promise<Record<string, unknown>> {
    const path =
      version === undefined
        ? `/v1/network/lists/${segment(name)}`
        : `/v1/network/lists/${segment(name)}/versions/${segment(version)}`;
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      path,
      undefined,
      newIdempotencyKey(),
    );
  }

  async learnShow(spec: {
    workspace: string;
    sandbox?: string;
    top?: number;
    limit?: number;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/learn${query({ workspace: spec.workspace, sandbox: spec.sandbox, top: spec.top, limit: spec.limit })}`,
    );
  }

  async learnGenerate(spec: {
    workspace: string;
    sandbox?: string;
    verdict?: string;
    minHits?: number;
    top?: number;
    limit?: number;
    granularity?: "host" | "registrable-domain" | "url-prefix";
    merge?: number;
    exclude?: string[];
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/learn/generate${query({ workspace: spec.workspace, sandbox: spec.sandbox, verdict: spec.verdict, min_hits: spec.minHits, top: spec.top, limit: spec.limit, granularity: spec.granularity, merge: spec.merge, exclude: spec.exclude === undefined ? undefined : spec.exclude.join(",") })}`,
    );
  }

  async profileCatalog(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/profiles");
  }

  async profileShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/profiles/${segment(name)}`,
    );
  }

  async profileSet(
    name: string,
    spec: { description?: string; lists: Record<string, unknown>[] },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/network/profiles/${segment(name)}`,
      {
        ...(spec.description === undefined ? {} : { description: spec.description }),
        lists: spec.lists,
      },
      newIdempotencyKey(),
    );
  }

  async profileDelete(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/network/profiles/${segment(name)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async caShow(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/ca${query({ project })}`,
    );
  }

  async stats(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/stats");
  }

  async systemLayerShow(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      "/v1/network/layers/system",
    );
  }

  async systemLayerSet(
    layer: Record<string, unknown>,
    options: { reason?: string; approvedBy?: number } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      "/v1/network/layers/system",
      {
        layer,
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  async systemLayerClear(options: { reason?: string; approvedBy?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      "/v1/network/layers/system",
      {
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  async validate(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/validate",
      { policy },
      newIdempotencyKey(),
    );
  }

  async explain(spec: {
    policy: Record<string, unknown>;
    target: string;
    method?: string;
    port?: number;
    ip?: string;
    tier?: string;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/explain",
      {
        policy: spec.policy,
        target: spec.target,
        ...(spec.method === undefined ? {} : { method: spec.method }),
        ...(spec.port === undefined ? {} : { port: spec.port }),
        ...(spec.ip === undefined ? {} : { ip: spec.ip }),
        ...(spec.tier === undefined ? {} : { tier: spec.tier }),
      },
      newIdempotencyKey(),
    );
  }

  async log(
    options: {
      sandbox?: string;
      workspace?: string;
      verdict?: "allow" | "deny" | "would_deny";
      name?: string;
      since?: string;
      sinceSeq?: number;
      limit?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/log${query({ sandbox: options.sandbox, workspace: options.workspace, verdict: options.verdict, name: options.name, since: options.since, since_seq: options.sinceSeq, limit: options.limit })}`,
    );
  }

  async summary(options: { sandbox?: string; workspace?: string; top?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/summary${query({ sandbox: options.sandbox, workspace: options.workspace, top: options.top })}`,
    );
  }

  async report(options: {
    sandbox?: string;
    workspace?: string;
    since?: string;
    top?: number;
  } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/report${query({ sandbox: options.sandbox, workspace: options.workspace, since: options.since, top: options.top })}`,
    );
  }

  async listDiff(name: string, from = "stable", to = "stable"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/lists/${segment(name)}/diff${query({ from, to })}`,
    );
  }

  async listRollback(name: string, version: string, channel?: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/rollback`,
      {
        version,
        ...(channel === undefined ? {} : { channel }),
      },
      newIdempotencyKey(),
    );
  }

  async presets(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/presets");
  }

  async presetShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/presets/${segment(name)}`,
    );
  }

  async block(target: string, options: { reason?: string; approvedBy?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/block",
      {
        target,
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  async feeds(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/feeds");
  }

  async feedSet(list: string, feed: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/feeds",
      { list, feed },
      newIdempotencyKey(),
    );
  }

  async caInit(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca",
      { project },
      newIdempotencyKey(),
    );
  }

  async caRotate(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/rotate",
      { project },
      newIdempotencyKey(),
    );
  }

  async caStatus(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/ca/status${query({ project })}`,
    );
  }

  async caAttach(sandbox: string, workspace: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/attach",
      { sandbox, workspace },
      newIdempotencyKey(),
    );
  }

  async caDetach(sandbox: string, workspace: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/detach",
      { sandbox, workspace },
      newIdempotencyKey(),
    );
  }

  async ceilingGet(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/projects/${segment(project)}/ceiling`,
    );
  }

  async ceilingSet(
    project: string,
    ceiling: {
      denied_presets?: string[];
      deny_default_allow?: boolean;
      allow_domains?: string[];
      allow_cidrs?: string[];
    },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/projects/${segment(project)}/ceiling`,
      ceiling,
      newIdempotencyKey(),
    );
  }

  async projectLayerShow(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/layers/project${query({ project })}`,
    );
  }

  async projectLayerSet(project: string, layer: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/network/layers/project${query({ project })}`,
      { layer },
      newIdempotencyKey(),
    );
  }

  async projectLayerClear(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/network/layers/project${query({ project })}`,
      undefined,
      newIdempotencyKey(),
    );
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

export class TemplatesResource {
  constructor(private readonly transport: Transport) {}

  async list(scope?: string): Promise<Template[]> {
    return this.transport.request<Template[]>(
      "GET",
      `/v1/templates${query({ scope })}`,
    );
  }

  async get(name: string, version: string, scope?: string): Promise<Template> {
    return this.transport.request<Template>(
      "GET",
      `/v1/templates/${segment(name)}/${segment(version)}${query({ scope })}`,
    );
  }

  async build(spec: TemplateBuildSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates",
      {
        sandbox: spec.sandbox,
        workspace: spec.workspace,
        name: spec.name,
        version: spec.version ?? "1",
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async buildFile(spec: TemplateBuildFileSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/build",
      {
        sandbox: spec.sandbox,
        template: spec.template,
        ...(spec.params === undefined ? {} : { params: spec.params }),
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async instantiate(
    name: string,
    version: string,
    spec: TemplateInstantiateSpec,
  ): Promise<Record<string, unknown>> {
    return this.transport.request(
      "POST",
      `/v1/templates/${segment(name)}/${segment(version)}/instantiate`,
      {
        sandbox: spec.sandbox,
        workspace: spec.workspace,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async remove(name: string, version: string, scope?: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      `/v1/templates/${segment(name)}/${segment(version)}${query({ scope })}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async exportTemplate(
    name: string,
    version: string,
    spec: TemplateExportSpec,
  ): Promise<Record<string, unknown>> {
    return this.transport.request(
      "POST",
      `/v1/templates/${segment(name)}/${segment(version)}/export`,
      {
        output: spec.output,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async importTemplate(spec: TemplateImportSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/import",
      {
        archive: spec.archive,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async fetch(spec: TemplateFetchSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/fetch",
      {
        ...(spec.url === undefined ? {} : { url: spec.url }),
        ...(spec.git === undefined ? {} : { git: spec.git }),
        ...(spec.rev === undefined ? {} : { rev: spec.rev }),
        ...(spec.path === undefined ? {} : { path: spec.path }),
        ...(spec.digest === undefined ? {} : { digest: spec.digest }),
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }
}

export interface ConnectOptions {
  socketPath?: string;
  clientName?: string;
  timeoutMs?: number;
  project?: string;
  remote?: RemoteOptions;
}

export function defaultSocketPath(): string {
  return (
    process.env["ENCLAVE_SOCKET"] ??
    (process.env["XDG_RUNTIME_DIR"]
      ? `${process.env["XDG_RUNTIME_DIR"]}/enclave/manager.sock`
      : "/run/enclave/manager.sock")
  );
}

export class Enclave {
  static async connect(options: ConnectOptions = {}): Promise<Enclave> {
    if (options.socketPath !== undefined && options.remote !== undefined) {
      throw new Error("connect takes either socketPath or remote, not both");
    }
    const transport = new Transport({
      socketPath: options.socketPath ?? defaultSocketPath(),
      ...(options.clientName !== undefined ? { clientName: options.clientName } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.project !== undefined ? { project: options.project } : {}),
      ...(options.remote === undefined
        ? {}
        : {
            tls: {
              address: options.remote.address,
              ca: options.remote.ca,
              ...(options.remote.cert === undefined ? {} : { cert: options.remote.cert }),
              ...(options.remote.key === undefined ? {} : { key: options.remote.key }),
              ...(options.remote.serverName === undefined
                ? {}
                : { serverName: options.remote.serverName }),
            },
            ...(options.remote.token === undefined ? {} : { token: options.remote.token }),
          }),
    });
    const enclave = new Enclave(transport);
    await enclave.info();
    return enclave;
  }

  readonly sandboxes: SandboxesResource;
  readonly operations: OperationsResource;
  readonly leases: LeasesResource;
  readonly templates: TemplatesResource;
  readonly network: NetworkResource;
  readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
    this.sandboxes = new SandboxesResource(transport);
    this.operations = new OperationsResource(transport);
    this.leases = new LeasesResource(transport);
    this.templates = new TemplatesResource(transport);
    this.network = new NetworkResource(transport);
  }

  sandbox(name: string): SandboxResource {
    return this.sandboxes.sandbox(name);
  }

  async info(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/daemon");
  }

  async waitReady(timeoutMs = 30_000): Promise<void> {
    const started = Date.now();
    for (;;) {
      try {
        await this.transport.request("GET", "/v1/daemon/wait-ready?timeout_ms=1000");
        return;
      } catch (error) {
        if (error instanceof EnclaveError && error.code === "DAEMON_DRAINING") throw error;
        if (!(error instanceof EnclaveConnectionError)) throw error;
      }
      if (Date.now() - started >= timeoutMs) {
        throw new EnclaveConnectionError(
          this.transport.socketPath,
          `daemon did not become ready within ${timeoutMs} ms`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  async health(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/daemon/health");
  }

  async shutdownProject(
    options: {
      mode?: "stop" | "down" | "pause" | "keep";
      timeoutMs?: number;
      wait?: boolean;
      waitForLeasesMs?: number;
      idempotencyKey?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      mode: options.mode ?? "stop",
      timeout_ms: options.timeoutMs ?? 60_000,
      wait: options.wait ?? true,
    };
    if (options.waitForLeasesMs !== undefined) {
      body["wait_for_leases_ms"] = options.waitForLeasesMs;
    }
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/project/shutdown",
      body,
      options.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async stats(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/stats");
  }

  async preflight(): Promise<{ ok: boolean; checks: PreflightCheck[] }> {
    return this.transport.request("GET", "/v1/host/preflight");
  }

  async *events(filter: EventFilter = {}): AsyncGenerator<Event> {
    const path = `/v1/events${query({
      since: filter.since,
      sandbox: filter.sandbox,
      workspace: filter.workspace,
      type: filter.type,
    })}`;
    const response = await this.transport.stream("GET", path, filter.signal);
    if ((response.statusCode ?? 0) >= 400) {
      const chunks: Buffer[] = [];
      for await (const chunk of response) chunks.push(Buffer.from(chunk as Uint8Array));
      throw errorFromResponse(response.statusCode ?? 0, Buffer.concat(chunks));
    }
    let buffer = "";
    for await (const chunk of response) {
      buffer += chunk.toString("utf8");
      let boundary = buffer.indexOf("\n\n");
      while (boundary !== -1) {
        const block = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        const data = block
          .split("\n")
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).trimStart())
          .join("\n");
        if (data.length > 0) {
          yield JSON.parse(data) as Event;
        }
        boundary = buffer.indexOf("\n\n");
      }
    }
  }
}

function decodeExec(data: Record<string, unknown>): ExecResult {
  const stdout =
    typeof data["stdout_base64"] === "string"
      ? Buffer.from(data["stdout_base64"], "base64")
      : Buffer.from(String(data["stdout"] ?? ""));
  const stderr =
    typeof data["stderr_base64"] === "string"
      ? Buffer.from(data["stderr_base64"], "base64")
      : Buffer.from(String(data["stderr"] ?? ""));
  return {
    exitCode: Number(data["exit_code"] ?? 0),
    signal: (data["signal"] as string | null | undefined) ?? null,
    stdout,
    stderr,
    truncated: Boolean(data["truncated"] ?? false),
    durationMs: Number(data["duration_ms"] ?? 0),
    effectiveCwd: String(data["effective_cwd"] ?? "/home"),
    jobId: typeof data["job_id"] === "string" ? data["job_id"] : undefined,
  };
}

function errorFromResponse(status: number, body: Buffer): unknown {
  try {
    const envelope = JSON.parse(body.toString("utf8"));
    if (envelope.error !== undefined) {
      return new EnclaveError(envelope.error, envelope.operation_id);
    }
  } catch {
    // Fall through to the protocol error below.
  }
  return new Error(`daemon returned HTTP ${status}`);
}
