import { EnclaveError } from "@enclave/sdk";
import type {
  DaemonInfo,
  EnsureResult,
  ExecOptions,
  ExecResult,
  SandboxInfo,
  SandboxSpec,
  WorkspaceInfo,
  WorkspaceSpec,
} from "@enclave/sdk";

export type ScriptedExec = Partial<Omit<ExecResult, "stdout" | "stderr">> & {
  stdout?: string | Buffer;
  stderr?: string | Buffer;
};

interface FakeState {
  sandboxes: Map<string, { info: SandboxInfo; workspaces: Map<string, WorkspaceInfo> }>;
  scripts: Map<string, ExecResult>;
  failures: Map<string, unknown>;
}

function scriptKey(argv: string[]): string {
  return argv.join("\0");
}

function toBuffer(value: string | Buffer | undefined): Buffer {
  if (value === undefined) return Buffer.alloc(0);
  return typeof value === "string" ? Buffer.from(value) : value;
}

function toExecResult(argv: string[], script: ScriptedExec, options: ExecOptions): ExecResult {
  return {
    exitCode: script.exitCode ?? 0,
    signal: script.signal ?? null,
    stdout: toBuffer(script.stdout),
    stderr: toBuffer(script.stderr),
    truncated: script.truncated ?? false,
    durationMs: script.durationMs ?? 0,
    effectiveCwd: script.effectiveCwd ?? options.cwd ?? "/home",
    ...(script.jobId === undefined ? {} : { jobId: script.jobId }),
  };
}

function takeFailure(state: FakeState, method: string): unknown {
  if (!state.failures.has(method)) return undefined;
  const error = state.failures.get(method);
  state.failures.delete(method);
  return error;
}

export class FakeWorkspace {
  constructor(
    private readonly state: FakeState,
    readonly sandboxName: string,
    readonly name: string,
  ) {}

  #lookup(): { info: WorkspaceInfo } {
    const sandbox = this.state.sandboxes.get(this.sandboxName);
    const info = sandbox?.workspaces.get(this.name);
    if (!info) {
      throw new EnclaveError(
        {
          code: "WORKSPACE_NOT_FOUND",
          message: `workspace ${this.sandboxName}/${this.name} not found`,
          retryable: false,
        },
        "fake",
      );
    }
    return { info };
  }

  async get(): Promise<WorkspaceInfo> {
    return { ...this.#lookup().info };
  }

  async status(): Promise<Record<string, unknown>> {
    const { info } = this.#lookup();
    return { name: info.name, status: info.status };
  }

  async stats(): Promise<Record<string, unknown>> {
    this.#lookup();
    return { cpu_ms: 0, memory_bytes: 0 };
  }

  async logs(): Promise<Record<string, unknown>> {
    this.#lookup();
    return { entries: [] };
  }

  async ensure(spec: WorkspaceSpec = {}): Promise<EnsureResult<WorkspaceInfo>> {
    let sandbox = this.state.sandboxes.get(this.sandboxName);
    if (!sandbox) {
      sandbox = {
        info: { id: this.sandboxName, name: this.sandboxName, status: "running", suite: "fake" },
        workspaces: new Map(),
      };
      this.state.sandboxes.set(this.sandboxName, sandbox);
    }
    const existing = sandbox.workspaces.get(this.name);
    if (existing) {
      return { value: { ...existing }, changed: false, changes: [] };
    }
    const info: WorkspaceInfo = {
      id: `${this.sandboxName}-${this.name}`,
      sandbox_id: sandbox.info.id,
      name: this.name,
      status: "running",
      limits: {},
      published_ports: [],
    };
    void spec;
    sandbox.workspaces.set(this.name, info);
    return {
      value: { ...info },
      changed: true,
      changes: [{ field: "workspace", from: undefined, to: info.name, applied: "create" }],
    };
  }

  async delete(): Promise<unknown> {
    const sandbox = this.state.sandboxes.get(this.sandboxName);
    const changed = sandbox?.workspaces.delete(this.name) ?? false;
    return { changed };
  }

  async exec(argv: string[], options: ExecOptions = {}): Promise<ExecResult> {
    this.#lookup();
    const failure = takeFailure(this.state, "exec");
    if (failure !== undefined) throw failure;
    const scripted = this.state.scripts.get(scriptKey(argv));
    if (scripted) return { ...scripted };
    return toExecResult(argv, {}, options);
  }

  async processes(): Promise<Record<string, unknown>[]> {
    this.#lookup();
    return [];
  }
}

export class FakeSandbox {
  constructor(
    private readonly state: FakeState,
    readonly name: string,
  ) {}

  #lookup(): { info: SandboxInfo; workspaces: Map<string, WorkspaceInfo> } {
    const sandbox = this.state.sandboxes.get(this.name);
    if (!sandbox) {
      throw new EnclaveError(
        {
          code: "SANDBOX_NOT_FOUND",
          message: `sandbox ${this.name} not found`,
          retryable: false,
        },
        "fake",
      );
    }
    return sandbox;
  }

  async get(): Promise<SandboxInfo> {
    return { ...this.#lookup().info };
  }

  async ensure(spec: SandboxSpec = {}): Promise<EnsureResult<SandboxInfo>> {
    void spec;
    const existing = this.state.sandboxes.get(this.name);
    if (existing) {
      return { value: { ...existing.info }, changed: false, changes: [] };
    }
    const info: SandboxInfo = {
      id: this.name,
      name: this.name,
      status: "running",
      suite: "fake",
    };
    this.state.sandboxes.set(this.name, { info, workspaces: new Map() });
    return {
      value: { ...info },
      changed: true,
      changes: [{ field: "sandbox", from: undefined, to: info.name, applied: "create" }],
    };
  }

  async delete(): Promise<unknown> {
    const changed = this.state.sandboxes.delete(this.name);
    return { changed };
  }

  workspace(name: string): FakeWorkspace {
    return new FakeWorkspace(this.state, this.name, name);
  }
}

export class FakeEnclave {
  readonly capabilities: Record<string, boolean | string | null>;
  private readonly state: FakeState = {
    sandboxes: new Map(),
    scripts: new Map(),
    failures: new Map(),
  };

  constructor(capabilities: Record<string, boolean | string | null> = {}) {
    this.capabilities = { network_policy: true, snapshots: true, ...capabilities };
  }

  async info(): Promise<DaemonInfo> {
    return {
      daemon_version: "fake",
      protocol: { min: 1, max: 1 },
      capabilities: { ...this.capabilities },
      host: { kernel: "fake", distro_agnostic: true },
      uptime_secs: 0,
    };
  }

  sandbox(name: string): FakeSandbox {
    return new FakeSandbox(this.state, name);
  }

  scriptExec(argv: string[], result: ScriptedExec): void {
    this.state.scripts.set(scriptKey(argv), toExecResult(argv, result, {}));
  }

  failNext(method: string, error: unknown): void {
    this.state.failures.set(method, error);
  }
}
