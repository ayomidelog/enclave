import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { EnclaveConnectionError, EnclaveError } from "../errors.js";
import type { RemoteOptions } from "../remote.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type {
  AggregateStats,
  Capabilities,
  DaemonHealthReport,
  DoctorRepairReport,
  DoctorReport,
  DaemonInfo,
  EnsureResult,
  Event,
  EventFilter,
  ExecResult,
  Lease,
  LeaseSpec,
  Operation,
  PreflightCheck,
  SandboxSpec,
  SandboxStatusReport,
  StartupReport,
  StatsCollection,
  WorkspaceSpec,
  WorkspaceStatusReport,
} from "../types.js";
import { errorFromResponse } from "./common.js";
import { readConnectionFile } from "../connection-file.js";
import { RootfsResource } from "./rootfs.js";
import { LeasesResource } from "./leases.js";
import { NetworkResource } from "./network.js";
import { OperationsResource } from "./operations.js";
import { ProjectsResource } from "./projects.js";
import { SandboxResource, SandboxesResource, SandboxTemplatesResource } from "./sandboxes.js";
import { TemplatesResource } from "./templates.js";

export interface ConnectOptions {
  socketPath?: string;
  clientName?: string;
  timeoutMs?: number;
  project?: string;
  remote?: RemoteOptions;
}

function userSocketPath(): string {
  const xdg = process.env["XDG_RUNTIME_DIR"];
  if (xdg) {
    return `${xdg}/enclave/manager.sock`;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  return `/run/user/${uid}/enclave/manager.sock`;
}

export function defaultSocketPath(): string {
  return (
    process.env["ENCLAVE_SOCKET"] ??
    connectionFileSocket() ??
    (typeof process.getuid === "function" && process.getuid() !== 0
      ? userSocketPath()
      : "/run/enclave/manager.sock")
  );
}

export function defaultProject(): string | undefined {
  return readConnectionFile()?.project;
}

/** The `enclave.toml` socket, honouring `connection.mode` like the CLI. */
function connectionFileSocket(): string | undefined {
  const file = readConnectionFile();
  if (file === undefined) return undefined;
  const mode = file.mode?.trim();
  if (mode !== undefined && mode !== "") {
    if (mode === "system") {
      // Falls through to socket-or-default below.
    } else if (mode === "user") {
      return file.socket ?? userSocketPath();
    } else if (mode === "ephemeral") {
      throw new Error(
        "connection.mode 'ephemeral' is a daemon mode, not a connection: spawn one with SpawnedEnclave",
      );
    } else if (mode === "remote") {
      throw new Error("connection.mode 'remote' needs TLS options: pass remote instead");
    } else if (mode.startsWith("ssh://")) {
      throw new Error(
        "connection.mode is an SSH tunnel, which connect() cannot dial: open the tunnel and pass its socketPath",
      );
    } else {
      throw new Error(
        `connection.mode must be one of system, user, ephemeral, remote, or ssh://destination, got '${mode}'`,
      );
    }
  }
  return file.socket;
}

/** Entry point: connect, top-level resources, daemon reads. */
export class Enclave {
  /** Connect over a socket, TLS, or spawned ephemeral daemon. */
  static async connect(options: ConnectOptions = {}): Promise<Enclave> {
    if (options.socketPath !== undefined && options.remote !== undefined) {
      throw new Error("connect takes either socketPath or remote, not both");
    }
    const project = options.project ?? process.env["ENCLAVE_PROJECT"] ?? defaultProject();
    const transport = new Transport({
      socketPath: options.socketPath ?? defaultSocketPath(),
      ...(options.clientName !== undefined ? { clientName: options.clientName } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(project !== undefined ? { project } : {}),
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

  /**
   * Connect, spawning the daemon first when nothing answers on the socket.
   * This is the SDK equivalent of the CLI's implicit daemon start: it never
   * shells out per-request, only to launch `enclave daemon start` once when
   * the socket is dead, then waits for readiness like the CLI does.
   */
  static async ensureDaemon(
    options: ConnectOptions & {
      binary?: string;
      sudo?: boolean;
      stateDir?: string;
      pidFile?: string;
      waitSecs?: number;
    } = {},
  ): Promise<Enclave> {
    try {
      return await Enclave.connect(options);
    } catch (error) {
      if (!(error instanceof EnclaveConnectionError)) throw error;
    }
    const binary = options.binary ?? process.env["ENCLAVE_BIN"] ?? "enclave";
    const socketPath = options.socketPath ?? defaultSocketPath();
    const args: string[] = ["--socket", socketPath, "daemon", "start"];
    if (options.stateDir !== undefined) args.push("--state-dir", options.stateDir);
    if (options.pidFile !== undefined) args.push("--pid-file", options.pidFile);
    args.push("--wait-secs", String(options.waitSecs ?? 20));
    const needsSudo = options.sudo ?? !(typeof process.getuid === "function" && process.getuid() === 0);
    const [command, argv] = needsSudo ? ["sudo", ["-E", binary, ...args]] : [binary, args];
    await promisify(execFile)(command, argv, { env: { ...process.env } });
    return Enclave.connect(options);
  }

  readonly sandboxes: SandboxesResource;
  readonly operations: OperationsResource;
  readonly leases: LeasesResource;
  readonly templates: TemplatesResource;
  readonly sandboxTemplates: SandboxTemplatesResource;
  readonly network: NetworkResource;
  readonly projects: ProjectsResource;
  readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
    this.sandboxes = new SandboxesResource(transport);
    this.operations = new OperationsResource(transport);
    this.leases = new LeasesResource(transport);
    this.templates = new TemplatesResource(transport);
    this.sandboxTemplates = new SandboxTemplatesResource(transport);
    this.network = new NetworkResource(transport);
    this.projects = new ProjectsResource(transport);
  }

  /** Local rootfs-cache maintenance (`fetch`/`import`/`export`) for this host's state directory. */
  rootfs(options: { stateDir?: string } = {}): RootfsResource {
    return new RootfsResource(options.stateDir);
  }

  /** A handle for the named sandbox. */
  sandbox(name: string): SandboxResource {
    return this.sandboxes.sandbox(name);
  }

  /** Daemon version, protocol range, host info, and capabilities. */
  async info(): Promise<DaemonInfo> {
    return this.transport.request<DaemonInfo>("GET", "/v1/daemon");
  }

  /** The daemon's advertised capability set (capability discovery). */
  async capabilities(): Promise<Capabilities> {
    return (await this.info()).capabilities;
  }

  /** Ask the daemon to shut down; resolves once it acknowledges. */
  async stopDaemon(): Promise<{ status: string }> {
    return this.transport.request("POST", "/v1/daemon/stop", {});
  }

  /** Begin draining: reject new work and wait out in-flight operations. */
  async drainDaemon(options: { timeoutMs?: number; cancel?: boolean } = {}): Promise<{
    draining: boolean;
    timeout_ms: number;
    remaining: unknown[];
  }> {
    return this.transport.request("POST", "/v1/daemon/drain", {
      timeout_ms: options.timeoutMs ?? 30_000,
      cancel: options.cancel ?? false,
    });
  }

  /** Change the daemon's log filter (tracing EnvFilter syntax). */
  async setLogLevel(filter: string): Promise<{ filter: string }> {
    return this.transport.request("POST", "/v1/daemon/log-level", { filter });
  }

  /** The report of what startup reconciliation did and left degraded. */
  async startupReport(): Promise<StartupReport> {
    return this.transport.request<StartupReport>("GET", "/v1/daemon/startup-report");
  }

  /** Daemon diagnostics; with `repair: true`, island-cleanup repair runs. */
  async doctor(options?: { repair?: false }): Promise<DoctorReport>;
  async doctor(options: { repair: true }): Promise<DoctorRepairReport>;
  async doctor(
    options: { repair?: boolean } = {},
  ): Promise<DoctorReport | DoctorRepairReport> {
    return this.transport.request<DoctorReport | DoctorRepairReport>("POST", "/v1/doctor", {
      repair: options.repair ?? false,
    });
  }

  /** Resolve once the daemon answers, or reject on timeout. */
  async waitReady(timeoutMs = 30_000): Promise<void> {
    const started = Date.now();
    for (;;) {
      try {
        await this.transport.request("GET", "/v1/daemon/wait-ready?timeout_ms=1000");
        return;
      } catch (error) {
        if (error instanceof EnclaveError && error.code === "DAEMON_DRAINING") throw error;
        // OPERATION_TIMEOUT is the daemon's own 1s wait expiring: keep
        // polling until our deadline instead of surfacing it immediately.
        const retryable =
          error instanceof EnclaveConnectionError ||
          (error instanceof EnclaveError && error.code === "OPERATION_TIMEOUT");
        if (!retryable) throw error;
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

  /** Daemon health checks and active-operation detail. */
  async health(): Promise<DaemonHealthReport> {
    return this.transport.request<DaemonHealthReport>("GET", "/v1/daemon/health");
  }

  /** Shut a project down to the requested scope. */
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

  /** Aggregate snapshot of visible running workspaces. */
  async stats(options: { detail: "full" }): Promise<StatsCollection>;
  async stats(options?: { detail?: undefined }): Promise<AggregateStats>;
  async stats(
    options: { detail?: "full" | undefined } = {},
  ): Promise<AggregateStats | StatsCollection> {
    const path = options.detail === "full" ? "/v1/stats?detail=full" : "/v1/stats";
    return this.transport.request<AggregateStats | StatsCollection>("GET", path);
  }

  /** Host capability checks with an overall verdict. */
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
