import type { Enclave, ExecOptions, ExecResult, WorkspaceResource } from "@enclave/sdk";

/**
 * A Testcontainers-style wrapper over one Enclave workspace, following the
 * `GenericContainer` shape (builder options, `start`/`stop`, `exec`) with a
 * workspace underneath instead of a Docker container. Anything
 * Testcontainers-specific with no Enclave equivalent (image pulls, Docker
 * networks, wait strategies beyond exec readiness) is deliberately absent.
 */
export class EnclaveContainer {
  private readonly enclave: Enclave;
  private readonly sandboxName: string;
  private readonly workspaceName: string;
  private readonly suite: string;
  private readonly env: Record<string, string> = {};
  private readonly ports: string[] = [];
  private command: string[] | undefined;
  private memoryMb: number | undefined;
  private workspace: WorkspaceResource | undefined;

  constructor(enclave: Enclave, sandbox = "testcontainers", workspace = "container") {
    this.enclave = enclave;
    this.sandboxName = sandbox;
    this.workspaceName = workspace;
    this.suite = "bookworm";
  }

  withEnv(key: string, value: string): this {
    this.env[key] = value;
    return this;
  }

  withExposedPorts(...ports: Array<number | string>): this {
    for (const port of ports) this.ports.push(String(port));
    return this;
  }

  withCommand(...argv: string[]): this {
    this.command = [...argv];
    return this;
  }

  withMemoryMb(memoryMb: number): this {
    this.memoryMb = memoryMb;
    return this;
  }

  startedWorkspace(): WorkspaceResource {
    if (this.workspace === undefined) {
      throw new Error("container is not started");
    }
    return this.workspace;
  }

  /** Ensure the sandbox and workspace, then run the optional command. */
  async start(): Promise<this> {
    const sandbox = this.enclave.sandbox(this.sandboxName);
    await sandbox.ensure({ suite: this.suite });
    const workspace = sandbox.workspace(this.workspaceName);
    await workspace.ensure({
      ...(this.ports.length === 0 ? {} : { ports: [...this.ports] }),
      ...(this.memoryMb === undefined ? {} : { limits: { memoryMb: this.memoryMb } }),
    });
    this.workspace = workspace;
    if (this.command !== undefined) {
      await workspace.exec(this.command, this.execEnv({}));
    }
    return this;
  }

  async exec(argv: string[], options: ExecOptions = {}): Promise<ExecResult> {
    return this.startedWorkspace().exec(argv, this.execEnv(options));
  }

  async stop(): Promise<void> {
    if (this.workspace !== undefined) {
      await this.workspace.delete();
      this.workspace = undefined;
    }
  }

  private execEnv(options: ExecOptions): ExecOptions {
    if (options.env !== undefined || Object.keys(this.env).length === 0) {
      return options;
    }
    return { ...options, env: { ...this.env } };
  }
}
