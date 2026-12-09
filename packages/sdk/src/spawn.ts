import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { EnclaveConnectionError } from "./errors.js";
import { Enclave } from "./resources.js";

const run = promisify(execFile);

export interface SpawnOptions {
  binary?: string;
  sudo?: boolean;
  prefix?: string;
  timeoutMs?: number;
  project?: string;
  clientName?: string;
  env?: NodeJS.ProcessEnv;
}

export class SpawnedEnclave {
  readonly enclave: Enclave;
  readonly socketPath: string;
  readonly stateDir: string;
  readonly root: string;

  private readonly command: string;
  private readonly prefixArgs: string[];
  private readonly environment: NodeJS.ProcessEnv;
  private disposed = false;

  private constructor(
    enclave: Enclave,
    socketPath: string,
    stateDir: string,
    root: string,
    command: string,
    prefixArgs: string[],
    environment: NodeJS.ProcessEnv,
  ) {
    this.enclave = enclave;
    this.socketPath = socketPath;
    this.stateDir = stateDir;
    this.root = root;
    this.command = command;
    this.prefixArgs = prefixArgs;
    this.environment = environment;
  }

  static async spawn(options: SpawnOptions = {}): Promise<SpawnedEnclave> {
    const root = await fs.mkdtemp(
      path.join(os.tmpdir(), options.prefix ?? "enclave-spawn-"),
    );
    const stateDir = path.join(root, "state");
    const socketPath = path.join(root, "manager.sock");
    const pidFile = path.join(root, "manager.pid");
    const binary = options.binary ?? process.env["ENCLAVE_BIN"] ?? "enclave";
    const environment = { ...process.env, ...options.env };
    const command = options.sudo === false ? binary : "sudo";
    const prefixArgs = options.sudo === false ? [] : ["-E", binary];
    const waitSecs = Math.max(1, Math.ceil((options.timeoutMs ?? 30_000) / 1000));
    try {
      await run(
        command,
        [
          ...prefixArgs,
          "--socket",
          socketPath,
          "daemon",
          "start",
          "--state-dir",
          stateDir,
          "--pid-file",
          pidFile,
          "--ephemeral",
          "--wait-secs",
          String(waitSecs),
        ],
        { env: environment },
      );
    } catch (error) {
      await fs.rm(root, { recursive: true, force: true });
      throw new EnclaveConnectionError(
        socketPath,
        `failed to start an ephemeral daemon: ${spawnMessage(error)}`,
      );
    }
    try {
      const enclave = await Enclave.connect({
        socketPath,
        ...(options.project !== undefined ? { project: options.project } : {}),
        ...(options.clientName !== undefined
          ? { clientName: options.clientName }
          : {}),
      });
      return new SpawnedEnclave(
        enclave,
        socketPath,
        stateDir,
        root,
        command,
        prefixArgs,
        environment,
      );
    } catch (error) {
      await run(
        command,
        [...prefixArgs, "--socket", socketPath, "daemon", "stop"],
        { env: environment },
      ).catch(() => undefined);
      await fs.rm(root, { recursive: true, force: true });
      throw error;
    }
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    try {
      await run(
        this.command,
        [...this.prefixArgs, "--socket", this.socketPath, "daemon", "stop"],
        { env: this.environment },
      );
    } catch {
      // A missing daemon is already disposed.
    }
    // daemon stop only signals; the directory must wait for the shutdown to
    // release its mounts.
    await waitForExit(path.join(this.root, "manager.pid"), 30_000);
    await fs.rm(this.root, { recursive: true, force: true });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.dispose();
  }
}

async function waitForExit(pidFile: string, timeoutMs: number): Promise<void> {
  const started = Date.now();
  for (;;) {
    let pid: number | null = null;
    try {
      pid = Number.parseInt(await fs.readFile(pidFile, "utf8"), 10);
      if (!Number.isInteger(pid)) pid = null;
    } catch {
      return;
    }
    if (pid === null) return;
    try {
      process.kill(pid, 0);
    } catch {
      return;
    }
    if (Date.now() - started >= timeoutMs) {
      throw new EnclaveConnectionError(
        pidFile,
        `daemon ${pid} did not exit within ${timeoutMs} ms; its directory was kept`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

function spawnMessage(error: unknown): string {
  if (typeof error === "object" && error !== null && "stderr" in error) {
    const stderr = String(
      (error as { stderr?: unknown }).stderr ?? "",
    ).trim();
    if (stderr !== "") return stderr.split("\n").slice(-3).join(" ");
  }
  return String(error);
}
