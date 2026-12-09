import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export interface SshOptions {
  /** SSH destination, passed to `ssh` as is (`user@host`). */
  destination: string;
  /** SSH port, passed as `-p`. */
  port?: number;
  /** Daemon socket path on the remote host. */
  remoteSocket: string;
  /** Identity file, passed as `-i`. */
  identityFile?: string;
  /** Extra `-o` options as `KEY=VALUE` strings. */
  sshOptions?: string[];
  /** How long to wait for the forwarded socket, in milliseconds. */
  timeoutMs?: number;
  /** The ssh binary. Defaults to `ssh` from `PATH`. */
  sshBinary?: string;
}

export interface SshUrl {
  destination: string;
  port?: number;
  remoteSocket?: string;
}

/**
 * Split an optional `:port` suffix off an SSH destination. Anything that is
 * not plainly `host:port` or `[v6]:port` passes through for `ssh` to parse.
 */
export function splitHostPort(destination: string): { destination: string; port?: number } {
  if (destination.startsWith("[")) {
    const close = destination.indexOf("]");
    if (close === -1) {
      return { destination };
    }
    const tail = destination.slice(close + 1);
    if (!tail.startsWith(":") || tail.length === 1) {
      return { destination };
    }
    const port = Number(tail.slice(1));
    if (!/^\d+$/.test(tail.slice(1)) || port > 65535) {
      return { destination };
    }
    return { destination: destination.slice(0, close + 1), port };
  }
  const colon = destination.lastIndexOf(":");
  if (colon <= 0) {
    return { destination };
  }
  const tail = destination.slice(colon + 1);
  if (!/^\d+$/.test(tail)) {
    return { destination };
  }
  const port = Number(tail);
  if (port > 65535) {
    return { destination };
  }
  return { destination: destination.slice(0, colon), port };
}

/** Parse `ssh://[user@]host[:port][/remote/socket]`. */
export function parseSshUrl(url: string): SshUrl {
  if (!url.startsWith("ssh://")) {
    throw new Error(`an SSH connection URL starts with ssh://, got ${JSON.stringify(url)}`);
  }
  const rest = url.slice("ssh://".length);
  const slash = rest.indexOf("/");
  const head = slash === -1 ? rest : rest.slice(0, slash);
  const path = slash === -1 ? undefined : rest.slice(slash + 1);
  if (head.trim() === "") {
    throw new Error("ssh:// must name a destination");
  }
  const { destination, port } = splitHostPort(head);
  return {
    destination,
    ...(port === undefined ? {} : { port }),
    ...(path === undefined || path === "" ? {} : { remoteSocket: `/${path}` }),
  };
}

/** Read the tunnel from `ENCLAVE_SSH` and `ENCLAVE_SSH_SOCKET`. */
export function sshFromEnv(): SshOptions | undefined {
  const destination = process.env["ENCLAVE_SSH"];
  if (destination === undefined || destination.trim() === "") {
    return undefined;
  }
  const remoteSocket = process.env["ENCLAVE_SSH_SOCKET"];
  if (remoteSocket === undefined || remoteSocket === "") {
    throw new Error("ENCLAVE_SSH needs ENCLAVE_SSH_SOCKET");
  }
  const identityFile = process.env["ENCLAVE_SSH_IDENTITY"];
  const split = splitHostPort(destination.trim());
  return {
    destination: split.destination,
    ...(split.port === undefined ? {} : { port: split.port }),
    remoteSocket,
    ...(identityFile === undefined || identityFile === "" ? {} : { identityFile }),
  };
}

/** Build the `ssh` command line for a tunnel. */
export function sshArgs(options: SshOptions, forward: string): string[] {
  const args = ["-nNT", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-L", forward];
  if (options.port !== undefined) {
    args.push("-p", String(options.port));
  }
  if (options.identityFile !== undefined) {
    args.push("-i", options.identityFile);
  }
  for (const opt of options.sshOptions ?? []) {
    args.push("-o", opt);
  }
  args.push(options.destination);
  return args;
}

const READY_POLL_MS = 50;

/**
 * A live SSH tunnel forwarding a remote daemon socket.
 *
 * Establish one tunnel and share its path across requests, then close it:
 * dropping the reference without closing leaks the `ssh` child, because
 * JavaScript has no destructors.
 */
export class SshTunnel implements AsyncDisposable {
  static async establish(options: SshOptions): Promise<SshTunnel> {
    if (options.destination.trim() === "") {
      throw new Error("an SSH destination is required");
    }
    if (options.remoteSocket === "") {
      throw new Error("an SSH remote socket path is required");
    }
    const directory = await fs.promises.mkdtemp(path.join(os.tmpdir(), "enclave-ssh-"));
    await fs.promises.chmod(directory, 0o700);
    const local = path.join(directory, "manager.sock");
    const forward = `${local}:${options.remoteSocket}`;
    const child = spawn(options.sshBinary ?? "ssh", sshArgs(options, forward), {
      stdio: ["ignore", "ignore", "pipe"],
    });
    const tunnel = new SshTunnel(child, directory, local, options.destination);
    try {
      await tunnel.waitReady(options.timeoutMs ?? 30_000);
    } catch (error) {
      await tunnel.close();
      throw error;
    }
    return tunnel;
  }

  private readonly child: ChildProcess;
  private readonly directory: string;
  private readonly local: string;
  private readonly destination: string;
  private stderr = "";
  private spawnError: Error | undefined;
  private closed = false;

  private constructor(child: ChildProcess, directory: string, local: string, destination: string) {
    this.child = child;
    this.directory = directory;
    this.local = local;
    this.destination = destination;
    child.stderr?.on("data", (chunk: Buffer) => {
      this.stderr += chunk.toString("utf8");
    });
    // A missing binary reports here, not from spawn, so without this the
    // failure escapes as an uncaught exception instead of a rejection.
    child.on("error", (error: Error) => {
      this.spawnError = error;
    });
  }

  /** The local path the remote socket is forwarded to. */
  path(): string {
    return this.local;
  }

  /** Kill the `ssh` child and remove the forwarded socket. */
  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.child.kill("SIGKILL");
    // Reap the child so it does not linger as a zombie until process exit.
    await Promise.race([
      new Promise<void>((resolve) => this.child.once("exit", () => resolve())),
      new Promise<void>((resolve) => setTimeout(resolve, 2000)),
    ]);
    await fs.promises.rm(this.directory, { recursive: true, force: true });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private waitReady(timeoutMs: number): Promise<void> {
    const started = Date.now();
    return new Promise((resolve, reject) => {
      const timer = setInterval(() => {
        const probe = net.connect(this.local);
        probe.on("connect", () => {
          probe.destroy();
          clearInterval(timer);
          resolve();
        });
        probe.on("error", () => {
          probe.destroy();
          if (this.spawnError !== undefined) {
            clearInterval(timer);
            reject(
              new Error(
                `SSH tunnel to ${this.destination} failed: ` +
                  `failed to start ssh: ${this.spawnError.message}`,
              ),
            );
          } else if (this.child.exitCode !== null || this.child.signalCode !== null) {
            clearInterval(timer);
            reject(
              new Error(
                `SSH tunnel to ${this.destination} failed: ` +
                  `ssh exited with ${this.child.exitCode ?? this.child.signalCode} ` +
                  `before the forward was ready${stderrTail(this.stderr)}`,
              ),
            );
          } else if (Date.now() - started >= timeoutMs) {
            clearInterval(timer);
            reject(
              new Error(
                `SSH tunnel to ${this.destination} failed: ` +
                  `the forwarded socket did not appear within ${Math.round(timeoutMs / 1000)}s` +
                  stderrTail(this.stderr),
              ),
            );
          }
        });
      }, READY_POLL_MS);
    });
  }
}

function stderrTail(stderr: string): string {
  const lines = stderr
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
  return lines.length === 0 ? "" : `: ${lines[lines.length - 1]}`;
}
