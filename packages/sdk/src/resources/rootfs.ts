import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { cp, mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

// Mirrors the CLI's `enclave rootfs` commands (src/commands/rootfs.rs):
// host-local cache maintenance under `<state-dir>/sandboxes/rootfs-cache`,
// using the system `tar`/`curl` binaries the daemon host already needs.
// Import drops the cache `index.json`; the daemon rebuilds it (with its
// own fingerprint/digest computation) on next ensure.

const ARCHIVE_TIMEOUT_MS = 15 * 60 * 1000;
const DOWNLOAD_TIMEOUT_MS = 30 * 60 * 1000;

export interface RootfsTargetOptions {
  /** Cache suite name (exactly one of `suite`/`base`). */
  suite?: string;
  /** Use the generic `base` cache entry instead of a named suite. */
  base?: boolean;
  /** State directory holding `sandboxes/rootfs-cache` (default: platform default). */
  stateDir?: string;
}

export interface RootfsExportResult {
  action: "export";
  cache: string;
  source: string;
  output: string;
}

export interface RootfsImportResult {
  action: "import" | "fetch";
  cache: string;
  path: string;
}

/** Local rootfs-cache maintenance (no daemon involvement). */
export class RootfsResource {
  constructor(private readonly defaultStateDir?: string) {}

  private stateDir(options?: RootfsTargetOptions): string {
    return options?.stateDir ?? this.defaultStateDir ?? defaultStateDir();
  }

  private target(options: RootfsTargetOptions): { entry: string; dir: string } {
    const hasSuite = options.suite !== undefined;
    if (hasSuite === Boolean(options.base)) {
      throw new Error("choose exactly one of suite or base");
    }
    const entry = options.base ? "base" : (options.suite as string);
    if (
      entry.length === 0 ||
      entry.includes("/") ||
      entry === "." ||
      entry === ".." ||
      [...entry].some((ch) => ch.charCodeAt(0) < 0x20)
    ) {
      throw new Error(`invalid cache key '${entry}'`);
    }
    return {
      entry,
      dir: join(this.stateDir(options), "sandboxes", "rootfs-cache", entry),
    };
  }

  private cacheRoot(options?: RootfsTargetOptions): string {
    return join(this.stateDir(options), "sandboxes", "rootfs-cache");
  }

  /** Export the cached rootfs for `suite`/`base` to a tar archive (`tar -czf` for `.gz`/`.tgz` outputs). */
  async export(options: RootfsTargetOptions & { output: string }): Promise<RootfsExportResult> {
    const { entry, dir } = this.target(options);
    if (!(await hasRootfsContent(dir))) {
      throw new Error(`rootfs cache '${entry}' does not exist or is incomplete at ${dir}`);
    }
    const gzip = /\.(gz|tgz)$/.test(options.output);
    await execFileAsync("tar", ["-C", dirname(dir), gzip ? "-czf" : "-cf", options.output, entry], {
      timeout: ARCHIVE_TIMEOUT_MS,
    });
    return { action: "export", cache: entry, source: dir, output: options.output };
  }

  /** Import a rootfs tar archive into the cache for `suite`/`base`. */
  async import(
    options: RootfsTargetOptions & { archive: string; replace?: boolean },
  ): Promise<RootfsImportResult> {
    return this.importArchive(options.archive, options, "import");
  }

  /** Download a rootfs archive from `url`, then import it like `import()`. */
  async fetch(
    options: RootfsTargetOptions & { url: string; replace?: boolean },
  ): Promise<RootfsImportResult> {
    const scratch = await mkdtemp(join(tmpdir(), "enclave-rootfs-fetch-"));
    try {
      const name = basename(options.url.replace(/\/+$/, "")) || "rootfs.tar.gz";
      const archive = join(scratch, name);
      await execFileAsync("curl", ["-fL", options.url, "-o", archive], {
        timeout: DOWNLOAD_TIMEOUT_MS,
      });
      return await this.importArchive(archive, options, "fetch");
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
  }

  private async importArchive(
    archive: string,
    options: RootfsTargetOptions & { replace?: boolean },
    action: "import" | "fetch",
  ): Promise<RootfsImportResult> {
    const { entry, dir } = this.target(options);
    const info = await stat(archive).catch(() => null);
    if (!info?.isFile()) {
      throw new Error(`archive ${archive} does not exist or is not a regular file`);
    }
    if (existsSync(dir)) {
      if (!options.replace) {
        throw new Error(
          `rootfs cache destination ${dir} already exists; pass replace to overwrite it`,
        );
      }
      await rm(dir, { recursive: true, force: true });
    }
    const scratch = await mkdtemp(join(tmpdir(), "enclave-rootfs-import-"));
    try {
      await execFileAsync("tar", ["-xf", archive, "-C", scratch], {
        timeout: ARCHIVE_TIMEOUT_MS,
      });
      const root = await locateExtractedRootfs(scratch);
      await cp(root, dir, { recursive: true, force: true });
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
    // The daemon recomputes index fingerprints/digests itself; dropping
    // the stale index makes its next ensure rebuild from the new tree.
    await rm(join(this.cacheRoot(options), "index.json"), { force: true });
    return { action, cache: entry, path: dir };
  }
}

async function hasRootfsContent(dir: string): Promise<boolean> {
  for (const required of ["bin", "etc", "usr"]) {
    const info = await stat(join(dir, required)).catch(() => null);
    if (!info?.isDirectory()) return false;
  }
  return true;
}

async function locateExtractedRootfs(extractDir: string): Promise<string> {
  if (await hasRootfsContent(extractDir)) return extractDir;
  const candidates: string[] = [];
  for (const entry of await readdir(extractDir, { withFileTypes: true })) {
    if (entry.isDirectory() && (await hasRootfsContent(join(extractDir, entry.name)))) {
      candidates.push(join(extractDir, entry.name));
    }
  }
  if (candidates.length === 1) return candidates[0] as string;
  if (candidates.length === 0) {
    throw new Error(`archive did not contain a recognizable rootfs layout under ${extractDir}`);
  }
  throw new Error(
    `archive contained multiple rootfs-like directories under ${extractDir}; keep a single rootfs payload per archive`,
  );
}

/** The CLI's default state directory for this platform/user. */
export function defaultStateDir(): string {
  const envDir = process.env["ENCLAVE_STATE_DIR"];
  if (envDir) return envDir;
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (uid === 0) return "/root/.local/state/enclave";
  const xdg = process.env["XDG_STATE_HOME"];
  if (xdg) return join(xdg, "enclave");
  return join(homedir(), ".local", "state", "enclave");
}
