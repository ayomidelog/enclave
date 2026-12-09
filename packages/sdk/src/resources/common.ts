import { EnclaveError } from "../errors.js";
import type {
  Change,
  ExecResult,
  Limits,
  Lifecycle,
  SandboxStatusReport,
  WorkspaceStatusReport,
} from "../types.js";

export interface SandboxEnsureData {
  sandbox: SandboxStatusReport;
  changed: boolean;
  changes: Change[];
}

export interface WorkspaceEnsureData {
  workspace: WorkspaceStatusReport;
  changed: boolean;
  changes: Change[];
}

export function limitsBody(limits: Limits | undefined): Record<string, number | null> {
  const body: Record<string, number | null> = {};
  if (limits?.memoryMb !== undefined) body["memory_mb"] = limits.memoryMb;
  if (limits?.diskMb !== undefined) body["disk_mb"] = limits.diskMb;
  if (limits?.cpuPercent !== undefined) body["cpu_percent"] = limits.cpuPercent;
  if (limits?.cpuSeconds !== undefined) body["cpu_seconds"] = limits.cpuSeconds;
  if (limits?.maxProcs !== undefined) body["max_procs"] = limits.maxProcs;
  if (limits?.maxOpenFiles !== undefined) body["max_open_files"] = limits.maxOpenFiles;
  return body;
}

export function lifecycleBody(lifecycle: Lifecycle | undefined): Record<string, unknown> {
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

export function decodeExec(data: Record<string, unknown>): ExecResult {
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
    background: data["status"] !== undefined && data["exit_code"] === undefined,
    pid: typeof data["pid"] === "number" ? data["pid"] : undefined,
  };
}

export function errorFromResponse(status: number, body: Buffer): unknown {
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
