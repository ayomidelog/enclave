import type { ErrorCode, EventType } from "./generated.js";
import type { NetPolicyBundle } from "./network.js";

// Wire models generated from schemas/v1; the SDK surface below and the
// ergonomic specs reference these rather than restating them.
export type {
  ApiError,
  Capabilities,
  Change,
  DaemonInfo,
  EgressAction,
  EgressRule,
  Event,
  ExecOutput,
  FileEntry,
  FileKind,
  HostInfo,
  IngressRule,
  LeaseTarget,
  LeaseView,
  MeshLink,
  MeshLinks,
  OnRelease,
  Operation,
  OperationActor,
  OperationPhase,
  OperationState,
  OperationTarget,
  PolicyDefault,
  PreflightCheck,
  ProtocolRange,
  SandboxLimits,
  SandboxList,
  SandboxListItem,
  SandboxStatus,
  SandboxStatusReport,
  ServiceEntry,
  Services,
  TemplateManifest,
  TemplateProvenance,
  TemplateSpec,
  TemplateWorkspace,
  UsageBucket,
  UsageHistory,
  WorkspaceLimits,
  WorkspaceList,
  WorkspaceListItem,
  WorkspaceNetworkPolicy,
  WorkspaceStatus,
  WorkspaceStatusReport,
} from "./generated.js";
export type { ErrorCode, EventType } from "./generated.js";

import type {
  Change,
  LeaseView,
  SandboxStatusReport,
  TemplateManifest,
  WorkspaceNetworkPolicy,
  WorkspaceStatus,
  WorkspaceStatusReport,
} from "./generated.js";

// Historic SDK names for the generated wire models.
export type SandboxInfo = SandboxStatusReport;
export type WorkspaceInfo = WorkspaceStatusReport;
export type Lease = LeaseView;
export type Template = TemplateManifest;
export type NetworkPolicy = WorkspaceNetworkPolicy;

/** What releasing a lease returns: the release outcome, not the lease. */
export interface LeaseReleaseOutcome {
  lease_id: string;
  released: boolean;
  action: string;
  result?: unknown;
  error?: { code: string; message: string };
  warning?: string;
  if_last?: string;
  if_last_result?: unknown;
  if_last_skipped?: string;
  if_last_error?: string;
  if_last_warning?: string;
}

export interface Envelope<T> {
  schema_version: number;
  ok: boolean;
  operation_id: string;
  data?: T;
  error?: {
    code: ErrorCode;
    message: string;
    retryable: boolean;
    retry_after_ms?: number;
    details?: unknown;
    hint?: string;
  };
}

export interface EnsureResult<T> {
  value: T;
  changed: boolean;
  changes: Change[];
}

export interface Limits {
  memoryMb?: number | null;
  diskMb?: number | null;
  cpuPercent?: number | null;
  cpuSeconds?: number | null;
  maxProcs?: number | null;
  maxOpenFiles?: number | null;
}

export interface Lifecycle {
  idleStopAfterSecs?: number | null;
  destroyAfterSecs?: number | null;
  keepRunning?: boolean;
  clearTmpOnRestart?: boolean;
}

export interface SandboxSpec {
  suite?: string;
  mirror?: string;
  bootstrapMethod?: "debootstrap" | "cached_rootfs" | `plugin:${string}`;
  /** Image reference for plugin bootstraps. */
  image?: string;
  limits?: Limits;
  maxRunningWorkspaces?: number | null;
  start?: boolean;
  idempotencyKey?: string;
}

export interface WorkspaceSpec {
  limits?: Limits;
  lifecycle?: Lifecycle;
  workspaceDir?: string;
  auth?: string[];
  owner?: string;
  envTokens?: string[];
  ports?: string[];
  network?: NetworkPolicy | NetPolicyBundle;
  start?: boolean;
  allowRestart?: boolean;
  wait?: { condition?: string; timeoutMs?: number };
  idempotencyKey?: string;
}

export interface ExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Run detached and return the job id immediately (no env/secrets/stdin). */
  background?: boolean;
  /** Background only: keep the job's process group after its leader exits. */
  keepRunning?: boolean;
  /** Background only: seconds before the job is reaped (default is the daemon's). */
  ttlSecs?: number;
  /** Foreground only: bytes fed to the command's stdin. */
  stdin?: string | Uint8Array;
  /**
   * Per-command secrets as name → source references (`provider:<name>` or
   * `env:<name>`), resolved daemon-side, injected as env, and scrubbed
   * from output. Foreground only.
   */
  secrets?: Record<string, string>;
  /** Reject an unreachable cwd instead of rewriting it. Defaults to true. */
  strictCwd?: boolean;
  scrub?: boolean;
  signal?: AbortSignal;
  idempotencyKey?: string;
}

export interface ExecResult {
  exitCode: number;
  signal: string | null;
  stdout: Buffer;
  stderr: Buffer;
  truncated: boolean;
  durationMs: number;
  effectiveCwd: string;
  jobId?: string | undefined;
  /** True when the command was started detached (`background: true`). */
  background?: boolean;
  /** Detached job's process-group leader pid, when backgrounded. */
  pid?: number | undefined;
}

export interface EventFilter {
  since?: number;
  sandbox?: string;
  workspace?: string;
  type?: EventType;
  signal?: AbortSignal;
}

export interface LeaseSpec {
  target?: { sandbox?: string; workspace?: string; project?: string };
  holder?: string;
  ttlMs?: number;
  onRelease?: Record<string, unknown>;
  idempotencyKey?: string;
}

export interface TemplateBuildSpec {
  sandbox: string;
  workspace: string;
  name: string;
  version?: string;
  scope?: string;
  idempotencyKey?: string;
}

export interface TemplateBuildFileSpec {
  sandbox: string;
  template: string;
  params?: Record<string, unknown>;
  scope?: string;
  idempotencyKey?: string;
}

export interface TemplateInstantiateSpec {
  sandbox: string;
  workspace: string;
  scope?: string;
  idempotencyKey?: string;
}

export interface TemplateExportSpec {
  output: string;
  scope?: string;
  idempotencyKey?: string;
}

export interface TemplateImportSpec {
  archive: string;
  scope?: string;
  idempotencyKey?: string;
}

export interface TemplateFetchSpec {
  url?: string;
  git?: string;
  rev?: string;
  path?: string;
  digest?: string;
  scope?: string;
  idempotencyKey?: string;
}

/** CPU counters for one workspace (`WorkspaceStatsReport.cpu`). */
export interface CpuStats {
  usage_usec: number | null;
  percent: number | null;
  limit_percent: number | null;
  throttled_usec: number | null;
}

/** Memory counters for one workspace. */
export interface MemoryStats {
  current_bytes: number | null;
  peak_bytes: number | null;
  limit_bytes: number | null;
  oom_kills: number | null;
  swap_bytes: number | null;
}

/** Disk counters for one workspace. */
export interface DiskStats {
  used_bytes: number | null;
  limit_bytes: number | null;
  inodes_used: number | null;
  quota_backed: boolean;
}

/** Process/task counts for one workspace. */
export interface PidsStats {
  process_count: number;
  task_count: number | null;
  limit: number | null;
}

/** Block I/O counters for one workspace. */
export interface IoStats {
  read_bytes: number | null;
  write_bytes: number | null;
  read_iops: number | null;
  write_iops: number | null;
}

/** Network counters for one workspace. */
export interface NetworkStats {
  rx_bytes: number | null;
  tx_bytes: number | null;
  connections: number | null;
}

/** Lifecycle activity summary for one workspace. */
export interface LifecycleStats {
  state: string;
  last_activity_at: string | null;
  idle_for_ms: number | null;
  idle_stop_in_ms: number | null;
  keep_running: boolean;
}

/** Full stats report for one workspace. */
export interface WorkspaceStatsReport {
  id: string;
  sandbox_id: string;
  name: string;
  status: WorkspaceStatus;
  pid: number | null;
  cpu: CpuStats;
  memory: MemoryStats;
  disk: DiskStats;
  pids: PidsStats;
  io: IoStats;
  network: NetworkStats;
  lifecycle: LifecycleStats;
}

/** A workspace whose stats could not be collected, and why. */
export interface MissingStats {
  sandbox_id: string;
  workspace_id: string;
  reason: string;
}

/** Full-detail stats collection (`GET /v1/stats?detail=full`). */
export interface StatsCollection {
  reports: WorkspaceStatsReport[];
  missing: MissingStats[];
}

/** Aggregate stats over running workspaces (default `/v1/stats` shape). */
export interface AggregateStats {
  at: string;
  count: number;
  running: number;
  paused: number;
  pids: { process_count: number; task_count: number };
  cpu: { percent: number; usage_usec: number; throttled_usec: number };
  memory: {
    current_bytes: number;
    peak_bytes: number;
    limit_bytes: number;
    oom_kills: number;
    swap_bytes: number;
  };
  disk: { used_bytes: number };
  network: { rx_bytes: number; tx_bytes: number; connections: number };
  io: {
    read_bytes: number;
    write_bytes: number;
    read_iops: number;
    write_iops: number;
  };
  items: WorkspaceStatsReport[];
  missing: MissingStats[];
}

/** One named health check. Detail keys beyond name/status vary by check. */
export interface HealthCheck {
  name: string;
  status: string;
  [key: string]: unknown;
}

/** Per-class worker queue occupancy in a health report. */
export interface QueueClassStats {
  depth: number;
  capacity: number;
  oldest_ms: number | null;
}

/** One in-flight lifecycle operation in a health report. */
export interface ActiveOperationInfo {
  operation_id: string;
  action: string;
  target: unknown;
  project: string;
  actor_uid: number;
  elapsed_secs: number;
}

/** `GET /v1/daemon/health` report. */
export interface DaemonHealthReport {
  state: string;
  checks: HealthCheck[];
  queues: Record<string, QueueClassStats>;
  active_operations: ActiveOperationInfo[];
  last_progress_at: string | null;
  wedge_detector: {
    threshold_ms: number;
    oldest_operation_age_ms: number | null;
    stalled: boolean;
    progress_wedge: boolean;
  };
  state_dir: string;
  socket_path: string;
}

/** One diagnostic row from `daemon doctor` (no repair). */
export interface DoctorCheck {
  name: string;
  status: string;
  detail: string;
}

/** `POST /v1/doctor` without repair. */
export interface DoctorReport {
  status: string;
  checks: DoctorCheck[];
}

/** Registry repair outcome embedded in a doctor-repair report. */
export interface RegistryRepairReport {
  added_sandboxes: number;
  removed_sandboxes: number;
  added_workspaces: number;
  removed_workspaces: number;
  reconciled_runtime_records: number;
  migrated_registry_from_version: number | null;
  retained_orphans: RetainedOrphan[];
  metadata_disagreements: MetadataDisagreement[];
}

/** A workspace directory repair refused to remove (live runtime owns it). */
export interface RetainedOrphan {
  sandbox_id: string;
  workspace_id: string;
  workspace_dir: string;
  runtime: Record<string, unknown>;
}

/** A registry record and its on-disk copy that disagreed during repair. */
export interface MetadataDisagreement {
  sandbox_id: string;
  workspace_id: string | null;
  differences: string[];
  adopted: string;
}

/** `POST /v1/doctor` with repair. */
export interface DoctorRepairReport {
  registry: RegistryRepairReport;
  unmounted_stale_mounts: number;
  foreign_stale_mounts: string[];
  reconciled_workspace_mounts: number;
  reconciled_runtime_records: number;
  removed_stale_workspace_cgroups: number;
  removed_stale_firewall_rules: number;
  stopped_idle_workspaces: number;
  pruned_cleanup_entries: number;
  daemon_state_consistent: boolean;
}

/** Startup-repair counters (`StartupReport.repairs`). */
export interface RepairSummary {
  unmounted_stale_mounts: number;
  reconciled_runtime_records: number;
  removed_stale_workspace_cgroups: number;
  removed_stale_firewall_rules: number;
  stopped_idle_workspaces: number;
}

/** What startup reconciliation did after the previous daemon exited. */
export interface StartupReport {
  previous_exit_clean: boolean;
  journals_closed: number;
  repaired_at?: string;
  repairs?: RepairSummary;
}

/** Result of one `sandbox.execSetup` command. */
export interface SetupCommandResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  cached: boolean;
  reason?: string;
}

/** Options for `SandboxResource.execSetup`. */
export interface ExecSetupOptions {
  /** Record/consult the daemon setup cache for this command. */
  cacheSetup?: boolean;
  /** Full ordered setup list, required with `cacheSetup` for keying. */
  setupCommands?: string[];
  /** Legacy digest override (daemon-computed key wins when list given). */
  setupDigest?: string;
  /** Index of this command inside `setupCommands` (for cache keying). */
  setupIndex?: number;
}
