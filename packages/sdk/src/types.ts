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
