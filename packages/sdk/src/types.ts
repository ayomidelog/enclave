import type { EventType, ErrorCode } from "./generated.js";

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

export interface DaemonInfo {
  daemon_version: string;
  protocol: { min: number; max: number };
  capabilities: Record<string, boolean | string | null>;
  host: { kernel: string; distro_agnostic: boolean };
  uptime_secs: number;
}

export interface SandboxInfo {
  id: string;
  name: string;
  status: string;
  suite: string;
  workspace_count?: number;
  [key: string]: unknown;
}

export interface WorkspaceInfo {
  id: string;
  sandbox_id: string;
  name: string;
  status: string;
  limits: Record<string, number | null>;
  published_ports: string[];
  [key: string]: unknown;
}

export interface Change {
  field: string;
  from?: unknown;
  to?: unknown;
  applied: string;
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

export interface EgressRule {
  action?: "allow" | "deny";
  to: string[];
  ports?: number[];
  protocol?: "tcp" | "udp";
}

export interface IngressRule {
  from: string[];
  ports?: number[];
  protocol?: "tcp" | "udp";
}

export interface NetworkPolicy {
  preset?: string;
  default?: "allow" | "deny";
  egress?: EgressRule[];
  ingress?: IngressRule[];
}

export interface WorkspaceSpec {
  limits?: Limits;
  lifecycle?: Lifecycle;
  workspaceDir?: string;
  auth?: string[];
  owner?: string;
  envTokens?: string[];
  ports?: string[];
  network?: NetworkPolicy;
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
}

export interface FileEntry {
  name: string;
  path: string;
  kind: "file" | "directory" | "symlink" | "other";
  size: number;
  mode: number;
  mtime?: string;
}

export interface Operation {
  operation_id: string;
  kind: string;
  state: "queued" | "running" | "succeeded" | "failed" | "cancelled";
  project: string;
  target: Record<string, string>;
  actor: { uid: number; client?: string };
  started_at: string;
  finished_at?: string;
  phases: Array<{ name: string; ms: number }>;
  result?: unknown;
  error?: unknown;
}

export interface Event {
  seq: number;
  type: EventType;
  at: string;
  project: string;
  sandbox?: string;
  workspace?: string;
  operation_id?: string;
  data: unknown;
}

export interface EventFilter {
  since?: number;
  sandbox?: string;
  workspace?: string;
  type?: EventType;
  signal?: AbortSignal;
}

export interface PreflightCheck {
  check: string;
  status: "pass" | "warn" | "fail";
  message: string;
  remediation?: string;
  capability_impact?: string;
}

export interface Lease {
  lease_id: string;
  holder?: string;
  target?: Record<string, string>;
  expires_at?: string;
  [key: string]: unknown;
}

export interface LeaseSpec {
  target?: { sandbox?: string; workspace?: string; project?: string };
  holder?: string;
  ttlMs?: number;
  onRelease?: Record<string, unknown>;
  idempotencyKey?: string;
}

export interface Template {
  name: string;
  version: string;
  [key: string]: unknown;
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
