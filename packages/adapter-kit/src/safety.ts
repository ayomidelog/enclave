export interface CommandPolicy {
  /** Basenames or exact argv[0] values that may run. Empty means all. */
  allow?: string[];
  /** Basenames or exact argv[0] values that must not run. Deny wins. */
  deny?: string[];
}

export class CommandDeniedError extends Error {
  constructor(readonly argv: string[]) {
    super(`command denied by client policy: ${argv[0] ?? "(empty)"}`);
    this.name = "CommandDeniedError";
  }
}

export class OutputTooLargeError extends Error {
  constructor(
    readonly bytes: number,
    readonly maxBytes: number,
  ) {
    super(`output of ${bytes} bytes exceeds the ${maxBytes} byte client limit`);
    this.name = "OutputTooLargeError";
  }
}

/**
 * Client-side command gate, defense in depth behind daemon admission: deny
 * entries win, then an allow list, when present, restricts to its members.
 * Matching accepts either the full argv[0] or its basename.
 */
export function checkCommand(argv: string[], policy: CommandPolicy): void {
  const target = argv[0];
  if (target === undefined || target.length === 0) {
    throw new CommandDeniedError(argv);
  }
  const candidates = new Set([target, target.split("/").pop() ?? target]);
  const denied = (policy.deny ?? []).some((entry) => candidates.has(entry));
  if (denied) {
    throw new CommandDeniedError(argv);
  }
  const allowed = policy.allow ?? [];
  if (allowed.length > 0 && !allowed.some((entry) => candidates.has(entry))) {
    throw new CommandDeniedError(argv);
  }
}

const REDACTED = "[REDACTED]";

/**
 * Replace known secrets in text. Longest first so overlapping secrets redact
 * fully; empty values are skipped rather than matching everywhere.
 */
export function redactSecrets(text: string, secrets: Iterable<string>): string {
  const values = [...new Set(secrets)].filter((secret) => secret.length > 0);
  values.sort((a, b) => b.length - a.length);
  let redacted = text;
  for (const secret of values) {
    redacted = redacted.split(secret).join(REDACTED);
  }
  return redacted;
}

/** Throw when a payload exceeds a hard client-side byte cap. */
export function enforceOutputLimit(bytes: number, maxBytes: number): void {
  if (bytes > maxBytes) {
    throw new OutputTooLargeError(bytes, maxBytes);
  }
}
