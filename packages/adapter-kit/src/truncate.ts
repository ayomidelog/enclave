export interface TruncateOptions {
  /** Keep at most this many bytes. Defaults to 64_000. */
  maxBytes?: number;
  /** Share of the budget kept from the head. Defaults to 0.75. */
  headRatio?: number;
}

/**
 * Cut text to a byte budget, keeping the head and the tail with a marker
 * between them so both the start of a command and its final lines survive.
 * Cutting is byte based to match the daemon's output accounting, and never
 * splits a code point. Marker space is reserved up front, so the result is
 * always within budget.
 */
export function truncateText(text: string, options: TruncateOptions = {}): string {
  const maxBytes = Math.max(1, options.maxBytes ?? 64_000);
  const total = Buffer.byteLength(text);
  if (total <= maxBytes) return text;
  const ratio = Math.min(0.95, Math.max(0.05, options.headRatio ?? 0.75));
  // The skipped count only shrinks from here, so this marker is the longest
  // possible one and reserving it keeps the result within budget.
  const reserved = Buffer.byteLength(marker(total));
  const budget = Math.max(0, maxBytes - reserved);
  const head = headByBytes(text, Math.floor(budget * ratio));
  const tail = tailByBytes(text, budget - Buffer.byteLength(head));
  const skipped = total - Buffer.byteLength(head) - Buffer.byteLength(tail);
  const marked = `${head}${marker(Math.max(0, skipped))}${tail}`;
  // A budget smaller than the marker itself cannot keep any content; cut the
  // marker rather than exceed the budget.
  return Buffer.byteLength(marked) <= maxBytes ? marked : headByBytes(marked, maxBytes);
}

function marker(skipped: number): string {
  return `\n…[truncated ${skipped} bytes]…\n`;
}

function headByBytes(text: string, budget: number): string {
  let bytes = 0;
  let end = 0;
  for (const char of text) {
    const size = Buffer.byteLength(char);
    if (bytes + size > budget) break;
    bytes += size;
    end += char.length;
  }
  return text.slice(0, end);
}

function tailByBytes(text: string, budget: number): string {
  const chars = Array.from(text);
  let bytes = 0;
  let start = chars.length;
  for (let index = chars.length - 1; index >= 0; index -= 1) {
    const size = Buffer.byteLength(chars[index] ?? "");
    if (bytes + size > budget) break;
    bytes += size;
    start = index;
  }
  return chars.slice(start).join("");
}

export interface TruncatedExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

/** Truncate an exec result's streams for display to a model or a log. */
export function truncateExecResult(
  result: { exitCode: number; stdout: string | Buffer; stderr: string | Buffer },
  options: TruncateOptions = {},
): TruncatedExecResult {
  const stdout = result.stdout.toString();
  const stderr = result.stderr.toString();
  const cutStdout = truncateText(stdout, options);
  const cutStderr = truncateText(stderr, options);
  return {
    exitCode: result.exitCode,
    stdout: cutStdout,
    stderr: cutStderr,
    truncated: cutStdout !== stdout || cutStderr !== stderr,
  };
}
