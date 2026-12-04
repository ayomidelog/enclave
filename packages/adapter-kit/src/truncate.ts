export interface TruncateOptions {
  /** Keep at most this many bytes. Defaults to 64_000. */
  maxBytes?: number;
  /** Share of the budget kept from the head. Defaults to 0.75. */
  headRatio?: number;
}

/**
 * Cut text to a byte budget, keeping the head and the tail with a marker
 * between them so both the start of a command and its final lines survive.
 * Cutting is byte based to match the daemon's output accounting.
 */
export function truncateText(text: string, options: TruncateOptions = {}): string {
  const maxBytes = options.maxBytes ?? 64_000;
  if (Buffer.byteLength(text) <= maxBytes) return text;
  const ratio = Math.min(0.95, Math.max(0.05, options.headRatio ?? 0.75));
  const headBytes = Math.floor(maxBytes * ratio);
  const marker = (skipped: number): string => `\n…[truncated ${skipped} bytes]…\n`;
  // The marker length depends on the skipped count, so converge in two passes.
  const rough = marker(Buffer.byteLength(text) - maxBytes);
  const tailBytes = Math.max(0, maxBytes - headBytes - Buffer.byteLength(rough));
  const head = cutBytes(text, 0, headBytes);
  const tail =
    tailBytes === 0 ? "" : cutBytes(text, Buffer.byteLength(text) - tailBytes, tailBytes);
  const skipped = Buffer.byteLength(text) - Buffer.byteLength(head) - Buffer.byteLength(tail);
  return `${head}${marker(Math.max(0, skipped))}${tail}`;
}

function cutBytes(text: string, start: number, length: number): string {
  return Buffer.from(text).subarray(start, start + length).toString();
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
