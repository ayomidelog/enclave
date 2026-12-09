import fs from "node:fs";
import path from "node:path";

/** The connection fields an SDK reads from `enclave.toml`. */
export interface ConnectionFile {
  /** `[connection] socket`. */
  socket?: string;
  /** `[connection] mode`: `system`, `user`, or `ssh://...`. */
  mode?: string;
  /** `[project] name` (or `id`). */
  project?: string;
}

/**
 * Find and read the nearest `enclave.toml`, walking up from `startDir`.
 *
 * Only the `[connection]` (`socket`, `mode`) and `[project]` (`name`, `id`)
 * string values are read; everything else is ignored, so this is a small
 * subset parser rather than full TOML. Returns `undefined` when no file is
 * found. Throws when `[project] id` and `name` disagree, matching the CLI.
 */
export function readConnectionFile(startDir: string = process.cwd()): ConnectionFile | undefined {
  let directory = path.resolve(startDir);
  for (;;) {
    const candidate = path.join(directory, "enclave.toml");
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return parseConnectionFile(fs.readFileSync(candidate, "utf8"));
    }
    const parent = path.dirname(directory);
    if (parent === directory) return undefined;
    directory = parent;
  }
}

export function parseConnectionFile(text: string): ConnectionFile {
  const found: ConnectionFile & { projectId?: string; projectName?: string } = {};
  let section = "";
  for (const rawLine of text.split("\n")) {
    const line = stripComment(rawLine).trim();
    if (line === "") continue;
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch?.[1] !== undefined) {
      section = sectionMatch[1].trim();
      continue;
    }
    const valueMatch = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
    const key = valueMatch?.[1];
    const rawValue = valueMatch?.[2];
    if (key === undefined || rawValue === undefined) continue;
    const value = parseString(rawValue.trim());
    if (value === undefined) continue;
    if (section === "connection" && (key === "socket" || key === "mode")) {
      (found as Record<string, string>)[key] = value;
    } else if (section === "project" && (key === "name" || key === "id")) {
      if (key === "name") found.projectName = value;
      else found.projectId = value;
    }
  }
  if (
    found.projectId !== undefined &&
    found.projectName !== undefined &&
    found.projectId !== found.projectName
  ) {
    throw new Error(
      `project.id '${found.projectId}' and project.name '${found.projectName}' disagree; keep one`,
    );
  }
  const project = found.projectId ?? found.projectName;
  return {
    ...(found.socket !== undefined ? { socket: found.socket } : {}),
    ...(found.mode !== undefined ? { mode: found.mode } : {}),
    ...(project !== undefined ? { project } : {}),
  };
}

/** Cut a `#` comment starting outside a double-quoted string. */
function stripComment(line: string): string {
  let inString = false;
  let escaped = false;
  for (let index = 0; index < line.length; index++) {
    const char = line[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === "#") return line.slice(0, index);
  }
  return line;
}

/** Parse a double-quoted or literal TOML string; `undefined` for anything else. */
function parseString(raw: string): string | undefined {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    return raw
      .slice(1, -1)
      .replace(/\\(\\|"|n|t|r)/g, (_, escape: string) =>
        escape === "n" ? "\n" : escape === "t" ? "\t" : escape === "r" ? "\r" : escape,
      );
  }
  if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
    return raw.slice(1, -1);
  }
  return undefined;
}
