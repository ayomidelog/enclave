export interface JsonSchemaProperty {
  type: "string" | "number" | "boolean" | "array" | "object";
  description?: string;
  default?: unknown;
  items?: JsonSchemaProperty;
  enum?: string[];
}

export interface JsonSchema {
  type: "object";
  required?: string[];
  properties: Record<string, JsonSchemaProperty>;
}

export function stringProp(description: string, options: { default?: string } = {}): JsonSchemaProperty {
  return {
    type: "string",
    description,
    ...(options.default === undefined ? {} : { default: options.default }),
  };
}

export function numberProp(description: string): JsonSchemaProperty {
  return { type: "number", description };
}

export function booleanProp(description: string, defaultValue?: boolean): JsonSchemaProperty {
  return {
    type: "boolean",
    description,
    ...(defaultValue === undefined ? {} : { default: defaultValue }),
  };
}

export function arrayProp(description: string, items: JsonSchemaProperty): JsonSchemaProperty {
  return { type: "array", description, items };
}

export function objectSchema(
  properties: Record<string, JsonSchemaProperty>,
  required: string[] = [],
): JsonSchema {
  return {
    type: "object",
    ...(required.length === 0 ? {} : { required }),
    properties,
  };
}

/** The workspace operations a tool runs against, satisfied by the SDK. */
export interface ToolWorkspace {
  exec(
    argv: string[],
    options?: { cwd?: string; timeoutMs?: number },
  ): Promise<{ exitCode: number; stdout: Buffer | string; stderr: Buffer | string }>;
  readFile(path: string): Promise<Buffer>;
  writeFile(path: string, content: Buffer): Promise<void>;
  listFiles(path: string, recursive?: boolean): Promise<unknown[]>;
  createSnapshot(name?: string): Promise<unknown>;
  restoreSnapshot(name: string): Promise<unknown>;
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: JsonSchema;
  run(args: Record<string, unknown>): Promise<unknown>;
}

function arg(args: Record<string, unknown>, name: string): unknown {
  return args[name];
}

function requiredArg(args: Record<string, unknown>, name: string, what: string): string {
  const value = arg(args, name);
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`'${name}' must be a non-empty ${what}`);
  }
  return value;
}

function optionalString(args: Record<string, unknown>, name: string): string | undefined {
  const value = arg(args, name);
  return typeof value === "string" ? value : undefined;
}

function optionalNumber(args: Record<string, unknown>, name: string): number | undefined {
  const value = arg(args, name);
  return typeof value === "number" ? value : undefined;
}

/**
 * Tool definitions generated from one schema source, so MCP servers and
 * framework shims share names, shapes, and validation instead of
 * re-declaring them per adapter.
 */
export function workspaceTools(workspace: ToolWorkspace): ToolDefinition[] {
  return [
    {
      name: "exec",
      description: "Run a command in the workspace and return its captured output.",
      inputSchema: objectSchema(
        {
          argv: arrayProp("Command and arguments.", { type: "string" }),
          cwd: stringProp("Working directory.", { default: "/home" }),
          timeout_ms: numberProp("Timeout in milliseconds."),
        },
        ["argv"],
      ),
      async run(args) {
        const argv = arg(args, "argv");
        if (!Array.isArray(argv) || !argv.every((item) => typeof item === "string")) {
          throw new Error("'argv' must be an array of strings");
        }
        const cwd = optionalString(args, "cwd");
        const timeoutMs = optionalNumber(args, "timeout_ms");
        return workspace.exec(argv as string[], {
          ...(cwd === undefined ? {} : { cwd }),
          ...(timeoutMs === undefined ? {} : { timeoutMs }),
        });
      },
    },
    {
      name: "read_file",
      description: "Read a file in the workspace as text.",
      inputSchema: objectSchema({ path: stringProp("Workspace-relative path.") }, ["path"]),
      async run(args) {
        return (await workspace.readFile(requiredArg(args, "path", "string"))).toString();
      },
    },
    {
      name: "write_file",
      description: "Write text to a file in the workspace.",
      inputSchema: objectSchema(
        {
          path: stringProp("Workspace-relative path."),
          content: stringProp("File content."),
        },
        ["path", "content"],
      ),
      async run(args) {
        await workspace.writeFile(
          requiredArg(args, "path", "string"),
          Buffer.from(requiredArg(args, "content", "string")),
        );
        return "written";
      },
    },
    {
      name: "list_files",
      description: "List files under a directory in the workspace.",
      inputSchema: objectSchema(
        {
          path: stringProp("Workspace-relative path."),
          recursive: booleanProp("Recurse into subdirectories.", false),
        },
        ["path"],
      ),
      async run(args) {
        return workspace.listFiles(
          requiredArg(args, "path", "string"),
          arg(args, "recursive") === true,
        );
      },
    },
    {
      name: "snapshot",
      description: "Create a workspace snapshot.",
      inputSchema: objectSchema({ name: stringProp("Snapshot name.") }),
      async run(args) {
        return workspace.createSnapshot(optionalString(args, "name"));
      },
    },
    {
      name: "restore",
      description: "Restore a workspace snapshot.",
      inputSchema: objectSchema({ snapshot: stringProp("Snapshot name.") }, ["snapshot"]),
      async run(args) {
        return workspace.restoreSnapshot(requiredArg(args, "snapshot", "string"));
      },
    },
  ];
}

export function toolNamed(tools: ToolDefinition[], name: string): ToolDefinition {
  const found = tools.find((tool) => tool.name === name);
  if (found === undefined) {
    throw new Error(`unknown tool ${name}`);
  }
  return found;
}
