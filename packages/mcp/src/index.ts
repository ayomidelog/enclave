#!/usr/bin/env node
import { createInterface } from "node:readline";
import { Enclave, EnclaveError } from "@enclave/sdk";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const TOOLS = [
  {
    name: "workspace_create",
    description: "Create or converge an Enclave workspace and start it.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        workspace_dir: { type: "string" },
        memory_mb: { type: "number" },
        disk_mb: { type: "number" },
        ports: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "workspace_destroy",
    description: "Destroy a workspace and its files.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace"],
      properties: { sandbox: { type: "string" }, workspace: { type: "string" } },
    },
  },
  {
    name: "exec",
    description: "Run a command in a workspace and return its captured output.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace", "argv"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        argv: { type: "array", items: { type: "string" } },
        cwd: { type: "string", default: "/home" },
        timeout_ms: { type: "number" },
      },
    },
  },
  {
    name: "read_file",
    description: "Read a file under /home in a workspace as text.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace", "path"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        path: { type: "string" },
      },
    },
  },
  {
    name: "write_file",
    description: "Write text to a file under /home in a workspace.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace", "path", "content"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        path: { type: "string" },
        content: { type: "string" },
      },
    },
  },
  {
    name: "snapshot",
    description: "Create a workspace snapshot.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        name: { type: "string" },
      },
    },
  },
  {
    name: "restore",
    description: "Restore a workspace snapshot.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace", "snapshot"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        snapshot: { type: "string" },
      },
    },
  },
  {
    name: "logs",
    description: "Read captured workspace command logs.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        tail: { type: "number" },
      },
    },
  },
  {
    name: "stats",
    description: "Read a workspace resource snapshot.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace"],
      properties: { sandbox: { type: "string" }, workspace: { type: "string" } },
    },
  },
  {
    name: "list_files",
    description: "List files under a directory in a workspace.",
    inputSchema: {
      type: "object",
      required: ["sandbox", "workspace", "path"],
      properties: {
        sandbox: { type: "string" },
        workspace: { type: "string" },
        path: { type: "string" },
        recursive: { type: "boolean", default: false },
      },
    },
  },
] as const;

export class McpServer {
  private enclave: Enclave | undefined;

  async connect(): Promise<Enclave> {
    if (this.enclave === undefined) {
      this.enclave = await Enclave.connect();
    }
    return this.enclave;
  }

  async handle(request: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    const id = request.id ?? null;
    if (request.method === "notifications/initialized") {
      return null;
    }
    try {
      switch (request.method) {
        case "initialize":
          return ok(id, {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {}, resources: {} },
            serverInfo: { name: "enclave", version: "0.1.0" },
          });
        case "ping":
          return ok(id, {});
        case "tools/list":
          return ok(id, { tools: TOOLS });
        case "resources/list":
          return ok(id, { resources: await this.listResources() });
        case "resources/read":
          return ok(id, await this.readResource(request.params ?? {}));
        case "tools/call":
          return ok(id, await this.callTool(request.params ?? {}));
        default:
          return error(id, -32601, `unknown method ${request.method}`);
      }
    } catch (caught) {
      if (caught instanceof EnclaveError) {
        return error(id, -32000, caught.message, {
          code: caught.code,
          retryable: caught.retryable,
          operationId: caught.operationId,
        });
      }
      return error(id, -32603, caught instanceof Error ? caught.message : String(caught));
    }
  }

  private async listResources(): Promise<unknown[]> {
    const enclave = await this.connect();
    const resources = [];
    for (const sandbox of await enclave.sandboxes.list()) {
      for (const workspace of await enclave.sandbox(sandbox.name).workspaces().list()) {
        const base = `enclave://${encodeURIComponent(sandbox.name)}/${encodeURIComponent(workspace.name)}`;
        resources.push({
          uri: `${base}/logs`,
          name: `${sandbox.name}/${workspace.name} logs`,
          mimeType: "application/json",
        });
        resources.push({
          uri: `${base}/stats`,
          name: `${sandbox.name}/${workspace.name} stats`,
          mimeType: "application/json",
        });
      }
    }
    return resources;
  }

  private async readResource(params: Record<string, unknown>): Promise<unknown> {
    const uri = String(params["uri"] ?? "");
    if (!uri.startsWith("enclave://")) {
      throw new Error("resource uri must start with enclave://");
    }
    const parts = uri.slice("enclave://".length).split("/");
    if (parts.length !== 3) {
      throw new Error("resource uri must name a sandbox, workspace, and resource");
    }
    const sandbox = decodeURIComponent(parts[0] ?? "");
    const workspace = decodeURIComponent(parts[1] ?? "");
    const kind = parts[2] ?? "";
    const ws = (await this.connect()).sandbox(sandbox).workspace(workspace);
    const text =
      kind === "logs"
        ? JSON.stringify(await ws.logs())
        : kind === "stats"
          ? JSON.stringify(await ws.stats(), null, 2)
          : undefined;
    if (text === undefined) {
      throw new Error(`unknown resource kind ${kind}`);
    }
    return { contents: [{ uri, mimeType: "application/json", text }] };
  }

  private async callTool(params: Record<string, unknown>): Promise<unknown> {
    const name = String(params["name"] ?? "");
    const args = (params["arguments"] as Record<string, unknown> | undefined) ?? {};
    const sandbox = requiredString(args, "sandbox");
    const workspace = requiredString(args, "workspace");
    const enclave = await this.connect();
    const ws = enclave.sandbox(sandbox).workspace(workspace);

    switch (name) {
      case "workspace_create": {
        // The daemon requires an existing running sandbox for creates.
        await enclave.sandbox(sandbox).ensure({});
        const limits: { memoryMb?: number; diskMb?: number } = {};
        if (typeof args["memory_mb"] === "number") {
          limits.memoryMb = args["memory_mb"];
        }
        if (typeof args["disk_mb"] === "number") {
          limits.diskMb = args["disk_mb"];
        }
        const ensured = await ws.ensure({
          ...(typeof args["workspace_dir"] === "string"
            ? { workspaceDir: args["workspace_dir"] }
            : {}),
          ...(Object.keys(limits).length > 0 ? { limits } : {}),
          ...(Array.isArray(args["ports"]) ? { ports: args["ports"] as string[] } : {}),
        });
        return textResult(`workspace ${workspace} is ${ensured.value.status}`);
      }
      case "workspace_destroy": {
        await ws.delete();
        return textResult(`workspace ${workspace} destroyed`);
      }
      case "exec": {
        const argv = args["argv"];
        if (!Array.isArray(argv) || !argv.every((item) => typeof item === "string")) {
          throw new Error("'argv' must be an array of strings");
        }
        const result = await ws.exec(argv as string[], {
          cwd: typeof args["cwd"] === "string" ? args["cwd"] : "/home",
          ...(typeof args["timeout_ms"] === "number" ? { timeoutMs: args["timeout_ms"] } : {}),
        });
        return textResult(
          `exit_code=${result.exitCode}\nstdout:\n${result.stdout.toString()}\nstderr:\n${result.stderr.toString()}`,
          result.exitCode !== 0,
        );
      }
      case "read_file":
        return textResult((await ws.files.read(requiredString(args, "path"))).toString());
      case "write_file":
        await ws.files.write(
          requiredString(args, "path"),
          Buffer.from(requiredString(args, "content")),
        );
        return textResult("written");
      case "snapshot": {
        const name = typeof args["name"] === "string" ? args["name"] : undefined;
        return textResult(JSON.stringify(await ws.snapshots.create(name), null, 2));
      }
      case "restore":
        return textResult(
          JSON.stringify(
            await ws.snapshots.restore(requiredString(args, "snapshot")),
            null,
            2,
          ),
        );
      case "logs":
        return textResult(
          JSON.stringify(
            await ws.logs(
              typeof args["tail"] === "number" ? { tail: args["tail"] } : {},
            ),
            null,
            2,
          ),
        );
      case "stats":
        return textResult(JSON.stringify(await ws.stats(), null, 2));
      case "list_files": {
        const entries = await ws.files.list(
          requiredString(args, "path"),
          args["recursive"] === true,
        );
        return textResult(JSON.stringify(entries, null, 2));
      }
      default:
        throw new Error(`unknown tool ${name}`);
    }
  }
}

function ok(id: string | number | null, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function error(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, ...(data === undefined ? {} : { data }) } };
}

function textResult(text: string, isError = false): unknown {
  return { content: [{ type: "text", text }], isError };
}

function requiredString(args: Record<string, unknown>, name: string): string {
  const value = args[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`'${name}' must be a non-empty string`);
  }
  return value;
}

async function main(): Promise<void> {
  const server = new McpServer();
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    let request: JsonRpcRequest;
    try {
      request = JSON.parse(trimmed) as JsonRpcRequest;
    } catch (caught) {
      process.stdout.write(
        `${JSON.stringify(error(null, -32700, `invalid JSON: ${String(caught)}`))}\n`,
      );
      continue;
    }
    const response = await server.handle(request);
    if (response !== null) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((caught) => {
    process.stderr.write(`${caught instanceof Error ? caught.stack : String(caught)}\n`);
    process.exit(1);
  });
}
