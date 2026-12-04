import {
  checkCommand,
  redactSecrets,
  truncateText,
  workspaceTools,
} from "@enclave/adapter-kit";
import type {
  CommandPolicy,
  ToolDefinition,
  ToolWorkspace,
  TruncateOptions,
} from "@enclave/adapter-kit";
import type { WorkspaceResource } from "@enclave/sdk";

export interface AgentToolOptions {
  /** Client-side command gate applied to exec. */
  commandPolicy?: CommandPolicy;
  /** Truncate tool text output to this budget. */
  truncate?: TruncateOptions;
  /** Secrets redacted from tool output. */
  secrets?: string[];
}

/**
 * The workspace tools bound to one SDK workspace, with the agent-facing
 * safety helpers applied: exec goes through the command policy, and text
 * results are truncated and redacted before they reach the model.
 */
export function agentTools(
  workspace: WorkspaceResource,
  options: AgentToolOptions = {},
): ToolDefinition[] {
  const inner: ToolWorkspace = {
    exec: (argv, execOptions) =>
      workspace.exec(argv, {
        ...(execOptions?.cwd === undefined ? {} : { cwd: execOptions.cwd }),
        ...(execOptions?.timeoutMs === undefined ? {} : { timeoutMs: execOptions.timeoutMs }),
      }),
    readFile: (path) => workspace.files.read(path),
    writeFile: (path, content) => workspace.files.write(path, content).then(() => undefined),
    listFiles: (path, recursive) => workspace.files.list(path, recursive),
    createSnapshot: (name) => workspace.snapshots.create(name),
    restoreSnapshot: (name) => workspace.snapshots.restore(name),
  };
  return workspaceTools(inner).map((tool) => {
    if (tool.name !== "exec") {
      return withTextSafety(tool, options);
    }
    const gated: ToolDefinition = {
      ...tool,
      async run(args) {
        const argv = args["argv"];
        if (!Array.isArray(argv) || !argv.every((item) => typeof item === "string")) {
          throw new Error("'argv' must be an array of strings");
        }
        if (options.commandPolicy !== undefined) {
          checkCommand(argv as string[], options.commandPolicy);
        }
        const result = (await tool.run(args)) as {
          exitCode: number;
          stdout: Buffer;
          stderr: Buffer;
        };
        const text =
          `exit_code=${result.exitCode}\nstdout:\n${result.stdout.toString()}\nstderr:\n${result.stderr.toString()}`;
        return shapeText(text, options);
      },
    };
    return gated;
  });
}

function withTextSafety(tool: ToolDefinition, options: AgentToolOptions): ToolDefinition {
  return {
    ...tool,
    async run(args) {
      const result = await tool.run(args);
      if (typeof result !== "string") return result;
      return shapeText(result, options);
    },
  };
}

function shapeText(text: string, options: AgentToolOptions): string {
  const cut = options.truncate === undefined ? text : truncateText(text, options.truncate);
  return options.secrets === undefined ? cut : redactSecrets(cut, options.secrets);
}
