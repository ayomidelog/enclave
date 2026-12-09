import type { JsonSchema, ToolDefinition } from "@enclave/adapter-kit";

/**
 * Convert tool definitions to framework-native tools. The framework factory
 * is injected so this package takes no dependency on any agent framework;
 * the shapes below match the `ai` package's `tool()` and LangChain's
 * `DynamicStructuredTool` closely enough that the documented call works
 * unchanged.
 */

export interface VercelToolOptions {
  description: string;
  inputSchema: JsonSchema;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

/** Wrap each definition with the `ai` package's `tool()` factory. */
export function toVercelTools<T>(
  tools: ToolDefinition[],
  factory: (options: VercelToolOptions) => T,
): Record<string, T> {
  const bound: Record<string, T> = {};
  for (const tool of tools) {
    bound[tool.name] = factory({
      description: tool.description,
      inputSchema: tool.inputSchema,
      execute: (args) => tool.run(args),
    });
  }
  return bound;
}

export interface LangChainToolOptions {
  name: string;
  description: string;
  schema: JsonSchema;
  func: (args: Record<string, unknown>) => Promise<unknown>;
}

/** Wrap each definition with LangChain's `DynamicStructuredTool` constructor. */
export function toLangChainTools<T>(
  tools: ToolDefinition[],
  construct: (options: LangChainToolOptions) => T,
): T[] {
  return tools.map((tool) =>
    construct({
      name: tool.name,
      description: tool.description,
      schema: tool.inputSchema,
      func: (args) => tool.run(args),
    }),
  );
}
