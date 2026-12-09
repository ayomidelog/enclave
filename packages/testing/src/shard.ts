import type { WorkspaceResource } from "@enclave/sdk";

export interface ShardTemplate {
  name: string;
  version: string;
}

export interface ShardOptions {
  sandbox: string;
  template: ShardTemplate;
  count: number;
  prefix?: string;
  concurrency?: number;
}

export interface Shard {
  name: string;
  workspace: WorkspaceResource;
}

export interface ShardDisposer {
  shards: Shard[];
  dispose(): Promise<void>;
}

interface ShardTemplates {
  instantiate(
    name: string,
    version: string,
    spec: { sandbox: string; workspace: string },
  ): Promise<unknown>;
}

interface ShardSandbox {
  workspace(name: string): WorkspaceResource;
}

export interface ShardClient {
  templates: ShardTemplates;
  sandbox(name: string): ShardSandbox;
}

export async function shardWorkspaces(
  client: ShardClient,
  options: ShardOptions,
): Promise<ShardDisposer> {
  const prefix = options.prefix ?? "shard";
  const concurrency = Math.max(1, options.concurrency ?? 4);
  const names = Array.from(
    { length: options.count },
    (_, index) => `${prefix}-${index}`,
  );
  const shards: Shard[] = new Array(names.length);
  let next = 0;
  async function worker(): Promise<void> {
    while (next < names.length) {
      const index = next++;
      const name = names[index];
      if (name === undefined) continue;
      await client.templates.instantiate(
        options.template.name,
        options.template.version,
        { sandbox: options.sandbox, workspace: name },
      );
      shards[index] = {
        name,
        workspace: client.sandbox(options.sandbox).workspace(name),
      };
    }
  }
  const workers = Array.from(
    { length: Math.min(concurrency, names.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return {
    shards,
    async dispose(): Promise<void> {
      for (const shard of shards) {
        try {
          await shard.workspace.delete();
        } catch {
          continue;
        }
      }
    },
  };
}
