import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { Change, EnsureResult, Limits, SandboxListItem, SandboxSpec, SandboxStatusReport } from "../types.js";
import { limitsBody, SandboxEnsureData } from "./common.js";
import { WorkspaceResource, WorkspacesResource } from "./workspaces.js";

export class SandboxesResource {
  constructor(private readonly transport: Transport) {}

  async list(): Promise<SandboxListItem[]> {
    return this.transport.request<SandboxListItem[]>("GET", "/v1/sandboxes");
  }

  sandbox(name: string): SandboxResource {
    return new SandboxResource(this.transport, name);
  }

  async ensure(
    name: string,
    spec: SandboxSpec = {},
  ): Promise<EnsureResult<SandboxStatusReport>> {
    return this.sandbox(name).ensure(spec);
  }
}

export class SandboxResource {
  constructor(
    private readonly transport: Transport,
    readonly name: string,
  ) {}

  async get(): Promise<SandboxStatusReport> {
    return this.transport.request<SandboxStatusReport>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}`,
    );
  }

  async ensure(spec: SandboxSpec = {}): Promise<EnsureResult<SandboxStatusReport>> {
    const body: Record<string, unknown> = {
      ...limitsBody(spec.limits),
      start: spec.start ?? true,
    };
    if (spec.suite !== undefined) body["suite"] = spec.suite;
    if (spec.mirror !== undefined) body["mirror"] = spec.mirror;
    if (spec.bootstrapMethod !== undefined) body["bootstrap_method"] = spec.bootstrapMethod;
    if (spec.image !== undefined) body["image"] = spec.image;
    if (spec.maxRunningWorkspaces !== undefined) {
      body["max_running_workspaces"] = spec.maxRunningWorkspaces;
    }
    const data = await this.transport.request<SandboxEnsureData>(
      "PUT",
      `/v1/sandboxes/${segment(this.name)}`,
      body,
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
    return { value: data.sandbox, changed: data.changed, changes: data.changes };
  }

  async delete(options: { waitForLeasesMs?: number } = {}): Promise<{ changed: boolean }> {
    const body =
      options.waitForLeasesMs === undefined
        ? undefined
        : { wait_for_leases_ms: options.waitForLeasesMs };
    const data = await this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/sandboxes/${segment(this.name)}`,
      body,
      newIdempotencyKey(),
    );
    return { changed: Boolean(data["changed"] ?? true) };
  }

  async start(): Promise<unknown> {
    return this.action("start");
  }

  async stop(): Promise<unknown> {
    return this.action("stop");
  }

  async pause(): Promise<unknown> {
    return this.action("pause");
  }

  async resume(): Promise<unknown> {
    return this.action("resume");
  }

  async resize(limits: Limits): Promise<unknown> {
    return this.action("resize", limitsBody(limits));
  }

  workspace(name: string): WorkspaceResource {
    return new WorkspaceResource(this.transport, this.name, name);
  }

  workspaces(): WorkspacesResource {
    return new WorkspacesResource(this.transport, this.name);
  }

  private async action(action: string, body: Record<string, unknown> = {}): Promise<unknown> {
    return this.transport.request(
      "POST",
      `/v1/sandboxes/${segment(this.name)}/${action}`,
      body,
      newIdempotencyKey(),
    );
  }
}
