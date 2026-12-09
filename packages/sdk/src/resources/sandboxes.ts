import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { AggregateStats, Change, EnsureResult, ExecSetupOptions, Limits, MeshLinks, SandboxListItem, SandboxSpec, SandboxStatusReport, Services, SetupCommandResult } from "../types.js";
import { limitsBody, SandboxEnsureData } from "./common.js";
import { WorkspaceResource, WorkspacesResource } from "./workspaces.js";

/** Sandbox collection: list and create. */
export class SandboxesResource {
  constructor(private readonly transport: Transport) {}

  /** List every sandbox on the daemon. */
  async list(): Promise<SandboxListItem[]> {
    return this.transport.request<SandboxListItem[]>("GET", "/v1/sandboxes");
  }

  /** A handle for the named sandbox. */
  sandbox(name: string): SandboxResource {
    return new SandboxResource(this.transport, name);
  }

  /** Create the named sandbox from `spec` or converge it to match. */
  async ensure(
    name: string,
    spec: SandboxSpec = {},
  ): Promise<EnsureResult<SandboxStatusReport>> {
    return this.sandbox(name).ensure(spec);
  }
}

/** One sandbox: lifecycle plus its workspaces. */
export class SandboxResource {
  constructor(
    private readonly transport: Transport,
    readonly name: string,
  ) {}

  /** Read the sandbox record. */
  async get(): Promise<SandboxStatusReport> {
    return this.transport.request<SandboxStatusReport>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}`,
    );
  }

  /** Sandbox status (same report as `get()`). */
  async status(): Promise<SandboxStatusReport> {
    return this.get();
  }

  /** Aggregate stats over this sandbox's running workspaces. */
  async stats(): Promise<AggregateStats> {
    return this.transport.request<AggregateStats>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}/stats`,
    );
  }

  /**
   * Run one setup command in the sandbox rootfs (`chroot` + `/bin/sh -c`,
   * daemon-side). With `cacheSetup`, the daemon records the result under
   * a key computed from the sandbox and `setupCommands`; a repeat call
   * with the same list and index returns `cached: true` without running.
   */
  async execSetup(
    command: string,
    options: ExecSetupOptions = {},
  ): Promise<SetupCommandResult> {
    const body: Record<string, unknown> = { command };
    if (options.cacheSetup !== undefined) body["cache_setup"] = options.cacheSetup;
    if (options.setupCommands !== undefined) body["setup_commands"] = options.setupCommands;
    if (options.setupDigest !== undefined) body["setup_digest"] = options.setupDigest;
    if (options.setupIndex !== undefined) body["setup_index"] = options.setupIndex;
    return this.transport.request<SetupCommandResult>(
      "POST",
      `/v1/sandboxes/${segment(this.name)}/exec-setup`,
      body,
      newIdempotencyKey(),
    );
  }

  /** Run setup commands in order; see `execSetup`. */
  async execSetupCommands(
    commands: string[],
    options: { cacheSetup?: boolean } = {},
  ): Promise<SetupCommandResult[]> {
    const results: SetupCommandResult[] = [];
    for (const [index, command] of commands.entries()) {
      const callOptions: ExecSetupOptions = {
        setupCommands: commands,
        setupIndex: index,
      };
      if (options.cacheSetup !== undefined) callOptions.cacheSetup = options.cacheSetup;
      results.push(await this.execSetup(command, callOptions));
    }
    return results;
  }

  /** List this sandbox's workspaces as discoverable services. */
  async services(): Promise<Services> {
    return this.transport.request<Services>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}/services`,
    );
  }

  /** List this sandbox's mesh links. */
  async meshLinks(): Promise<MeshLinks> {
    return this.transport.request<MeshLinks>(
      "GET",
      `/v1/sandboxes/${segment(this.name)}/mesh/links`,
    );
  }

  /** Allow `from` to open `protocol` connections to `to` on `port`. */
  async meshAdd(
    from: string,
    to: string,
    port: number,
    protocol: string = "tcp",
  ): Promise<MeshLinks> {
    return this.transport.request<MeshLinks>(
      "POST",
      `/v1/sandboxes/${segment(this.name)}/mesh/links`,
      { from, to, port, protocol },
      newIdempotencyKey(),
    );
  }

  /** Remove a mesh link. */
  async meshRemove(
    from: string,
    to: string,
    port: number,
    protocol: string = "tcp",
  ): Promise<MeshLinks> {
    return this.transport.request<MeshLinks>(
      "DELETE",
      `/v1/sandboxes/${segment(this.name)}/mesh/links${query({ from, to, port, protocol })}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Create this sandbox from `spec` or converge it to match. */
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

  /**
   * Rebuild from scratch: delete, then ensure from `spec`. The explicit
   * composition (rather than a daemon-side rebuild) keeps the semantics
   * visible: a rebuild is a destroy followed by a converge.
   */
  async rebuild(spec: SandboxSpec = {}): Promise<EnsureResult<SandboxStatusReport>> {
    await this.delete();
    return this.ensure(spec);
  }

  /** Delete the sandbox and its workspaces. */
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

  /** Start a stopped sandbox. */
  async start(): Promise<unknown> {
    return this.action("start");
  }

  /** Stop a running sandbox. */
  async stop(): Promise<unknown> {
    return this.action("stop");
  }

  /** Freeze the sandbox cgroup in place. */
  async pause(): Promise<unknown> {
    return this.action("pause");
  }

  /** Thaw a paused sandbox. */
  async resume(): Promise<unknown> {
    return this.action("resume");
  }

  /** Change sandbox limits. */
  async resize(limits: Limits): Promise<unknown> {
    return this.action("resize", limitsBody(limits));
  }

  /** A handle for one workspace in this sandbox. */
  workspace(name: string): WorkspaceResource {
    return new WorkspaceResource(this.transport, this.name, name);
  }

  /** The workspace collection of this sandbox. */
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


/** Sandbox templates: named, reusable sandbox definitions built from a live sandbox. */
export class SandboxTemplatesResource {
  constructor(private readonly transport: Transport) {}

  /** List sandbox templates. */
  async list(): Promise<Record<string, unknown>[]> {
    return this.transport.request<Record<string, unknown>[]>(
      "GET",
      "/v1/sandbox-templates",
    );
  }

  /** Build (or rebuild) a template named `name` from sandbox `sandbox`. */
  async build(sandbox: string, name: string): Promise<unknown> {
    return this.transport.request("POST", "/v1/sandbox-templates", {
      sandbox,
      name,
    });
  }

  /** Remove a sandbox template by name. */
  async remove(name: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      `/v1/sandbox-templates/${segment(name)}`,
    );
  }
}
