import { openFrameStream, type FrameStream } from "../frame-stream.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { Template } from "../types.js";

/** Global network surface: lists, learn, profiles, CA, layers, reports. */
export class NetworkResource {
  constructor(private readonly transport: Transport) {}

  /** List known lists. */
  async listCatalog(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/lists");
  }

  /** Read one list with its versions and channels. */
  async listShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/lists/${segment(name)}`,
    );
  }

  /** Create a list from inline text or a file. */
  async listCreate(spec: {
    name: string;
    format?: string;
    text: string;
    strict?: boolean;
    feed?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/lists",
      {
        name: spec.name,
        ...(spec.format === undefined ? {} : { format: spec.format }),
        text: spec.text,
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
        ...(spec.feed === undefined ? {} : { feed: spec.feed }),
      },
      newIdempotencyKey(),
    );
  }

  /** Append or remove entries, creating a version. */
  async listUpdate(
    name: string,
    spec: { format?: string; text: string; strict?: boolean },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/versions`,
      {
        ...(spec.format === undefined ? {} : { format: spec.format }),
        text: spec.text,
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
      },
      newIdempotencyKey(),
    );
  }

  /** Read entries of one version. */
  async listEntries(
    name: string,
    spec: { add?: string[]; remove?: string[]; strict?: boolean },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/entries`,
      {
        ...(spec.add === undefined ? {} : { add: spec.add }),
        ...(spec.remove === undefined ? {} : { remove: spec.remove }),
        ...(spec.strict === undefined ? {} : { strict: spec.strict }),
      },
      newIdempotencyKey(),
    );
  }

  /** Point a channel at a version. */
  async listChannel(name: string, spec: { channel: string; version: string }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/channels`,
      { channel: spec.channel, version: spec.version },
      newIdempotencyKey(),
    );
  }

  /** Refresh feed-backed lists now. */
  async listRefresh(name?: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/lists/refresh",
      name === undefined ? {} : { name },
      newIdempotencyKey(),
    );
  }

  /** Delete a list or one version. */
  async listDelete(name: string, version?: string): Promise<Record<string, unknown>> {
    const path =
      version === undefined
        ? `/v1/network/lists/${segment(name)}`
        : `/v1/network/lists/${segment(name)}/versions/${segment(version)}`;
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      path,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Show what one workspace was observed using. */
  async learnShow(spec: {
    workspace: string;
    sandbox?: string;
    top?: number;
    limit?: number;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/learn${query({ workspace: spec.workspace, sandbox: spec.sandbox, top: spec.top, limit: spec.limit })}`,
    );
  }

  /** Generate candidate rules from observations. */
  async learnGenerate(spec: {
    workspace: string;
    sandbox?: string;
    verdict?: string;
    minHits?: number;
    top?: number;
    limit?: number;
    granularity?: "host" | "registrable-domain" | "url-prefix";
    merge?: number;
    exclude?: string[];
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/learn/generate${query({ workspace: spec.workspace, sandbox: spec.sandbox, verdict: spec.verdict, min_hits: spec.minHits, top: spec.top, limit: spec.limit, granularity: spec.granularity, merge: spec.merge, exclude: spec.exclude === undefined ? undefined : spec.exclude.join(",") })}`,
    );
  }

  /** List saved profiles. */
  async profileCatalog(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/profiles");
  }

  /** Read one profile. */
  async profileShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/profiles/${segment(name)}`,
    );
  }

  /** Save a profile under `name`. */
  async profileSet(
    name: string,
    spec: { description?: string; lists: Record<string, unknown>[] },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/network/profiles/${segment(name)}`,
      {
        ...(spec.description === undefined ? {} : { description: spec.description }),
        lists: spec.lists,
      },
      newIdempotencyKey(),
    );
  }

  /** Delete a profile. */
  async profileDelete(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/network/profiles/${segment(name)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  /** Read the interception CA bundle and fingerprint. */
  async caShow(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/ca${query({ project })}`,
    );
  }

  /** Daemon-wide network counters. */
  async stats(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/stats");
  }

  /** Read the system governance layer. */
  async systemLayerShow(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      "/v1/network/layers/system",
    );
  }

  /** Replace the system governance layer. */
  async systemLayerSet(
    layer: Record<string, unknown>,
    options: { reason?: string; approvedBy?: number } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      "/v1/network/layers/system",
      {
        layer,
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  /** Clear the system governance layer. */
  async systemLayerClear(options: { reason?: string; approvedBy?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      "/v1/network/layers/system",
      {
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  /** Check a policy without storing it. */
  async validate(policy: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/validate",
      { policy },
      newIdempotencyKey(),
    );
  }

  /** Explain one request against a policy. */
  async explain(spec: {
    policy: Record<string, unknown>;
    target: string;
    method?: string;
    port?: number;
    ip?: string;
    tier?: string;
  }): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/explain",
      {
        policy: spec.policy,
        target: spec.target,
        ...(spec.method === undefined ? {} : { method: spec.method }),
        ...(spec.port === undefined ? {} : { port: spec.port }),
        ...(spec.ip === undefined ? {} : { ip: spec.ip }),
        ...(spec.tier === undefined ? {} : { tier: spec.tier }),
      },
      newIdempotencyKey(),
    );
  }

  /** Decision log entries with filters. */
  async log(
    options: {
      sandbox?: string;
      workspace?: string;
      verdict?: "allow" | "deny" | "would_deny";
      name?: string;
      since?: string;
      sinceSeq?: number;
      limit?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/log${query({ sandbox: options.sandbox, workspace: options.workspace, verdict: options.verdict, name: options.name, since: options.since, since_seq: options.sinceSeq, limit: options.limit })}`,
    );
  }

  /** Aggregate decision counts. */
  /** Stream decision-log entries (framed) instead of polling `logs`. */
  streamLog(
    options: {
      verdict?: "allow" | "deny" | "would_deny";
      name?: string;
      since?: string;
      sinceSeq?: number;
      signal?: AbortSignal;
    } = {},
  ): Promise<FrameStream> {
    const suffix = query({
      verdict: options.verdict,
      name: options.name,
      since: options.since,
      since_seq: options.sinceSeq,
    });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `/v1/network/log/stream${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  async summary(options: { sandbox?: string; workspace?: string; top?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/summary${query({ sandbox: options.sandbox, workspace: options.workspace, top: options.top })}`,
    );
  }

  /** Aggregate report, JSON or CSV. */
  async report(options: {
    sandbox?: string;
    workspace?: string;
    since?: string;
    top?: number;
  } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/report${query({ sandbox: options.sandbox, workspace: options.workspace, since: options.since, top: options.top })}`,
    );
  }

  /** Diff two refs of one list. */
  async listDiff(name: string, from = "stable", to = "stable"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/lists/${segment(name)}/diff${query({ from, to })}`,
    );
  }

  /** Point a channel back at an older version. */
  async listRollback(name: string, version: string, channel?: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      `/v1/network/lists/${segment(name)}/rollback`,
      {
        version,
        ...(channel === undefined ? {} : { channel }),
      },
      newIdempotencyKey(),
    );
  }

  /** List shipped policy presets. */
  async presets(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/presets");
  }

  /** Read one preset bundle. */
  async presetShow(name: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/presets/${segment(name)}`,
    );
  }

  /** Deny a target now with an audit reason. */
  async block(target: string, options: { reason?: string; approvedBy?: number } = {}): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/block",
      {
        target,
        ...(options.reason === undefined ? {} : { reason: options.reason }),
        ...(options.approvedBy === undefined ? {} : { approved_by: options.approvedBy }),
      },
      newIdempotencyKey(),
    );
  }

  /** List configured feeds and their state. */
  async feeds(): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>("GET", "/v1/network/feeds");
  }

  /** Attach a feed config to a list. */
  async feedSet(list: string, feed: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/feeds",
      { list, feed },
      newIdempotencyKey(),
    );
  }

  /** Provision the interception CA. */
  async caInit(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca",
      { project },
      newIdempotencyKey(),
    );
  }

  /** Rotate the interception CA. */
  async caRotate(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/rotate",
      { project },
      newIdempotencyKey(),
    );
  }

  /** CA validity, issuer, and attachment state. */
  async caStatus(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/ca/status${query({ project })}`,
    );
  }

  /** Attach a workspace to the CA trust. */
  async caAttach(sandbox: string, workspace: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/attach",
      { sandbox, workspace },
      newIdempotencyKey(),
    );
  }

  /** Detach a workspace from the CA trust. */
  async caDetach(sandbox: string, workspace: string): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "POST",
      "/v1/network/ca/detach",
      { sandbox, workspace },
      newIdempotencyKey(),
    );
  }

  /** Read a project's allow ceiling. */
  async ceilingGet(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/projects/${segment(project)}/ceiling`,
    );
  }

  /** Set a project's allow ceiling. */
  async ceilingSet(
    project: string,
    ceiling: {
      denied_presets?: string[];
      deny_default_allow?: boolean;
      allow_domains?: string[];
      allow_cidrs?: string[];
    },
  ): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/projects/${segment(project)}/ceiling`,
      ceiling,
      newIdempotencyKey(),
    );
  }

  /** Read one project's governance layer. */
  async projectLayerShow(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "GET",
      `/v1/network/layers/project${query({ project })}`,
    );
  }

  /** Replace one project's governance layer. */
  async projectLayerSet(project: string, layer: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "PUT",
      `/v1/network/layers/project${query({ project })}`,
      { layer },
      newIdempotencyKey(),
    );
  }

  /** Clear one project's governance layer. */
  async projectLayerClear(project = "default"): Promise<Record<string, unknown>> {
    return this.transport.request<Record<string, unknown>>(
      "DELETE",
      `/v1/network/layers/project${query({ project })}`,
      undefined,
      newIdempotencyKey(),
    );
  }
}
