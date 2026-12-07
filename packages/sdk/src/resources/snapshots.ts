import { openFrameStream } from "../frame-stream.js";
import type { FrameStream } from "../frame-stream.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";

export class SnapshotsResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}/snapshots`;
  }

  async list(): Promise<unknown[]> {
    return this.transport.request<unknown[]>("GET", this.base);
  }

  async create(name?: string): Promise<unknown> {
    return this.transport.request("POST", this.base, { name }, newIdempotencyKey());
  }

  async restore(name: string): Promise<unknown> {
    return this.transport.request(
      "POST",
      `${this.base}/${segment(name)}/restore`,
      { snapshot: name },
      newIdempotencyKey(),
    );
  }

  async delete(name: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      `${this.base}/${segment(name)}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async verify(name: string): Promise<unknown> {
    return this.transport.request(
      "GET",
      `${this.base}/${segment(name)}/verify`,
    );
  }

  async diff(a: string, b: string): Promise<unknown> {
    return this.transport.request("GET", `${this.base}/diff${query({ a, b })}`);
  }

  downloadArchive(
    name: string,
    options: { offset?: number; signal?: AbortSignal } = {},
  ): Promise<FrameStream> {
    const suffix = query({ offset: options.offset ?? 0 });
    return openFrameStream({
      socketPath: this.transport.socketPath,
      clientName: this.transport.clientName,
      ...(this.transport.project === undefined ? {} : { project: this.transport.project }),
      ...(this.transport.tls === undefined ? {} : { tls: this.transport.tls }),
      ...(this.transport.token === undefined ? {} : { token: this.transport.token }),
      path: `${this.base}/${segment(name)}/archive${suffix}`,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  async uploadChunk(options: {
    session: string;
    offset: number;
    finalChunk: boolean;
    data: Uint8Array;
    name?: string;
    replace?: boolean;
  }): Promise<unknown> {
    const path =
      `${this.base}/import-stream` +
      query({
        session: options.session,
        offset: options.offset,
        final: options.finalChunk,
        replace: options.replace ?? false,
        name: options.name,
      });
    return this.transport.postBytes(path, options.data);
  }
}
