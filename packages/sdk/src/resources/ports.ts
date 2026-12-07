import { newIdempotencyKey, segment, Transport } from "../transport.js";

/** Loopback port publish and unpublish. */
export class PortsResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}/ports`;
  }

  /** List published ports. */
  async list(): Promise<unknown[]> {
    return this.transport.request<unknown[]>("GET", this.base);
  }

  /** Publish one `HOST:WORKSPACE` binding. */
  async publish(spec: string): Promise<unknown> {
    return this.transport.request("POST", this.base, { spec }, newIdempotencyKey());
  }

  /** Remove one published binding. */
  async unpublish(binding: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      this.base,
      { binding },
      newIdempotencyKey(),
    );
  }
}
