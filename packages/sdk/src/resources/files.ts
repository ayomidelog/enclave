import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { FileEntry } from "../types.js";
import { errorFromResponse } from "./common.js";

export class FilesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}`;
  }

  async read(path: string): Promise<Buffer> {
    const response = await this.transport.raw(
      "GET",
      `${this.base}/files${query({ path })}`,
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    return response.body;
  }

  async write(path: string, bytes: Uint8Array, overwrite = true): Promise<unknown> {
    const response = await this.transport.raw(
      "PUT",
      `${this.base}/files${query({ path, overwrite })}`,
      Buffer.from(bytes),
      newIdempotencyKey(),
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    const envelope = JSON.parse(response.body.toString("utf8"));
    return envelope.data;
  }

  async list(path: string, recursive = false): Promise<FileEntry[]> {
    return this.transport.request<FileEntry[]>(
      "GET",
      `${this.base}/ls${query({ path, recursive })}`,
    );
  }
}
