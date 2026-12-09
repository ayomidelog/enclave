import { EnclaveProtocolError } from "../errors.js";
import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type { FileEntry } from "../types.js";
import { errorFromResponse } from "./common.js";

/** Frame types on the wire (enclave-protocol frame.rs). */
const FRAME_STDIN = 0x03;
const FRAME_EXIT = 0x04;
const FRAME_ERROR = 0x05;
const FRAME_META = 0x0a;
const UPLOAD_CHUNK = 64 * 1024;

function encodeFrame(type: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header.writeUInt8(type, 0);
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

export interface FileChecksum {
  path: string;
  algorithm: "sha256";
  hex: string;
  size: number;
}

export interface FileUploadOptions {
  overwrite?: boolean;
  mode?: number;
  /** Extract the uploaded tar/tar.gz into the directory at `path`. */
  archive?: boolean;
}

export interface FileUploadResult {
  path: string;
  bytes_written: number;
  sha256: string;
  /** Archive uploads only: entries extracted into `path`. */
  extracted_entries?: number;
}

/** File reads, writes, listings, and mutations inside one workspace. */
export class FilesResource {
  constructor(
    private readonly transport: Transport,
    private readonly sandboxName: string,
    private readonly workspaceName: string,
  ) {}

  private get base(): string {
    return `/v1/sandboxes/${segment(this.sandboxName)}/workspaces/${segment(this.workspaceName)}`;
  }

  /** Read `path` as a Buffer. */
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

  /** Read one byte range of `path` without downloading the rest. */
  async readRange(path: string, offset: number, length: number): Promise<Buffer> {
    const response = await this.transport.raw(
      "GET",
      `${this.base}/files${query({ path, offset, length })}`,
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    return response.body;
  }

  /** Download directory `path` as a tar archive (daemon-rendered). */
  async readArchive(path: string, format: "tar" | "tar.gz" = "tar.gz"): Promise<Buffer> {
    const response = await this.transport.raw(
      "GET",
      `${this.base}/files${query({ path, archive: format })}`,
    );
    if (response.status < 200 || response.status >= 300) {
      throw errorFromResponse(response.status, response.body);
    }
    return response.body;
  }

  /**
   * Upload a tar/tar.gz archive, extracted into directory `path`.
   * The daemon accepts regular files/directories only; symlink, hardlink,
   * and device entries are refused. Resolves with the upload summary
   * including `extracted_entries`.
   */
  async uploadArchive(
    path: string,
    archive: Uint8Array,
  ): Promise<FileUploadResult & { extracted_entries: number }> {
    return (await this.writeStream(path, archive, {
      archive: true,
    })) as FileUploadResult & { extracted_entries: number };
  }

  /** Write bytes to `path`, overwriting unless told otherwise. */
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

  /**
   * Stream an upload over a framed connection: bytes land in a temp file
   * beside the target and are atomically published only when the byte
   * count matches the declared size. Known-size inputs (Buffer/Uint8Array)
   * declare their size; iterables are counted as they stream.
   */
  async writeStream(
    path: string,
    data: Uint8Array | Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
    options: FileUploadOptions = {},
  ): Promise<FileUploadResult> {
    const knownSize = data instanceof Uint8Array ? data.length : undefined;
    const { socket, head } = await this.transport.upgrade(`${this.base}/files/stream`);
    try {
      const meta: Record<string, unknown> = {
        path,
        overwrite: options.overwrite ?? true,
        ...(knownSize === undefined ? {} : { size: knownSize }),
        ...(options.mode === undefined ? {} : { mode: options.mode }),
        ...(options.archive === undefined ? {} : { archive: options.archive }),
      };
      socket.write(encodeFrame(FRAME_META, Buffer.from(JSON.stringify(meta))));
      const send = (chunk: Uint8Array) =>
        socket.write(encodeFrame(FRAME_STDIN, Buffer.from(chunk)));
      if (data instanceof Uint8Array) {
        for (let offset = 0; offset < data.length; offset += UPLOAD_CHUNK) {
          send(data.subarray(offset, offset + UPLOAD_CHUNK));
        }
      } else if (Symbol.iterator in Object(data)) {
        for (const chunk of data as Iterable<Uint8Array>) send(chunk);
      } else {
        for await (const chunk of data as AsyncIterable<Uint8Array>) send(chunk);
      }
      socket.write(encodeFrame(FRAME_EXIT, Buffer.from(JSON.stringify({ exit_code: 0 }))));
      return await new Promise<FileUploadResult>((resolve, reject) => {
        let buffer = head;
        const onData = (chunk: Buffer) => {
          buffer = Buffer.concat([buffer, chunk]);
          for (;;) {
            if (buffer.length < 5) return;
            const type = buffer.readUInt8(0);
            const length = buffer.readUInt32BE(1);
            if (buffer.length < 5 + length) return;
            const payload = buffer.subarray(5, 5 + length);
            buffer = buffer.subarray(5 + length);
            if (type === FRAME_META) {
              socket.off("data", onData);
              resolve(JSON.parse(payload.toString("utf8")) as FileUploadResult);
              return;
            }
            if (type === FRAME_ERROR) {
              socket.off("data", onData);
              reject(new EnclaveProtocolError(`upload failed: ${payload.toString("utf8")}`));
              return;
            }
          }
        };
        socket.on("data", onData);
        socket.on("error", (error: Error) =>
          reject(new EnclaveProtocolError(`upload failed: ${error.message}`)),
        );
        socket.on("close", () =>
          reject(new EnclaveProtocolError("upload connection closed before reply")),
        );
      });
    } finally {
      socket.destroy();
    }
  }

  /** List `path`, descending when recursive. */
  async list(path: string, recursive = false): Promise<FileEntry[]> {
    return this.transport.request<FileEntry[]>(
      "GET",
      `${this.base}/ls${query({ path, recursive })}`,
    );
  }

  /** Stat one path (same entry shape `list` returns per entry). */
  async stat(path: string): Promise<FileEntry> {
    return this.transport.request<FileEntry>(
      "GET",
      `${this.base}/files/stat${query({ path })}`,
    );
  }

  /** Create a directory; `parents` creates the whole chain. */
  async mkdir(path: string, options: { parents?: boolean } = {}): Promise<FileEntry> {
    await this.transport.request(
      "POST",
      `${this.base}/files/mkdir${query({ path, parents: options.parents ?? false })}`,
      {},
    );
    return this.stat(path);
  }

  /** Remove a file, or a directory tree with `recursive: true`. */
  async remove(
    path: string,
    options: { recursive?: boolean } = {},
  ): Promise<{ path: string; removed: boolean }> {
    return this.transport.request(
      "DELETE",
      `${this.base}/files${query({ path, recursive: options.recursive ?? false })}`,
    );
  }

  /** Move a file or directory within the workspace. */
  async rename(
    from: string,
    to: string,
    options: { overwrite?: boolean } = {},
  ): Promise<{ from: string; to: string; renamed: boolean }> {
    return this.transport.request("POST", `${this.base}/files/rename`, {
      from,
      to,
      overwrite: options.overwrite ?? false,
    });
  }

  /** Copy a file within the workspace; directories need `recursive`. */
  async copy(
    from: string,
    to: string,
    options: { overwrite?: boolean; recursive?: boolean } = {},
  ): Promise<{ from: string; to: string; bytes_copied: number }> {
    return this.transport.request("POST", `${this.base}/files/copy`, {
      from,
      to,
      overwrite: options.overwrite ?? false,
      recursive: options.recursive ?? false,
    });
  }

  /** Streaming SHA-256 of one regular file. */
  async checksum(path: string): Promise<FileChecksum> {
    return this.transport.request<FileChecksum>(
      "GET",
      `${this.base}/files/checksum${query({ path })}`,
    );
  }
}
