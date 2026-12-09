import fs from "node:fs";
import http from "node:http";
import https from "node:https";

export interface TlsOptions {
  /** Remote address as HOST:PORT. */
  address: string;
  /** Server CA bundle (PEM contents). */
  ca: string | Buffer;
  /** Client certificate (PEM contents). Omit for token auth. */
  cert?: string | Buffer;
  /** Client key (PEM contents). Comes with `cert`. */
  key?: string | Buffer;
  /** TLS server name. Defaults to the host part of the address. */
  serverName?: string;
}

export interface RemoteOptions extends TlsOptions {
  /** Bearer token, sent as an Authorization header. */
  token?: string;
}

export interface TlsEndpoint {
  host: string;
  port: number;
  serverName: string;
}

/** Split a HOST:PORT address, with bracketed IPv6 support. */
export function parseTlsAddress(address: string): { host: string; port: number } {
  const trimmed = address.trim();
  const bracketed = trimmed.match(/^\[([^\]]+)\]:(\d+)$/);
  if (bracketed !== null) {
    const host = bracketed[1] ?? "";
    const port = bracketed[2] ?? "";
    return { host: `[${host}]`, port: Number(port) };
  }
  const plain = trimmed.match(/^(.*):(\d+)$/);
  const host = plain?.[1] ?? "";
  const port = plain?.[2] ?? "";
  if (host === "" || port === "") {
    throw new Error(`TLS address must be HOST:PORT, got ${JSON.stringify(address)}`);
  }
  return { host, port: Number(port) };
}

/** Resolve a TLS endpoint with its defaulted server name. */
export function tlsEndpoint(tls: TlsOptions): TlsEndpoint {
  const { host, port } = parseTlsAddress(tls.address);
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  return { host: bare, port, serverName: tls.serverName ?? bare };
}

export interface TlsFromEnv {
  tls: TlsOptions;
  token?: string;
}

/**
 * Read remote options from the environment: `ENCLAVE_TLS_ADDRESS` enables
 * TLS, `ENCLAVE_TLS_CA`/`ENCLAVE_TLS_CERT`/`ENCLAVE_TLS_KEY` name PEM files,
 * `ENCLAVE_TLS_SERVER_NAME` overrides the server name, and `ENCLAVE_TOKEN`
 * carries a bearer token.
 */
export function tlsFromEnv(): TlsFromEnv | undefined {
  const address = process.env["ENCLAVE_TLS_ADDRESS"];
  if (address === undefined || address.trim() === "") {
    return undefined;
  }
  const read = (name: string): Buffer | undefined => {
    const path = process.env[name];
    if (path === undefined || path === "") {
      return undefined;
    }
    return fs.readFileSync(path);
  };
  const ca = read("ENCLAVE_TLS_CA");
  if (ca === undefined) {
    throw new Error("TLS requires ENCLAVE_TLS_CA");
  }
  const cert = read("ENCLAVE_TLS_CERT");
  const key = read("ENCLAVE_TLS_KEY");
  if ((cert === undefined) !== (key === undefined)) {
    throw new Error("a TLS client identity needs both a certificate and a key");
  }
  const serverName = process.env["ENCLAVE_TLS_SERVER_NAME"];
  const token = process.env["ENCLAVE_TOKEN"];
  return {
    tls: {
      address,
      ca,
      ...(cert === undefined ? {} : { cert }),
      ...(key === undefined ? {} : { key }),
      ...(serverName === undefined || serverName === "" ? {} : { serverName }),
    },
    ...(token === undefined || token === "" ? {} : { token }),
  };
}

export type RequestFunction = (
  options: (http.RequestOptions & https.RequestOptions) | string | URL,
  callback?: (response: http.IncomingMessage) => void,
) => http.ClientRequest;

/** Pick the request function and connection options for a transport. */
export function requestTarget(
  tls: TlsOptions | undefined,
  socketPath: string,
): { request: RequestFunction; options: http.RequestOptions & https.RequestOptions } {
  if (tls === undefined) {
    return {
      request: (options, callback) => http.request(options, callback),
      options: { socketPath, agent: false },
    };
  }
  if ((tls.cert === undefined) !== (tls.key === undefined)) {
    throw new Error("a TLS client identity needs both a certificate and a key");
  }
  const endpoint = tlsEndpoint(tls);
  return {
    request: (options, callback) => https.request(options, callback),
    options: {
      host: endpoint.host,
      port: endpoint.port,
      servername: endpoint.serverName,
      ca: tls.ca,
      ...(tls.cert === undefined ? {} : { cert: tls.cert }),
      ...(tls.key === undefined ? {} : { key: tls.key }),
      minVersion: "TLSv1.3",
      agent: false,
    },
  };
}
