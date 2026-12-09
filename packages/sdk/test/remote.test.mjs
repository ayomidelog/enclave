import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  EnclaveError,
  parseSshUrl,
  parseTlsAddress,
  splitHostPort,
  sshArgs,
  SshTunnel,
  tlsEndpoint,
  Transport,
} from "../dist/esm/index.js";

test("TLS addresses split host and port", () => {
  assert.deepEqual(parseTlsAddress("build-01:7443"), { host: "build-01", port: 7443 });
  assert.deepEqual(parseTlsAddress("[::1]:7443"), { host: "[::1]", port: 7443 });
  assert.deepEqual(tlsEndpoint({ address: "build-01:7443", ca: "x" }), {
    host: "build-01",
    port: 7443,
    serverName: "build-01",
  });
  assert.deepEqual(
    tlsEndpoint({ address: "[::1]:7443", ca: "x", serverName: "example.test" }),
    { host: "::1", port: 7443, serverName: "example.test" },
  );
  assert.throws(() => parseTlsAddress("build-01"), /HOST:PORT/);
  assert.throws(() => parseTlsAddress(":7443"), /HOST:PORT/);
});

test("SSH destinations split ports and URLs", () => {
  assert.deepEqual(splitHostPort("build-01:2222"), { destination: "build-01", port: 2222 });
  assert.deepEqual(splitHostPort("deploy@build-01"), { destination: "deploy@build-01" });
  assert.deepEqual(splitHostPort("[::1]:2222"), { destination: "[::1]", port: 2222 });
  assert.deepEqual(splitHostPort("[::1]"), { destination: "[::1]" });
  assert.deepEqual(parseSshUrl("ssh://deploy@build-01"), {
    destination: "deploy@build-01",
  });
  assert.deepEqual(parseSshUrl("ssh://build-01:2222/run/enclave/manager.sock"), {
    destination: "build-01",
    port: 2222,
    remoteSocket: "/run/enclave/manager.sock",
  });
  assert.throws(() => parseSshUrl("ssh://"), /destination/);
  assert.throws(() => parseSshUrl("http://x"), /ssh:\/\//);
});

test("SSH tunnel arguments carry identity, port, and options", () => {
  assert.deepEqual(
    sshArgs(
      {
        destination: "deploy@build-01",
        port: 2222,
        remoteSocket: "/run/enclave/manager.sock",
        identityFile: "/tmp/client_key",
        sshOptions: ["StrictHostKeyChecking=yes"],
      },
      "/tmp/local.sock:/run/enclave/manager.sock",
    ),
    [
      "-nNT",
      "-o",
      "BatchMode=yes",
      "-o",
      "ExitOnForwardFailure=yes",
      "-L",
      "/tmp/local.sock:/run/enclave/manager.sock",
      "-p",
      "2222",
      "-i",
      "/tmp/client_key",
      "-o",
      "StrictHostKeyChecking=yes",
      "deploy@build-01",
    ],
  );
});

function opensslAvailable() {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function makeCerts(directory) {
  const caKey = path.join(directory, "ca.key");
  const ca = path.join(directory, "ca.crt");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", caKey, "-out", ca, "-days", "1", "-subj", "/CN=Test CA",
  ]);
  const serverKey = path.join(directory, "server.key");
  const serverCsr = path.join(directory, "server.csr");
  const serverCert = path.join(directory, "server.crt");
  execFileSync("openssl", [
    "req", "-newkey", "rsa:2048", "-nodes",
    "-keyout", serverKey, "-out", serverCsr, "-subj", "/CN=localhost",
  ]);
  const ext = path.join(directory, "server.ext");
  fs.writeFileSync(ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
  execFileSync("openssl", [
    "x509", "-req", "-in", serverCsr, "-CA", ca, "-CAkey", caKey,
    "-out", serverCert, "-days", "1", "-extfile", ext, "-CAcreateserial",
  ]);
  const clientKey = path.join(directory, "client.key");
  const clientCsr = path.join(directory, "client.csr");
  const clientCert = path.join(directory, "client.crt");
  execFileSync("openssl", [
    "req", "-newkey", "rsa:2048", "-nodes",
    "-keyout", clientKey, "-out", clientCsr, "-subj", "/CN=tester",
  ]);
  const clientExt = path.join(directory, "client.ext");
  fs.writeFileSync(clientExt, "extendedKeyUsage=clientAuth\n");
  execFileSync("openssl", [
    "x509", "-req", "-in", clientCsr, "-CA", ca, "-CAkey", caKey,
    "-out", clientCert, "-days", "1", "-extfile", clientExt,
    "-CAserial", path.join(directory, "ca.srl"),
  ]);
  return { ca, serverKey, serverCert, clientKey, clientCert };
}

function envelope(data) {
  return JSON.stringify({ schema_version: 1, ok: true, operation_id: "op-test", data });
}

function failure(code, message, status) {
  return {
    status,
    body: JSON.stringify({
      schema_version: 1,
      ok: false,
      operation_id: "op-test",
      error: { code, message, retryable: false },
    }),
  };
}

test("Transport speaks TLS with a client certificate or a token", async () => {
  if (!opensslAvailable()) {
    console.warn("skipping TLS transport test: openssl is missing");
    return;
  }
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "enclave-ts-tls-"));
  try {
    const certs = makeCerts(directory);
    const seen = [];
    const server = https.createServer(
      {
        key: fs.readFileSync(certs.serverKey),
        cert: fs.readFileSync(certs.serverCert),
        ca: fs.readFileSync(certs.ca),
        requestCert: true,
        rejectUnauthorized: false,
        minVersion: "TLSv1.3",
      },
      (request, response) => {
        const verified = request.socket.authorized;
        const cn = request.socket.getPeerCertificate()?.subject?.CN;
        const authorization = request.headers["authorization"];
        seen.push({ verified, cn, authorization });
        if (!verified && authorization !== "Bearer test-token") {
          const { status, body } = failure("UNAUTHENTICATED", "denied", 401);
          response.writeHead(status, { "Content-Type": "application/json" });
          response.end(body);
          return;
        }
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(envelope({ status: "pong" }));
      },
    );
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    try {
      const withCert = new Transport({
        socketPath: "/nonexistent.sock",
        tls: {
          address: `127.0.0.1:${port}`,
          ca: fs.readFileSync(certs.ca),
          cert: fs.readFileSync(certs.clientCert),
          key: fs.readFileSync(certs.clientKey),
          serverName: "localhost",
        },
      });
      const pong = await withCert.request("GET", "/v1/daemon");
      assert.deepEqual(pong, { status: "pong" });

      const withToken = new Transport({
        socketPath: "/nonexistent.sock",
        tls: {
          address: `127.0.0.1:${port}`,
          ca: fs.readFileSync(certs.ca),
          serverName: "localhost",
        },
        token: "test-token",
      });
      const pongAgain = await withToken.request("GET", "/v1/daemon");
      assert.deepEqual(pongAgain, { status: "pong" });

      const denied = new Transport({
        socketPath: "/nonexistent.sock",
        tls: {
          address: `127.0.0.1:${port}`,
          ca: fs.readFileSync(certs.ca),
          serverName: "localhost",
        },
        token: "wrong",
      });
      await assert.rejects(denied.request("GET", "/v1/daemon"), (error) => {
        assert.ok(error instanceof EnclaveError);
        assert.equal(error.code, "UNAUTHENTICATED");
        return true;
      });

      assert.equal(seen[0].verified, true);
      assert.equal(seen[0].cn, "tester");
      assert.equal(seen[1].authorization, "Bearer test-token");
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("SSH tunnel failures name the destination", async () => {
  await assert.rejects(
    SshTunnel.establish({
      destination: "build-01",
      remoteSocket: "/run/enclave/manager.sock",
      sshBinary: "/nonexistent-ssh-binary",
      timeoutMs: 2000,
    }),
    /SSH tunnel to build-01 failed/,
  );
  const script = path.join(os.tmpdir(), `enclave-false-ssh-${process.pid}.sh`);
  fs.writeFileSync(script, "#!/bin/sh\necho 'ssh: badness' >&2\nexit 255\n");
  fs.chmodSync(script, 0o755);
  try {
    await assert.rejects(
      SshTunnel.establish({
        destination: "build-01",
        remoteSocket: "/run/enclave/manager.sock",
        sshBinary: script,
        timeoutMs: 2000,
      }),
      /badness/,
    );
  } finally {
    fs.rmSync(script, { force: true });
  }
});

test("SSH tunnel waits for the socket and cleans up", async () => {
  const stub = path.join(os.tmpdir(), `enclave-stub-ssh-${process.pid}.mjs`);
  fs.writeFileSync(
    stub,
    `#!/usr/bin/env node
     import net from "node:net";
     const forward = process.argv[process.argv.indexOf("-L") + 1];
     const local = forward.split(":")[0];
     net.createServer(() => {}).listen(local);
     await new Promise(() => {});`,
  );
  fs.chmodSync(stub, 0o755);
  try {
    const tunnel = await SshTunnel.establish({
      destination: "build-01",
      remoteSocket: "/run/enclave/manager.sock",
      sshBinary: stub,
      timeoutMs: 5000,
    });
    assert.ok(tunnel.path().endsWith("manager.sock"));
    assert.ok(fs.existsSync(tunnel.path()));
    const directory = path.dirname(tunnel.path());
    await tunnel.close();
    await tunnel.close();
    assert.ok(!fs.existsSync(directory));
    assert.ok(!fs.existsSync(tunnel.path()));
  } finally {
    fs.rmSync(stub, { force: true });
  }
});
