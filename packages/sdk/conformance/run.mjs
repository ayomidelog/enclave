#!/usr/bin/env node
// Replays conformance/v1/*.json against a live daemon through this SDK.
import { readdir, readFile } from "node:fs/promises";
import net from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { openExecStream } from "../dist/esm/exec-stream.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixturesRoot = join(here, "..", "..", "..", "conformance", "v1");

function arg(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  return process.argv[index + 1];
}

function lookup(body, path) {
  let value = body;
  for (const part of path.split(".")) {
    if (value === null || typeof value !== "object" || !(part in value)) return undefined;
    value = value[part];
  }
  return value;
}

function substitute(value, variables) {
  if (typeof value === "string") {
    let text = value;
    for (const [name, replacement] of Object.entries(variables)) {
      text = text.replaceAll(`{{${name}}}`, replacement);
    }
    return text;
  }
  if (Array.isArray(value)) return value.map((item) => substitute(item, variables));
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, substitute(item, variables)]),
    );
  }
  return value;
}

function fail(fixture, message) {
  throw new Error(`${fixture}: ${message}`);
}

async function send(socketPath, request) {
  const socket = net.createConnection(socketPath);
  await new Promise((resolve, reject) => {
    socket.on("connect", resolve);
    socket.on("error", reject);
  });
  let raw = `${request.method} ${request.path} HTTP/1.1\r\nHost: enclave\r\n`;
  for (const [name, value] of Object.entries(request.headers ?? {})) {
    raw += `${name}: ${value ?? ""}\r\n`;
  }
  const body = request.body === undefined || request.body === null ? "" : JSON.stringify(request.body);
  raw += `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
  socket.write(raw);
  const chunks = [];
  await new Promise((resolve, reject) => {
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("end", resolve);
    socket.on("close", resolve);
    socket.on("error", reject);
  });
  const text = Buffer.concat(chunks).toString("utf8");
  const head = text.slice(0, text.indexOf("\r\n\r\n"));
  const status = Number.parseInt(head.split(" ")[1] ?? "0", 10);
  return { status, body: text.slice(text.indexOf("\r\n\r\n") + 4) };
}

async function runRequestStep(socketPath, fixture, step, variables) {
  const request = substitute(step.request, variables);
  const response = await send(socketPath, request);
  let body = null;
  try {
    body = response.body.length > 0 ? JSON.parse(response.body) : null;
  } catch {
    fail(fixture, `response was not JSON: ${response.body}`);
  }
  const expect = step.expect ?? {};
  if (expect.status !== undefined && response.status !== expect.status) {
    fail(fixture, `status ${response.status}, expected ${expect.status}: ${JSON.stringify(body)}`);
  }
  for (const [path, wanted] of Object.entries(expect.json ?? {})) {
    const expected = substitute(wanted, variables);
    const actual = lookup(body, path);
    if (JSON.stringify(actual) !== JSON.stringify(expected)) {
      fail(fixture, `${path} was ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
    }
  }
  for (const [path, wanted] of Object.entries(expect.contains ?? {})) {
    const value = lookup(body, path);
    if (value === undefined) fail(fixture, `contains path ${path} was missing`);
    const text = Array.isArray(value)
      ? value.map((item) => JSON.stringify(item)).join("\n")
      : JSON.stringify(value);
    if (!text.includes(String(substitute(wanted, variables)))) {
      fail(fixture, `${path} did not contain ${JSON.stringify(wanted)}`);
    }
  }
  for (const [name, path] of Object.entries(step.capture ?? {})) {
    const value = lookup(body, path);
    if (value === undefined) fail(fixture, `capture path ${path} was missing`);
    variables[name] = typeof value === "string" ? value : JSON.stringify(value);
  }
}

async function runEventStep(socketPath, fixture, events, variables) {
  const timeoutMs = events.timeout_ms ?? 10_000;
  const socket = net.createConnection(socketPath);
  await new Promise((resolve, reject) => {
    socket.on("connect", resolve);
    socket.on("error", reject);
  });
  socket.write(
    `GET ${events.path} HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n`,
  );
  if (events.trigger !== undefined) {
    await runStep(socketPath, fixture, events.trigger, variables);
  }
  const expected = (events.expect ?? []).map((marker) => substitute(marker, variables));
  let text = "";
  const deadline = Date.now() + timeoutMs;
  socket.on("data", (chunk) => {
    text += chunk.toString("utf8");
  });
  try {
    while (!expected.every((marker) => text.includes(marker))) {
      if (Date.now() >= deadline) {
        fail(fixture, `event stream did not contain ${JSON.stringify(expected)}: ${text}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  } finally {
    socket.destroy();
  }
}

async function runFrameStep(socketPath, fixture, frames) {
  const stream = await openExecStream({
    socketPath,
    clientName: "enclave-conformance-ts/0.1.0",
    sandbox: frames.sandbox,
    workspace: frames.workspace,
    argv: frames.argv,
    cwd: frames.cwd ?? "/home",
    pty: false,
    rows: 24,
    cols: 80,
  });
  if (typeof frames.stdin === "string") {
    stream.writeStdin(frames.stdin);
    stream.endStdin();
  }
  let stdout = "";
  let stderr = "";
  for await (const chunk of stream) {
    if (chunk.stream === "stdout") stdout += Buffer.from(chunk.data).toString("utf8");
    else stderr += Buffer.from(chunk.data).toString("utf8");
  }
  const result = await stream.result;
  const expectedExit = frames.expect_exit ?? 0;
  if (result.exitCode !== expectedExit) {
    fail(fixture, `exit ${result.exitCode}, expected ${expectedExit}`);
  }
  if (typeof frames.expect_stdout === "string" && !stdout.includes(frames.expect_stdout)) {
    fail(fixture, `stdout did not contain ${JSON.stringify(frames.expect_stdout)}: ${stdout}`);
  }
  if (typeof frames.expect_stderr === "string" && !stderr.includes(frames.expect_stderr)) {
    fail(fixture, `stderr did not contain ${JSON.stringify(frames.expect_stderr)}: ${stderr}`);
  }
}

async function runStep(socketPath, fixture, step, variables) {
  if (step.events !== undefined) {
    await runEventStep(socketPath, fixture, step.events, variables);
    return;
  }
  if (step.frames !== undefined) {
    await runFrameStep(socketPath, fixture, step.frames);
    return;
  }
  await runRequestStep(socketPath, fixture, step, variables);
}

const socketPath = arg("socket", null);
if (socketPath === null) {
  console.error("usage: run.mjs --socket <manager.sock>");
  process.exit(2);
}
const files = (await readdir(fixturesRoot)).filter((name) => name.endsWith(".json")).sort();
let failures = 0;
for (const file of files) {
  const fixture = JSON.parse(await readFile(join(fixturesRoot, file), "utf8"));
  const variables = {};
  try {
    const steps = Array.isArray(fixture.steps) ? fixture.steps : [fixture];
    for (const step of steps) {
      await runStep(socketPath, file, step, variables);
    }
    console.log(`ok ${file}`);
  } catch (error) {
    failures += 1;
    console.error(`FAIL ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
}
process.exit(failures === 0 ? 0 : 1);
