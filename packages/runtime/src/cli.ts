#!/usr/bin/env node
import {
  binaryPath,
  currentVersion,
  doctor,
  install,
  installedVersions,
  remove,
  resolvePaths,
  use,
  verify,
} from "./index.js";

const [command, ...rest] = process.argv.slice(2);

function flag(name: string): string | undefined {
  const index = rest.findIndex(
    (arg) => arg === `--${name}` || arg.startsWith(`--${name}=`),
  );
  if (index === -1) return undefined;
  const arg = rest[index] ?? "";
  if (arg.includes("=")) return arg.slice(`--${name}=`.length);
  return rest[index + 1];
}

function has(name: string): boolean {
  return rest.includes(`--${name}`);
}

const VALUE_FLAGS = new Set(["version", "from", "channel", "prefix"]);

function positionals(): string[] {
  const found: string[] = [];
  for (let index = 0; index < rest.length; index += 1) {
    const arg = rest[index] ?? "";
    if (!arg.startsWith("--")) {
      found.push(arg);
      continue;
    }
    const name = arg.slice(2).split("=", 1)[0] ?? "";
    if (!arg.includes("=") && VALUE_FLAGS.has(name)) index += 1;
  }
  return found;
}

async function main(): Promise<void> {
  const paths = resolvePaths(flag("prefix"));
  switch (command) {
    case "install": {
      const version = flag("version");
      const from = flag("from");
      const channel = flag("channel");
      const prefix = flag("prefix");
      const manifest = await install({
        ...(version !== undefined ? { version } : {}),
        ...(from !== undefined ? { from } : {}),
        ...(channel !== undefined ? { channel } : {}),
        ...(prefix !== undefined ? { prefix } : {}),
        ...(has("force") ? { force: true } : {}),
      });
      console.log(JSON.stringify(manifest, null, 2));
      return;
    }
    case "list": {
      for (const version of await installedVersions(paths)) console.log(version);
      return;
    }
    case "use": {
      const version = positionals()[0];
      if (version === undefined) throw new Error("use needs a version");
      await use(paths, version);
      return;
    }
    case "remove": {
      const version = positionals()[0];
      if (version === undefined) throw new Error("remove needs a version");
      await remove(paths, version, has("force"));
      return;
    }
    case "verify": {
      const report = await verify(paths);
      console.log(JSON.stringify(report, null, 2));
      if (!report.ok) process.exitCode = 1;
      return;
    }
    case "path": {
      console.log(await binaryPath(paths, positionals()[0]));
      return;
    }
    case "current": {
      console.log((await currentVersion(paths)) ?? "(none)");
      return;
    }
    case "doctor": {
      console.log(JSON.stringify(await doctor(flag("prefix")), null, 2));
      return;
    }
    default:
      throw new Error(
        "usage: enclave-runtime <install|list|use|remove|verify|path|current|doctor> [...]",
      );
  }
}

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
