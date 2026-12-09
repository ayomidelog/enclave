import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import test from "node:test";

// The package ships dual ESM+CJS builds: `import` resolves dist/esm and
// `require` resolves dist/cjs. This guards the exports map and the CJS
// package.json marker against regressing to ESM-only.
test("dist ships both ESM and CJS entry points", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.exports["."].import, "./dist/esm/index.js");
  assert.equal(pkg.exports["."].require, "./dist/cjs/index.js");
  const marker = JSON.parse(
    readFileSync(new URL("../dist/cjs/package.json", import.meta.url), "utf8"),
  );
  assert.equal(marker.type, "commonjs");
});

test("the CJS build loads through require()", () => {
  const entry = fileURLToPath(new URL("../dist/cjs/index.js", import.meta.url));
  const out = execFileSync(
    process.execPath,
    [
      "-e",
      `const m = require(${JSON.stringify(entry)}); if (typeof m.Enclave !== 'function') process.exit(2); console.log('cjs-ok')`,
    ],
    { encoding: "utf8" },
  );
  assert.match(out, /cjs-ok/);
});

test("the ESM build loads through import", async () => {
  const mod = await import("../dist/esm/index.js");
  assert.equal(typeof mod.Enclave, "function");
});
