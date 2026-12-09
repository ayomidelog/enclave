// The package root is ESM ("type": "module"); the CJS build needs its own
// package.json marker or Node treats dist/cjs/*.js as ESM and require()
// fails. Written at build time so dist stays fully generated.
import { writeFileSync } from "node:fs";
writeFileSync(new URL("../dist/cjs/package.json", import.meta.url), '{ "type": "commonjs" }\n');
