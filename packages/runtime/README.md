# @enclave/runtime

Runtime installer for Enclave: download, verify, and manage side-by-side binaries in a prefix (default `$ENCLAVE_RUNTIME_PREFIX` or `~/.enclave`). Zero dependencies; uses the same on-disk layout as `enclave runtime`, so the two interoperate.

```ts
import { install, doctor, binaryPath, resolvePaths } from "@enclave/runtime";

await install({ version: "3.0.0-pre" }); // or { channel: "stable" }
const paths = resolvePaths();
console.log(await binaryPath(paths));
console.log(await doctor());
```

GitHub downloads are verified against the pinned release key before extraction; a missing or invalid signature is a hard error. Local archives (`{ from: "./enclave.tar.gz" }`) verify when a `.minisig` sibling exists.

## CLI

```bash
enclave-runtime install --version 3.0.0-pre
enclave-runtime install --channel stable
enclave-runtime list
enclave-runtime use 3.0.0-pre
enclave-runtime verify
enclave-runtime path
enclave-runtime doctor
enclave-runtime remove 3.0.0-pre
```

Set `ENCLAVE_AUTO_INSTALL=1` (plus `ENCLAVE_VERSION`) to fetch a runtime as a postinstall step. It never fails the install.
