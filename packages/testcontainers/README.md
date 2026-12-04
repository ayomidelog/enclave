# @enclave/testcontainers

A Testcontainers-style wrapper over an Enclave workspace: builder options,
`start`/`stop`, and `exec` with a workspace underneath instead of a Docker
container.

```ts
import { Enclave } from "@enclave/sdk";
import { EnclaveContainer } from "@enclave/testcontainers";

const enclave = await Enclave.connect();
const container = new EnclaveContainer(enclave)
  .withEnv("PORT", "8080")
  .withExposedPorts(8080)
  .withCommand("/bin/sh", "-c", "serve");
await container.start();
try {
  await container.exec(["/bin/sh", "-c", "curl localhost:8080"]);
} finally {
  await container.stop();
}
```
