# @enclave/ai-tools

Agent-framework tools over Enclave workspaces. `agentTools` binds the shared tool definitions to one SDK workspace with exec gating, output truncation, and secret redaction applied; `toVercelTools` and `toLangChainTools` wrap them for the `ai` package and LangChain with the framework factory injected, so this package depends on neither.

```ts
import { tool } from "ai";
import { Enclave } from "@enclave/sdk";
import { agentTools, toVercelTools } from "@enclave/ai-tools";

const enclave = await Enclave.connect();
const ws = enclave.sandbox("agents").workspace("chat-1");
await ws.ensure();
const tools = toVercelTools(
  agentTools(ws, { commandPolicy: { allow: ["ls", "cat", "rg"] } }),
  tool,
);
```
