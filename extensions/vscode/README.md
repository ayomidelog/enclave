# Enclave Ops (VS Code)

Tree view over a running Enclave daemon: sandboxes and their workspaces, per-workspace logs in an output channel, and one-key shells.

## Requires

A Linux host with a running Enclave daemon. The extension talks to the same socket as the CLI (`ENCLAVE_SOCKET`, the nearest `enclave.toml`, or the default socket path) through `@enclave/sdk`; every row in the tree is a live daemon object.

## Settings

- `enclave.binary`: path to the `enclave` CLI used for shells (default `enclave`).
- `enclave.socketPath`: daemon socket path (default empty, meaning `ENCLAVE_SOCKET`, the nearest `enclave.toml`, or the default socket).

## Commands

- `Enclave: Refresh Workspaces` (`enclave.refresh`)
- `Enclave: Show Workspace Logs` (`enclave.showLogs`)
- `Enclave: Enter Workspace Shell` (`enclave.enter`, runs `enclave workspace enter <sandbox> <workspace>` in a terminal)

## Build

```sh
cd extensions/vscode
npm install
npm run build
```
