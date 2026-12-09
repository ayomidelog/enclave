import * as vscode from "vscode";
import { Enclave } from "@enclave/sdk";

type SandboxNode = { kind: "sandbox"; sandbox: string; status: string };
type WorkspaceNode = {
  kind: "workspace";
  sandbox: string;
  workspace: string;
  status: string;
};
type Node = SandboxNode | WorkspaceNode;

function socketPath(): string | undefined {
  const configured = vscode.workspace
    .getConfiguration("enclave")
    .get<string>("socketPath", "");
  return configured === "" ? undefined : configured;
}

function binary(): string {
  return vscode.workspace.getConfiguration("enclave").get<string>("binary", "enclave");
}

async function connect(): Promise<Enclave> {
  return Enclave.connect({ socketPath: socketPath(), clientName: "enclave-vscode/0.1.0" });
}

class WorkspacesProvider implements vscode.TreeDataProvider<Node> {
  private readonly changed = new vscode.EventEmitter<Node | undefined | void>();

  readonly onDidChangeTreeData = this.changed.event;

  refresh(): void {
    this.changed.fire();
  }

  getTreeItem(node: Node): vscode.TreeItem {
    if (node.kind === "sandbox") {
      const item = new vscode.TreeItem(node.sandbox, vscode.TreeItemCollapsibleState.Collapsed);
      item.description = node.status;
      item.contextValue = "enclave-sandbox";
      return item;
    }
    const item = new vscode.TreeItem(node.workspace, vscode.TreeItemCollapsibleState.None);
    item.description = `${node.sandbox} · ${node.status}`;
    item.contextValue = "enclave-workspace";
    item.command = { command: "enclave.showLogs", title: "Show Workspace Logs", arguments: [node] };
    return item;
  }

  async getChildren(parent?: Node): Promise<Node[]> {
    let client: Enclave;
    try {
      client = await connect();
    } catch (error) {
      void vscode.window.showErrorMessage(`Enclave: cannot reach the daemon: ${String(error)}`);
      return [];
    }
    try {
      if (parent === undefined) {
        const sandboxes = await client.sandboxes.list();
        return sandboxes.map((sandbox) => ({
          kind: "sandbox",
          sandbox: sandbox.name,
          status: sandbox.status,
        }));
      }
      if (parent.kind === "sandbox") {
        const workspaces = await client.sandbox(parent.sandbox).workspaces().list();
        return workspaces.map((workspace) => ({
          kind: "workspace",
          sandbox: parent.sandbox,
          workspace: workspace.name,
          status: workspace.status,
        }));
      }
      return [];
    } catch (error) {
      void vscode.window.showErrorMessage(`Enclave: failed to list: ${String(error)}`);
      return [];
    }
  }
}

async function showLogs(node: Node | undefined): Promise<void> {
  if (node?.kind !== "workspace") {
    return;
  }
  const channel = vscode.window.createOutputChannel(
    `Enclave ${node.sandbox}/${node.workspace}`,
  );
  channel.show(true);
  try {
    const client = await connect();
    const workspace = client.sandbox(node.sandbox).workspace(node.workspace);
    const [logs, status] = await Promise.all([workspace.logs({ tail: 200 }), workspace.status()]);
    channel.appendLine(`status: ${JSON.stringify(status)}`);
    channel.appendLine(JSON.stringify(logs, undefined, 2));
  } catch (error) {
    channel.appendLine(`failed to fetch logs: ${String(error)}`);
  }
}

function enter(node: Node | undefined): void {
  if (node?.kind !== "workspace") {
    return;
  }
  const terminal = vscode.window.createTerminal(`Enclave ${node.sandbox}/${node.workspace}`);
  const socket = socketPath();
  const prefix = socket === undefined ? "" : `ENCLAVE_SOCKET=${socket} `;
  terminal.sendText(`${prefix}${binary()} workspace enter ${node.sandbox} ${node.workspace}`);
  terminal.show();
}

export function activate(context: vscode.ExtensionContext): void {
  const provider = new WorkspacesProvider();
  context.subscriptions.push(
    vscode.window.registerTreeDataProvider("enclave.workspaces", provider),
    vscode.commands.registerCommand("enclave.refresh", () => provider.refresh()),
    vscode.commands.registerCommand("enclave.showLogs", (node: Node | undefined) =>
      showLogs(node),
    ),
    vscode.commands.registerCommand("enclave.enter", (node: Node | undefined) => enter(node)),
  );
}

export function deactivate(): void {}
