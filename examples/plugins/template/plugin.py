#!/usr/bin/python3
"""Skeleton for a long-lived policy plugin.

Copy this directory, rename the plugin in plugin.toml, and implement decide().
The daemon speaks JSON-RPC over stdio: plugin.hello once (answer
{"protocol": 1}), then hook.pre_workspace_start per admission with the
sandbox, workspace, limits, and config in params. Answer allow, deny with a
message, or allow with a limits patch.
"""

import json
import sys


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def decide(params):
    """Return a decision dict for one admission request."""
    _ = params
    return {"decision": "allow"}


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method == "hook.pre_workspace_start":
            try:
                respond(request["id"], decide(request.get("params", {})))
            except Exception as error:  # noqa: BLE001 - surfaced to the daemon
                respond(request["id"], error=str(error))
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
