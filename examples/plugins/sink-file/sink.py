#!/usr/bin/python3
"""Forward audit entries and events to a JSONL file.

Install by copying this directory to /etc/enclave/plugins.d/sink-file and
pointing argv[1] at the file to append to. The daemon spawns one long-lived
process and speaks JSON-RPC over stdio: plugin.hello once, then sink.audit
with {"entry": {...}} and sink.event with {"event": {...}}.
"""

import json
import sys

DESTINATION = sys.argv[1]


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def main():
    with open(DESTINATION, "a", buffering=1) as handle:
        for line in sys.stdin:
            if not line.strip():
                continue
            request = json.loads(line)
            method = request.get("method")
            if method == "plugin.hello":
                respond(request["id"], {"protocol": 1})
            elif method in ("sink.audit", "sink.event"):
                handle.write(
                    json.dumps(
                        {"method": method, "params": request.get("params", {})}
                    )
                    + "\n"
                )
                respond(request["id"], {})
            else:
                respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
