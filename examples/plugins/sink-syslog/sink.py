#!/usr/bin/python3
"""Forward audit entries and events to the local syslog daemon.

Install by copying this directory to /etc/enclave/plugins.d/sink-syslog.
Entries land under ident "enclave" at info priority as compact JSON.
"""

import json
import sys
import syslog

syslog.openlog(ident="enclave", facility=syslog.LOG_DAEMON)


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method in ("sink.audit", "sink.event"):
            payload = json.dumps(
                {"method": method, "params": request.get("params", {})},
                separators=(",", ":"),
            )
            syslog.syslog(syslog.LOG_INFO, payload)
            respond(request["id"], {})
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
