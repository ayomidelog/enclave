#!/usr/bin/python3
"""Forward audit entries and events to an OTLP/HTTP logs endpoint.

Install by copying this directory to /etc/enclave/plugins.d/sink-otlp and
pointing argv[1] at the collector's /v1/logs URL. Each entry becomes one
OTLP log record; failed exports answer with a JSON-RPC error so the sink
path can retry or escalate per policy.
"""

import json
import sys
import time
import urllib.request

ENDPOINT = sys.argv[1]


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def export(method, params):
    record = {
        "resourceLogs": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "enclave"}}]},
                "scopeLogs": [
                    {
                        "scope": {"name": "enclave.sink"},
                        "logRecords": [
                            {
                                "timeUnixNano": str(time.time_ns()),
                                "severityNumber": 9,
                                "body": {"stringValue": json.dumps({"method": method, "params": params})},
                                "attributes": [{"key": "enclave.method", "value": {"stringValue": method}}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    body = json.dumps(record).encode("utf-8")
    request = urllib.request.Request(
        ENDPOINT, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status >= 300:
            raise RuntimeError(f"collector returned {response.status}")


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method in ("sink.audit", "sink.event"):
            try:
                export(method, request.get("params", {}))
            except Exception as error:  # noqa: BLE001 - surfaced to the daemon
                respond(request["id"], error=str(error))
            else:
                respond(request["id"], {})
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
