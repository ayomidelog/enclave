#!/usr/bin/python3
"""Serve provider tokens from a JSON file on disk.

Install by copying this directory to /etc/enclave/plugins.d/auth-env-file
and writing {"github": "...", "npm": "..."} to
/etc/enclave/plugin-secrets/tokens.json (0600). Answers auth.token with
{"token": ...}; unknown providers get a JSON-RPC error.
"""

import json
import os
import sys

TOKENS_PATH = os.environ.get(
    "ENCLAVE_PLUGIN_SECRETS_FILE", "/etc/enclave/plugin-secrets/tokens.json"
)


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def load_tokens():
    try:
        with open(TOKENS_PATH, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method == "auth.token":
            params = request.get("params", {})
            provider = params.get("provider", "")
            tokens = load_tokens()
            token = tokens.get(provider)
            if not token:
                respond(request["id"], error=f"no token for provider {provider}")
            else:
                respond(request["id"], {"token": token})
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
