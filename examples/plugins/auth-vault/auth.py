#!/usr/bin/python3
"""Serve provider tokens from HashiCorp Vault KV secrets.

Reads {"addr": ..., "token": ..., "mount": ..., "prefix": ...} from
/etc/enclave/plugin-secrets/vault.json (0600), then answers auth.token by
GETting {mount}/data/{prefix}{provider} and returning the "token" field.
"""

import json
import os
import sys
import urllib.request

CONFIG_PATH = os.environ.get(
    "ENCLAVE_PLUGIN_SECRETS_FILE", "/etc/enclave/plugin-secrets/vault.json"
)


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def load_config():
    with open(CONFIG_PATH, encoding="utf-8") as handle:
        return json.load(handle)


def read_token(config, provider):
    addr = config["addr"].rstrip("/")
    mount = config.get("mount", "secret").strip("/")
    prefix = config.get("prefix", "enclave/")
    url = f"{addr}/v1/{mount}/data/{prefix}{provider}"
    request = urllib.request.Request(url, headers={"X-Vault-Token": config["token"]})
    with urllib.request.urlopen(request, timeout=10) as response:
        body = json.load(response)
    return body["data"]["data"]["token"]


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method == "auth.token":
            provider = request.get("params", {}).get("provider", "")
            try:
                token = read_token(load_config(), provider)
            except Exception as error:  # noqa: BLE001 - surfaced to the daemon
                respond(request["id"], error=f"vault read failed: {error}")
            else:
                respond(request["id"], {"token": token})
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
