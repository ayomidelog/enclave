#!/usr/bin/python3
"""Archive snapshot/template trees to S3-compatible storage.

Reads {"endpoint": ..., "bucket": ..., "prefix": ..., "access_key": ...,
"secret_key": ..., "region": ...} from
/etc/enclave/plugin-secrets/s3.json (0600). storage.put tars the staging
directory and uploads it; storage.get downloads and extracts into the
staging directory the daemon validates. Standard library only.
"""

import datetime
import hashlib
import hmac
import io
import json
import os
import shutil
import sys
import tarfile
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get(
    "ENCLAVE_PLUGIN_SECRETS_FILE", "/etc/enclave/plugin-secrets/s3.json"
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


def sign(config, method, key, body):
    now = datetime.datetime.now(datetime.timezone.utc)
    timestamp = now.strftime("%Y%m%dT%H%M%SZ")
    scope_date = now.strftime("%Y%m%d")
    region = config.get("region", "us-east-1")
    endpoint = config["endpoint"].rstrip("/")
    url = f"{endpoint}/{config['bucket']}/{urllib.parse.quote(key)}"
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    canonical = "\n".join(
        [
            method,
            f"/{config['bucket']}/{urllib.parse.quote(key, safe='/~')}",
            "",
            f"host:{urllib.parse.urlparse(endpoint).netloc}\n",
            "host",
            payload_hash,
        ]
    )
    scope = f"{scope_date}/{region}/s3/aws4_request"
    signing = "\n".join(["AWS4-HMAC-SHA256", timestamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])

    def hmac_sha256(key, data):
        if isinstance(key, str):
            key = key.encode()
        if isinstance(data, str):
            data = data.encode()
        return hmac.new(key, data, hashlib.sha256).digest()

    derived = hmac_sha256(f"AWS4{config['secret_key']}", scope_date)
    derived = hmac_sha256(derived, region)
    derived = hmac_sha256(derived, "s3")
    derived = hmac_sha256(derived, "aws4_request")
    signature = hmac.new(derived, signing.encode(), hashlib.sha256).hexdigest()
    headers = {
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={config['access_key']}/{scope}, "
            f"SignedHeaders=host, Signature={signature}"
        ),
        "x-amz-date": timestamp,
        "x-amz-content-sha256": payload_hash,
    }
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, response.read()


def object_key(config, store, key):
    prefix = config.get("prefix", "enclave/").rstrip("/") + "/"
    safe = "".join(c if c.isalnum() or c in "-_./" else "_" for c in key)
    return f"{prefix}{store}/{safe}.tar.gz"


def do_put(config, store, key, path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for root, _, files in os.walk(path):
            for name in files:
                full = os.path.join(root, name)
                archive.add(full, arcname=os.path.relpath(full, path))
    status, _ = sign(config, "PUT", object_key(config, store, key), buffer.getvalue())
    if status >= 300:
        raise RuntimeError(f"upload returned {status}")


def do_get(config, store, key, path):
    status, body = sign(config, "GET", object_key(config, store, key), b"")
    if status >= 300:
        raise RuntimeError(f"download returned {status}")
    os.makedirs(path, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as archive:
        # Own signed archives; Python 3.14's default data filter would
        # reject absolute symlinks a restored workspace legitimately has.
        try:
            archive.extractall(path, filter="fully_trusted")
        except TypeError:
            archive.extractall(path)


def do_delete(config, store, key):
    status, _ = sign(config, "DELETE", object_key(config, store, key), b"")
    if status >= 300:
        raise RuntimeError(f"delete returned {status}")


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
            continue
        if method not in ("storage.put", "storage.get", "storage.delete"):
            respond(request["id"], error=f"unknown method {method}")
            continue
        params = request.get("params", {})
        try:
            config = load_config()
            if method == "storage.put":
                do_put(config, params["store"], params["key"], params["path"])
            elif method == "storage.get":
                do_get(config, params["store"], params["key"], params["path"])
            else:
                do_delete(config, params["store"], params["key"])
        except Exception as error:  # noqa: BLE001 - surfaced to the daemon
            respond(request["id"], error=str(error))
        else:
            respond(request["id"], {})


if __name__ == "__main__":
    main()
