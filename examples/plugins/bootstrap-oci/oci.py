#!/usr/bin/python3
"""Unpack an OCI image into a sandbox rootfs directory.

Answers bootstrap.build {"image": ..., "path": ...} by pulling the image
manifest and layers over the registry HTTP API (standard library only)
and extracting them into path in order. This is a convenience for seeding
playground sandboxes, not an OCI runtime: no config, entrypoint, or
layer sharing is honored.
"""

import io
import json
import os
import sys
import tarfile
import urllib.parse
import urllib.request


def respond(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"message": error}
    print(json.dumps(response), flush=True)


def parse_ref(image):
    registry, repo, tag = "registry-1.docker.io", image, "latest"
    if "@" in image:
        image, tag = image.rsplit("@", 1)
        tag = "@" + tag
    elif ":" in image.rsplit("/", 1)[-1]:
        image, tag = image.rsplit(":", 1)
    if "/" in image and ("." in image.split("/", 1)[0] or ":" in image.split("/", 1)[0]):
        registry, repo = image.split("/", 1)
    else:
        repo = image
    if registry == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo
    return registry, repo, tag


def fetch(url, headers=None, token=None):
    merged = dict(headers or {})
    if token:
        merged["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=merged)
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, response.read(), response.headers


def bearer_token(registry, repo, challenge):
    params = {}
    for part in challenge.replace("Bearer ", "").split(","):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            params[key] = value.strip('"')
    realm = params["realm"]
    query = urllib.parse.urlencode(
        {"service": params.get("service", ""), "scope": params.get("scope", f"repository:{repo}:pull")}
    )
    status, body, _ = fetch(f"{realm}?{query}")
    if status >= 300:
        raise RuntimeError(f"token endpoint returned {status}")
    return json.loads(body)["token"]


def base_url(registry):
    override = os.environ.get("ENCLAVE_OCI_REGISTRY")
    if override:
        return override.rstrip("/")
    return f"https://{registry}"


def select_platform_manifest(registry, repo, entries, accept, token):
    """Resolve a multi-arch index to the linux/amd64 image manifest."""
    if not entries:
        raise RuntimeError("manifest index has no entries")
    candidates = [e for e in entries if e.get("platform", {}).get("os") == "linux"]
    for entry in candidates:
        if entry.get("platform", {}).get("architecture") == "amd64":
            chosen = entry
            break
    else:
        chosen = (candidates or entries)[0]
    digest = chosen["digest"]
    status, body, _ = fetch(
        f"{base_url(registry)}/v2/{repo}/manifests/{digest}",
        {"Accept": accept},
        token,
    )
    if status >= 300:
        raise RuntimeError(f"platform manifest {digest} fetch returned {status}")
    resolved = json.loads(body)
    if "manifests" in resolved:
        raise RuntimeError("nested manifest index is not supported")
    return resolved


def pull(image, path):
    registry, repo, tag = parse_ref(image)
    if tag.startswith("@"):
        reference = tag[1:]
    else:
        reference = tag
    manifest_url = f"{base_url(registry)}/v2/{repo}/manifests/{reference}"
    accept = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
    token = None
    try:
        status, body, _ = fetch(manifest_url, {"Accept": accept})
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        challenge = error.headers.get("WWW-Authenticate", "")
        token = bearer_token(registry, repo, challenge)
        status, body, _ = fetch(manifest_url, {"Accept": accept}, token)
    if status >= 300:
        raise RuntimeError(f"manifest fetch returned {status}")
    manifest = json.loads(body)
    if "manifests" in manifest:
        manifest = select_platform_manifest(
            registry, repo, manifest["manifests"], accept, token
        )
    layers = manifest.get("layers", [])
    if not layers:
        raise RuntimeError("manifest has no layers")
    os.makedirs(path, exist_ok=True)
    for layer in layers:
        digest = layer["digest"]
        status, blob, _ = fetch(f"{base_url(registry)}/v2/{repo}/blobs/{digest}", {}, token)
        if status >= 300:
            raise RuntimeError(f"blob {digest} fetch returned {status}")
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as archive:
            for member in archive.getmembers():
                target = os.path.realpath(os.path.join(path, member.name))
                if os.path.commonpath([target, os.path.realpath(path)]) != os.path.realpath(path):
                    raise RuntimeError(f"layer escapes rootfs: {member.name}")
            # Real images carry absolute symlinks (/bin/arch ->
            # /usr/bin/arch) and device nodes; Python 3.14's default
            # "data" filter rejects both. The daemon validates and
            # rewrites the extracted tree before installing it, and the
            # member-name escape check above bounds extraction, so trust
            # the archive here. Older Pythons lack the filter parameter.
            try:
                archive.extractall(path, filter="fully_trusted")
            except TypeError:
                archive.extractall(path)


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        method = request.get("method")
        if method == "plugin.hello":
            respond(request["id"], {"protocol": 1})
        elif method == "bootstrap.build":
            params = request.get("params", {})
            try:
                pull(params["image"], params["path"])
            except Exception as error:  # noqa: BLE001 - surfaced to the daemon
                respond(request["id"], error=str(error))
            else:
                respond(request["id"], {})
        else:
            respond(request["id"], error=f"unknown method {method}")


if __name__ == "__main__":
    main()
