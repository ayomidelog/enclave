"""Download, verify, and manage side-by-side Enclave binaries.

Uses the same prefix layout as `enclave runtime`, so the two interoperate.
Dependency-free: downloads use urllib, signatures use the vendored Ed25519 in
:mod:`enclave_sdk._ed25519`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shutil
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ._ed25519 import check as ed25519_check

RELEASE_BASE = "https://github.com/ayomidelog/enclave/releases"
RELEASE_PUBLIC_KEY = """untrusted comment: minisign public key 86F5C41498C72E9B
RWSbLseYFMT1htDAIURO6RAKBCfHpe5G5SpcrUzK/bB+qIBG2xkHvHKT
"""


class RuntimeError(Exception):
    pass


class SignatureError(RuntimeError):
    pass


@dataclass
class Paths:
    prefix: str
    versions: str
    current: str
    trust_key: str


def default_prefix() -> str:
    override = os.environ.get("ENCLAVE_RUNTIME_PREFIX")
    if override:
        return override
    home = os.environ.get("HOME")
    if home:
        return os.path.join(home, ".enclave")
    return "/usr/local/lib/enclave"


def resolve_paths(prefix: str | None = None) -> Paths:
    root = prefix or default_prefix()
    return Paths(
        prefix=root,
        versions=os.path.join(root, "versions"),
        current=os.path.join(root, "current"),
        trust_key=os.path.join(root, "trust", "release.pub"),
    )


def archive_name(arch: str | None = None) -> str:
    machine = arch or platform.machine()
    if machine in ("x86_64", "AMD64"):
        return "enclave-linux-x86_64.tar.gz"
    if machine in ("aarch64", "ARM64"):
        return "enclave-linux-aarch64.tar.gz"
    raise RuntimeError(f"no prebuilt runtime for architecture '{machine}'")


def parse_public_key(text: str) -> tuple[bytes, bytes]:
    lines = [line for line in text.splitlines() if line]
    if len(lines) < 2:
        raise SignatureError("public key file is truncated")
    raw = base64.b64decode(lines[1])
    if len(raw) != 42 or raw[:2] not in (b"Ed", b"ED"):
        raise SignatureError("not a minisign public key")
    return raw[2:10], raw[10:42]


def verification_key(paths: Paths) -> tuple[bytes, bytes]:
    """The verification key: the operator's trust file first, else the release key."""
    if os.path.exists(paths.trust_key):
        with open(paths.trust_key, encoding="utf-8") as handle:
            return parse_public_key(handle.read())
    return parse_public_key(RELEASE_PUBLIC_KEY)


def verify_file(path: str, signature_path: str, key: tuple[bytes, bytes]) -> None:
    key_id, public_key = key
    with open(path, "rb") as handle:
        data = handle.read()
    with open(signature_path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    if len(lines) < 4 or not lines[2].startswith("trusted comment: "):
        raise SignatureError(f"{signature_path} is not a minisig file")
    first = base64.b64decode(lines[1])
    if len(first) != 74:
        raise SignatureError("minisig body is truncated")
    if first[:2] != b"ED":
        raise SignatureError("only prehashed minisign signatures are accepted")
    if first[2:10] != key_id:
        raise SignatureError("signature key id does not match the pinned key")
    signature = first[10:74]
    trusted = lines[2][len("trusted comment: ") :].encode()
    glob = base64.b64decode(lines[3])
    if len(glob) != 64:
        raise SignatureError("minisig global signature is truncated")
    digest = hashlib.blake2b(data, digest_size=64).digest()
    if not ed25519_check(public_key, digest, signature):
        raise SignatureError(f"{path} does not match its signature")
    if not ed25519_check(public_key, signature + trusted, glob):
        raise SignatureError(f"{signature_path} has an invalid global signature")


def installed_versions(paths: Paths) -> list[str]:
    try:
        entries = os.listdir(paths.versions)
    except FileNotFoundError:
        return []
    return sorted(
        name for name in entries if os.path.isdir(os.path.join(paths.versions, name))
    )


def current_version(paths: Paths) -> str | None:
    try:
        with open(paths.current, encoding="utf-8") as handle:
            value = handle.read().strip()
    except OSError:
        return None
    return value or None


def use(paths: Paths, version: str) -> None:
    binary = os.path.join(paths.versions, version, "enclave")
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        raise RuntimeError(f"enclave {version} is not installed under {paths.prefix}")
    _atomic_write(paths.current, f"{version}\n".encode(), 0o644)


def binary_path(paths: Paths, version: str | None = None) -> str:
    selected = version or current_version(paths)
    if not selected:
        raise RuntimeError("no runtime selected; install one or select a version")
    return os.path.join(paths.versions, selected, "enclave")


def remove(paths: Paths, version: str, force: bool = False) -> None:
    directory = os.path.join(paths.versions, version)
    if not os.path.isdir(directory):
        raise RuntimeError(f"enclave {version} is not installed")
    if current_version(paths) == version and not force:
        raise RuntimeError(f"enclave {version} is current; pass force or switch first")
    shutil.rmtree(directory)
    if current_version(paths) == version:
        try:
            os.remove(paths.current)
        except FileNotFoundError:
            pass


def verify(paths: Paths) -> dict[str, Any]:
    versions: list[dict[str, Any]] = []
    ok = True
    for version in installed_versions(paths):
        try:
            with open(
                os.path.join(paths.versions, version, "manifest.json"), encoding="utf-8"
            ) as handle:
                manifest = json.load(handle)
            with open(os.path.join(paths.versions, version, "enclave"), "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            if digest != manifest["sha256"]:
                raise RuntimeError("binary hash does not match the manifest")
            versions.append({"version": version, "ok": True})
        except Exception as error:  # noqa: BLE001 - reported per version
            ok = False
            versions.append({"version": version, "ok": False, "error": str(error)})
    return {"ok": ok, "versions": versions}


def latest_version(channel: str = "stable") -> str:
    if channel == "stable":
        url = "https://api.github.com/repos/ayomidelog/enclave/releases/latest"
    else:
        url = "https://api.github.com/repos/ayomidelog/enclave/releases?per_page=10"
    request = urllib.request.Request(
        url, headers={"User-Agent": "enclave-runtime-py/0.1.0", "Accept": "application/json"}
    )
    with urllib.request.urlopen(request) as response:
        value = json.load(response)
    tag = value.get("tag_name") if isinstance(value, dict) else (value[0] or {}).get("tag_name")
    if not tag:
        raise RuntimeError(f"no release found for channel {channel}")
    return tag.removeprefix("v")


def install(
    version: str | None = None,
    from_path: str | None = None,
    channel: str = "stable",
    prefix: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    paths = resolve_paths(prefix)
    resolved = (version or (None if from_path else latest_version(channel)) or "").removeprefix("v")
    if not resolved:
        raise RuntimeError("install needs a version")
    staging = tempfile.mkdtemp(prefix="enclave-runtime-")
    try:
        if from_path is not None:
            archive = from_path
            source = from_path
            sibling = f"{from_path}.minisig"
            if os.path.exists(sibling):
                verify_file(archive, sibling, verification_key(paths))
        else:
            name = archive_name()
            url = f"{RELEASE_BASE}/download/v{resolved}/{name}"
            archive = os.path.join(staging, name)
            checksum_file = os.path.join(staging, f"{name}.sha256")
            _download(f"{url}.sha256", checksum_file)
            with open(checksum_file, encoding="utf-8") as handle:
                expected = handle.read().split()[0]
            _download(url, archive)
            with open(archive, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            if digest != expected:
                raise RuntimeError(f"{name} does not match its published checksum")
            signature = os.path.join(staging, f"{name}.minisig")
            _download(f"{url}.minisig", signature)
            verify_file(archive, signature, verification_key(paths))
            source = url
        destination = os.path.join(paths.versions, resolved)
        if os.path.isdir(destination) and not force:
            raise RuntimeError(f"enclave {resolved} is already installed; pass force to replace it")
        unpacked = os.path.join(staging, "unpacked")
        os.makedirs(unpacked)
        with tarfile.open(archive, "r:gz") as tar:
            _safe_extract(tar, unpacked)
        binary = _find_binary(unpacked)
        with open(binary, "rb") as handle:
            binary_hash = hashlib.sha256(handle.read()).hexdigest()
        target = os.path.join(staging, "version")
        os.makedirs(target)
        installed_binary = os.path.join(target, "enclave")
        shutil.copyfile(binary, installed_binary)
        os.chmod(installed_binary, 0o755)
        manifest = {
            "version": resolved,
            "sha256": binary_hash,
            "source": source,
            "installed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        with open(os.path.join(target, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2)
        os.makedirs(paths.versions, exist_ok=True)
        shutil.rmtree(destination, ignore_errors=True)
        os.rename(target, destination)
        if current_version(paths) is None:
            use(paths, resolved)
        return manifest
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def doctor(prefix: str | None = None) -> dict[str, Any]:
    paths = resolve_paths(prefix)
    versions = installed_versions(paths)
    current = current_version(paths)
    actions: list[str] = []
    if not versions:
        actions.append("install a runtime: python -m enclave.runtime install --version <version>")
    if current is None and versions:
        actions.append(f"select a version: python -m enclave.runtime use {versions[0]}")
    binary: str | None = None
    try:
        candidate = binary_path(paths)
        if os.access(candidate, os.X_OK):
            binary = candidate
        else:
            raise RuntimeError("binary is not executable")
    except RuntimeError:
        binary = None
        if versions:
            actions.append("repair the install: reinstall the current version")
    return {
        "binary": binary,
        "prefix": paths.prefix,
        "versions": versions,
        "current": current,
        "actions": actions,
    }


def _download(url: str, destination: str) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "enclave-runtime-py/0.1.0"})
    try:
        with urllib.request.urlopen(request) as response, open(destination, "wb") as handle:
            shutil.copyfileobj(response, handle)
    except Exception as error:  # noqa: BLE001 - surfaced with the URL
        raise RuntimeError(f"download failed for {url}: {error}") from error


def _find_binary(directory: str) -> str:
    for entry in os.listdir(directory):
        if entry == "enclave" or entry.startswith("enclave-linux-"):
            return os.path.join(directory, entry)
    raise RuntimeError("archive does not contain an enclave binary")


def _safe_extract(tar: tarfile.TarFile, destination: str) -> None:
    base = os.path.realpath(destination)
    for member in tar.getmembers():
        target = os.path.realpath(os.path.join(destination, member.name))
        if os.path.commonpath([base, target]) != base:
            raise RuntimeError(f"archive member escapes its directory: {member.name}")
    tar.extractall(destination)


def _atomic_write(path: str, data: bytes, mode: int) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=directory or None)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.remove(temporary)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="enclave.runtime")
    sub = parser.add_subparsers(dest="command", required=True)
    install_cmd = sub.add_parser("install")
    install_cmd.add_argument("--version")
    install_cmd.add_argument("--from", dest="from_path")
    install_cmd.add_argument("--channel", default="stable")
    install_cmd.add_argument("--prefix")
    install_cmd.add_argument("--force", action="store_true")
    for name in ("list", "verify", "doctor"):
        command = sub.add_parser(name)
        command.add_argument("--prefix")
    for name in ("use", "remove"):
        command = sub.add_parser(name)
        command.add_argument("version")
        command.add_argument("--prefix")
        if name == "remove":
            command.add_argument("--force", action="store_true")
    path_cmd = sub.add_parser("path")
    path_cmd.add_argument("version", nargs="?")
    path_cmd.add_argument("--prefix")
    args = parser.parse_args(argv)
    try:
        if args.command == "install":
            print(json.dumps(install(args.version, args.from_path, args.channel, args.prefix, args.force), indent=2))
        elif args.command == "list":
            for version in installed_versions(resolve_paths(args.prefix)):
                print(version)
        elif args.command == "use":
            use(resolve_paths(args.prefix), args.version)
        elif args.command == "remove":
            remove(resolve_paths(args.prefix), args.version, args.force)
        elif args.command == "verify":
            report = verify(resolve_paths(args.prefix))
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        elif args.command == "path":
            print(binary_path(resolve_paths(args.prefix), args.version))
        elif args.command == "doctor":
            print(json.dumps(doctor(args.prefix), indent=2))
        return 0
    except RuntimeError as error:
        import sys

        print(f"enclave.runtime: {error}", file=sys.stderr)
        return 1
