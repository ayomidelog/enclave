"""Local rootfs-cache maintenance: fetch/import/export."""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RootfsExportResult:
    action: str
    cache: str
    source: str
    output: str


@dataclass(frozen=True)
class RootfsImportResult:
    action: str
    cache: str
    path: str


def default_state_dir() -> str:
    """The CLI's default state directory for this platform/user."""
    env_dir = os.environ.get("ENCLAVE_STATE_DIR")
    if env_dir:
        return env_dir
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return "/root/.local/state/enclave"
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return os.path.join(xdg, "enclave")
    return os.path.join(os.path.expanduser("~"), ".local", "state", "enclave")


def _has_rootfs_content(path: Path) -> bool:
    return all((path / name).is_dir() for name in ("bin", "etc", "usr"))


class RootfsResource:
    """Mirrors `enclave rootfs` (host-local; no daemon involvement).

    Import drops the cache `index.json`; the daemon rebuilds it (with its
    own fingerprint/digest computation) on next ensure.
    """

    def __init__(self, state_dir: str | None = None):
        self._state_dir = state_dir

    def _resolve_state_dir(self, state_dir: str | None) -> str:
        return state_dir or self._state_dir or default_state_dir()

    def _target(
        self, suite: str | None, base: bool, state_dir: str | None
    ) -> tuple[str, Path]:
        if (suite is not None) == bool(base):
            raise ValueError("choose exactly one of suite or base")
        entry = "base" if base else str(suite)
        if (
            not entry
            or "/" in entry
            or entry in (".", "..")
            or any(ord(ch) < 0x20 for ch in entry)
        ):
            raise ValueError(f"invalid cache key '{entry}'")
        cache_root = Path(self._resolve_state_dir(state_dir)) / "sandboxes" / "rootfs-cache"
        return entry, cache_root / entry

    def _cache_root(self, state_dir: str | None) -> Path:
        return Path(self._resolve_state_dir(state_dir)) / "sandboxes" / "rootfs-cache"

    def export(
        self,
        output: str,
        suite: str | None = None,
        base: bool = False,
        state_dir: str | None = None,
    ) -> RootfsExportResult:
        """Export the cached rootfs for `suite`/`base` to a tar archive."""
        entry, source = self._target(suite, base, state_dir)
        if not _has_rootfs_content(source):
            raise FileNotFoundError(
                f"rootfs cache '{entry}' does not exist or is incomplete at {source}"
            )
        parent = Path(output).parent
        parent.mkdir(parents=True, exist_ok=True)
        mode = "w:gz" if str(output).endswith((".gz", ".tgz")) else "w"
        with tarfile.open(output, mode) as archive:
            archive.add(source, arcname=entry)
        return RootfsExportResult(
            action="export", cache=entry, source=str(source), output=str(output)
        )

    def import_(
        self,
        archive: str,
        suite: str | None = None,
        base: bool = False,
        replace: bool = False,
        state_dir: str | None = None,
    ) -> RootfsImportResult:
        """Import a rootfs tar archive into the cache for `suite`/`base`."""
        return self._import(archive, suite, base, replace, state_dir, "import")

    # `import` is a keyword; expose the natural name too.
    import_archive = import_

    def fetch(
        self,
        url: str,
        suite: str | None = None,
        base: bool = False,
        replace: bool = False,
        state_dir: str | None = None,
    ) -> RootfsImportResult:
        """Download a rootfs archive from `url`, then import it."""
        with tempfile.TemporaryDirectory(prefix="enclave-rootfs-fetch-") as scratch:
            name = url.rstrip("/").rsplit("/", 1)[-1] or "rootfs.tar.gz"
            local = os.path.join(scratch, name)
            with urllib.request.urlopen(url, timeout=1800) as response, open(
                local, "wb"
            ) as out:
                shutil.copyfileobj(response, out)
            return self._import(local, suite, base, replace, state_dir, "fetch")

    def _import(
        self,
        archive: str,
        suite: str | None,
        base: bool,
        replace: bool,
        state_dir: str | None,
        action: str,
    ) -> RootfsImportResult:
        entry, destination = self._target(suite, base, state_dir)
        if not os.path.isfile(archive):
            raise FileNotFoundError(
                f"archive {archive} does not exist or is not a regular file"
            )
        if destination.exists():
            if not replace:
                raise FileExistsError(
                    f"rootfs cache destination {destination} already exists; "
                    "pass replace to overwrite it"
                )
            shutil.rmtree(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="enclave-rootfs-import-") as scratch:
            with tarfile.open(archive, "r:*") as bundle:
                bundle.extractall(scratch, filter="fully_trusted")
            root = self._locate(Path(scratch))
            destination.mkdir(parents=True, exist_ok=True)
            shutil.copytree(root, destination, dirs_exist_ok=True)
        # The daemon recomputes index fingerprints/digests itself; dropping
        # the stale index makes its next ensure rebuild from the new tree.
        (self._cache_root(state_dir) / "index.json").unlink(missing_ok=True)
        return RootfsImportResult(action=action, cache=entry, path=str(destination))

    @staticmethod
    def _locate(extract_dir: Path) -> Path:
        if _has_rootfs_content(extract_dir):
            return extract_dir
        candidates = [
            child
            for child in sorted(extract_dir.iterdir())
            if child.is_dir() and _has_rootfs_content(child)
        ]
        if len(candidates) == 1:
            return candidates[0]
        if not candidates:
            raise ValueError(
                f"archive did not contain a recognizable rootfs layout under {extract_dir}"
            )
        raise ValueError(
            f"archive contained multiple rootfs-like directories under {extract_dir}; "
            "keep a single rootfs payload per archive"
        )
