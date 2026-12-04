from __future__ import annotations

import os
import re
import ssl
from dataclasses import dataclass


@dataclass(frozen=True)
class TlsOptions:
    """How to reach a remote daemon over TLS 1.3."""

    address: str
    ca: bytes
    cert: bytes | None = None
    key: bytes | None = None
    server_name: str | None = None


@dataclass(frozen=True)
class RemoteOptions(TlsOptions):
    """TLS options plus an optional bearer token."""

    token: str | None = None


def parse_tls_address(address: str) -> tuple[str, int]:
    """Split a HOST:PORT address, with bracketed IPv6 support."""
    trimmed = address.strip()
    bracketed = re.fullmatch(r"\[([^\]]+)\]:(\d+)", trimmed)
    if bracketed is not None:
        return bracketed.group(1), int(bracketed.group(2))
    plain = re.fullmatch(r"(.*):(\d+)", trimmed)
    if plain is None or not plain.group(1):
        raise ValueError(f"TLS address must be HOST:PORT, got {address!r}")
    return plain.group(1), int(plain.group(2))


def tls_server_name(tls: TlsOptions) -> str:
    """The TLS server name: explicit, else the host part of the address."""
    if tls.server_name:
        return tls.server_name
    host, _ = parse_tls_address(tls.address)
    return host


def tls_from_env() -> RemoteOptions | None:
    """Read remote options from ENCLAVE_TLS_ADDRESS, ENCLAVE_TLS_CA and kin.

    The CA, certificate, and key variables name PEM files; ENCLAVE_TOKEN
    carries a bearer token.
    """
    address = os.environ.get("ENCLAVE_TLS_ADDRESS")
    if not address or not address.strip():
        return None

    def read(name: str) -> bytes | None:
        path = os.environ.get(name)
        if not path:
            return None
        with open(path, "rb") as handle:
            return handle.read()

    ca = read("ENCLAVE_TLS_CA")
    if ca is None:
        raise ValueError("TLS requires ENCLAVE_TLS_CA")
    cert = read("ENCLAVE_TLS_CERT")
    key = read("ENCLAVE_TLS_KEY")
    if (cert is None) != (key is None):
        raise ValueError("a TLS client identity needs both a certificate and a key")
    server_name = os.environ.get("ENCLAVE_TLS_SERVER_NAME") or None
    token = os.environ.get("ENCLAVE_TOKEN") or None
    return RemoteOptions(
        address=address, ca=ca, cert=cert, key=key, server_name=server_name, token=token
    )


def ssl_context(tls: TlsOptions) -> ssl.SSLContext:
    """Build a strict TLS 1.3 client context for a daemon.

    The PEM blobs are staged through a private directory because the
    standard library loads trust and identity from paths, not memory. Both
    loads parse eagerly, so the files are gone before this returns.
    """
    import tempfile

    if (tls.cert is None) != (tls.key is None):
        raise ValueError("a TLS client identity needs both a certificate and a key")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    with tempfile.TemporaryDirectory(prefix="enclave-tls-") as directory:
        ca_path = os.path.join(directory, "ca.pem")
        with open(ca_path, "wb") as handle:
            handle.write(tls.ca)
        context.load_verify_locations(cafile=ca_path)
        if tls.cert is not None and tls.key is not None:
            cert_path = os.path.join(directory, "client.pem")
            key_path = os.path.join(directory, "client.key")
            with open(cert_path, "wb") as handle:
                handle.write(tls.cert)
            with open(key_path, "wb") as handle:
                handle.write(tls.key)
            context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context
