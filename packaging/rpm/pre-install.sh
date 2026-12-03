#!/bin/sh
set -e
if ! getent group enclave >/dev/null; then
    groupadd --system enclave
fi
