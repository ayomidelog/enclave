#!/bin/sh
set -e
if [ "$1" = "0" ]; then
    systemctl --no-reload disable --now enclave.service >/dev/null 2>&1 || :
fi
