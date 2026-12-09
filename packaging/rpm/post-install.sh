#!/bin/sh
set -e
if [ "$1" = "1" ]; then
    systemctl --no-reload preset enclave.service >/dev/null 2>&1 || :
fi
systemctl daemon-reload >/dev/null 2>&1 || :
systemctl try-restart enclave.service >/dev/null 2>&1 || :
