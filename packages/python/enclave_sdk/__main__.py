"""`python -m enclave.runtime`: install, verify, and manage Enclave binaries."""

from .runtime import main

if __name__ == "__main__":
    raise SystemExit(main())
