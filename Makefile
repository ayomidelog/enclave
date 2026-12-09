.DEFAULT_GOAL := build

.PHONY: build test test-unit test-integration test-stress check schemas check-schemas errors check-errors sdk-test clippy install update uninstall uninstall-purge clean-debug

build:
	cargo build --release -p enclave

test:
	cargo test --workspace

test-unit:
	cargo test --workspace --test unit_suite

test-integration:
	cargo test -p enclave --test integration_suite -- --ignored

test-stress:
	cargo test -p enclave --test stress_suite -- --ignored

check:
	cargo fmt --all --check
	cargo check --workspace --all-targets

schemas:
	cargo run --quiet -p enclave --bin generate-schemas -- schemas/v1
	cargo run --quiet -p enclave --bin generate-enclavefile-schema -- schemas/v1/enclavefile.schema.json
	cargo run --quiet -p enclave-netpolicy --bin generate-netpolicy-schema -- schemas/v1

check-schemas:
	$(MAKE) schemas
	git diff --exit-code -- schemas

errors:
	cargo run --quiet -p enclave-protocol --bin generate-errors -- docs/errors.md

check-errors:
	$(MAKE) errors
	git diff --exit-code -- docs/errors.md

sdk-test:
	cd packages/sdk && npm ci --ignore-scripts && npm test
	cd packages/testing && npm ci --ignore-scripts && npm test
	cd packages/mcp && npm ci --ignore-scripts && npm test
	cd packages/runtime && npm ci --ignore-scripts && npm test
	python3 -m unittest discover -s packages/python/tests -v

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

install:
	./scripts/install.sh

update:
	./scripts/update.sh

uninstall:
	./scripts/uninstall.sh

uninstall-purge:
	./scripts/uninstall.sh --purge-data

# Reclaim disk from debug build artifacts without touching release:
# incremental-compilation caches and oversized test/deps binaries are
# what filled the disk at 100% twice during development.
clean-debug:
	rm -rf target/debug/incremental
	find target/debug/deps -type f -size +30M -delete
