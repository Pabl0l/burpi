.PHONY: test test-unit test-integration test-property test-bench test-e2e test-all test-coverage test-ci fmt clippy

test: test-unit test-integration test-property

test-unit:
	cargo test --lib

test-integration:
	cargo test --test integration

test-property:
	cargo test --test property

test-bench:
	cargo bench

test-e2e:
	cargo test --test e2e

test-all:
	cargo test --all
	cargo bench --no-run

test-coverage:
	cargo tarpaulin --all --out Html

fmt:
	cargo fmt

fmt-check:
	cargo fmt -- --check

clippy:
	cargo clippy --all-targets -- -D warnings

clippy-lib:
	cargo clippy --lib -- -D warnings

clean:
	cargo clean

build:
	cargo build

build-release:
	cargo build --release

bench:
	cargo bench

help:
	@echo "Available targets:"
	@echo "  test              - Run unit + integration + property tests"
	@echo "  test-unit         - Run unit tests only (fast)"
	@echo "  test-integration  - Run integration tests (wiremock)"
	@echo "  test-property     - Run property-based tests (proptest)"
	@echo "  test-bench        - Run benchmarks"
	@echo "  test-e2e          - Run E2E CLI tests"
	@echo "  test-all          - Run all tests + compile benchmarks"
	@echo "  test-coverage     - Generate coverage report"
	@echo "  fmt               - Format code"
	@echo "  fmt-check         - Check formatting"
	@echo "  clippy            - Run clippy on all targets"
	@echo "  clippy-lib        - Run clippy on lib only"
	@echo "  clean             - Clean build artifacts"
	@echo "  build             - Debug build"
	@echo "  build-release     - Release build"
	@echo "  bench             - Run benchmarks"
