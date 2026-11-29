.PHONY: fmt lint test doc deny check

fmt:
	cargo fmt --all

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
	cargo nextest run --workspace --no-tests=pass
	cargo test --workspace --doc

deny:
	cargo deny check

check: lint test
