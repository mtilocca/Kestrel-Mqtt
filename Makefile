.PHONY: fmt lint test doc deny check fuzz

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

# Fuzz each target (needs nightly + cargo-fuzz). FUZZ_SECS per target.
FUZZ_SECS ?= 300
# Pass the host target explicitly: an Intel-built cargo-fuzz on an Apple
# Silicon Mac would otherwise default to x86_64.
FUZZ_TARGET := $(shell rustc -vV | sed -n 's/^host: //p')
fuzz:
	cd fuzz && mkdir -p corpus/decode corpus/topic
	cd fuzz && cargo +nightly fuzz run --target $(FUZZ_TARGET) decode corpus/decode seeds/decode -- -max_total_time=$(FUZZ_SECS)
	cd fuzz && cargo +nightly fuzz run --target $(FUZZ_TARGET) topic corpus/topic seeds/topic -- -max_total_time=$(FUZZ_SECS)
