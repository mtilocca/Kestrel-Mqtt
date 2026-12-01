.PHONY: fmt lint test doc deny check fuzz nostd e2e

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

# The protocol crates must build without `std` (ADR-014). thumbv7em is an
# ARM Cortex-M4/M7 microcontroller target: it has no `std` at all.
NOSTD_TARGET := thumbv7em-none-eabihf
nostd:
	rustup target add $(NOSTD_TARGET)
	cargo build -p kestrel-codec -p kestrel-topic -p kestrel-client --target $(NOSTD_TARGET)

check: lint test nostd

# Fuzz each target (needs nightly + cargo-fuzz). FUZZ_SECS per target.
FUZZ_SECS ?= 300
# Pass the host target explicitly: an Intel-built cargo-fuzz on an Apple
# Silicon Mac would otherwise default to x86_64.
FUZZ_TARGET := $(shell rustc -vV | sed -n 's/^host: //p')
fuzz:
	cd fuzz && mkdir -p corpus/decode corpus/topic
	cd fuzz && cargo +nightly fuzz run --target $(FUZZ_TARGET) decode corpus/decode seeds/decode -- -max_total_time=$(FUZZ_SECS)
	cd fuzz && cargo +nightly fuzz run --target $(FUZZ_TARGET) topic corpus/topic seeds/topic -- -max_total_time=$(FUZZ_SECS)

# Smoke, integration (pytest + Paho) and end-to-end tests against a real
# broker, like a user would run it (tests/e2e/README.md).
e2e:
	bash tests/e2e/run.sh smoke integration e2e
