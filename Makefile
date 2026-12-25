.PHONY: check test clippy build run clean

check:
	cargo check --all-targets

test:
	cargo test --all-targets

clippy:
	cargo clippy --all-targets

build:
	cargo build --release

run:
	cargo run -- --http 127.0.0.1:9095 --no-auth --state ./data/state.json

clean:
	cargo clean
