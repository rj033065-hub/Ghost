.PHONY: build run demo test fmt clippy

build:
	cargo build

run:
	cargo run

demo:
	cargo run -- --demo

test:
	cargo test

fmt:
	cargo fmt --all

clippy:
	cargo clippy --all-targets --all-features -- -D warnings
