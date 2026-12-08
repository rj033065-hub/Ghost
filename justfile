default: test

build:
    cargo build

run:
    cargo run

demo:
    cargo run -- --demo

ghost:
    cargo run -- --ghost

test:
    cargo test

fmt:
    cargo fmt --all

clippy:
    cargo clippy --all-targets --all-features -- -D warnings
