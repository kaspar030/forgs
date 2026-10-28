# Run `just --list` to see available recipes.

default: build

# Build all workspace crates and targets.
build:
    cargo build --workspace --all-targets --all-features --locked

# Run the test suite.
test:
    cargo test --workspace --all-features --locked

# Format all code.
fmt:
    cargo fmt --all

# Check formatting and run clippy (warnings are errors).
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
