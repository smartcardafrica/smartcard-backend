cargo fmt --all &&
cargo fmt --all -- --check &&
cargo check --all-targets --all-features &&
cargo test --all-targets &&
cargo clippy --all-targets --all-features -- -D warnings