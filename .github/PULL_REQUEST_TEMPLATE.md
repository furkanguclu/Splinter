## What does this change?

<!-- Short description and the reason for it. Link related issues: "Fixes #123". -->

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` pass
- [ ] New logic in `splinter-core` has unit tests
- [ ] WinDivert filters are not wider than needed (game traffic stays untouched)
- [ ] No TLS interception, no telemetry, no code copied from GPL projects
- [ ] README / docs / CHANGELOG updated if behaviour changed
- [ ] Tested on Windows (say which version and ISP, if relevant)
