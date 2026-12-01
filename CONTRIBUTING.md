# Contributing to Splinter

Thanks for helping! Splinter exists to keep the web reachable for people behind DPI censorship, and every test
report, preset and fix makes it better for someone.

## Ways to help

- **Test reports.** Tell us your country and ISP, whether Splinter works, and the output of `splinter test`
  (with and without Splinter running) and `splinter find`. Use the *Bug report* or *ISP report* issue form.
- **Presets.** If a specific method works reliably for an ISP, propose it as a preset in
  `crates/splinter-core/src/strategy.rs`.
- **Code.** Bug fixes, new techniques, other platforms (the core is portable).
- **Docs and translations** of the README.

## Development setup

```sh
rustup toolchain install stable   # 1.95 or newer
cargo test --workspace            # works on Linux/macOS/Windows, no driver needed
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

To run it you need Windows, Administrator rights, and `WinDivert.dll` + `WinDivert64.sys` (WinDivert 2.2.2, x64)
next to the built exe. `splinter run -vv` prints every handled packet.

## Guidelines

- **Keep the core pure.** `splinter-core` must not depend on WinDivert or Windows. New tricks go there as
  functions of `&[u8] -> Verdict`, with unit tests that build packets with `testutil`.
- **Stay narrow.** Never widen the WinDivert filter beyond what a technique needs. Game and other traffic must
  stay in the kernel. Explain in the PR why a filter change is safe.
- **No interception of encrypted traffic.** Splinter never decrypts or terminates TLS, and never will.
- **No telemetry.** Splinter does not phone home.
- **Do not copy code** from GPL projects. Learning from their ideas is fine; say where an idea came from.
- Run `cargo fmt`, `cargo clippy` and `cargo test` before opening a PR. CI checks all three.
- Keep commits focused and write clear messages.

## License of contributions

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in Splinter is
dual-licensed under MIT OR Apache-2.0, without any additional terms or conditions.
