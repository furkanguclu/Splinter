# Third-party notices

## WinDivert 2.2.2

Splinter loads WinDivert at runtime. Release zips include its two binaries unmodified. WinDivert is **not** part of Splinter's source code and is not covered
by Splinter's MIT/Apache-2.0 license.

- Files: `WinDivert.dll`, `WinDivert64.sys` (64-bit, from the `x64` folder of `WinDivert-2.2.2-A.zip`)
- Author: basil00
- License: GNU LGPL v3 or GNU GPL v2, at your choice (full text in `WinDivert-LICENSE.txt`)
- Source code and official binaries: <https://github.com/basil00/WinDivert> (release `v2.2.2`)
- SHA-256 of the files shipped in Splinter release folders:
  - `WinDivert.dll`   `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2`
  - `WinDivert64.sys` `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2`

The files are shipped unmodified, as separate files next to `splinter.exe`, so you can replace them with your
own build of WinDivert 2.2.x at any time.

## Rust crates

`splinter.exe` statically links open-source Rust crates (for example egui/eframe, tray-icon, ureq, rustls,
ring, clap, serde, windows-service). Their licenses are permissive (MIT, Apache-2.0, ISC, BSD and similar);
run `cargo tree` or a tool such as `cargo about` to list them with their license texts.

## Logo

The Splinter logo (`assets/`) is original work of the Splinter project, under the same MIT OR Apache-2.0 terms.
