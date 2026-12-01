# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-01

### Added
- Turkish and English interface (follows the Windows language, switchable), light and dark theme.
- *Open quietly in the tray*: the app starts hidden in the tray at sign-in through a Task Scheduler task, with no UAC
  prompt and no console window. Starting the app a second time shows the running one.
- Automatic reconnect: the service restarts a stopped packet engine with back-off, Windows restarts the service if it
  fails, and the app steps in as a last resort.
- Network awareness: the service notices a switch (Wi-Fi to cable, one Wi-Fi to another), uses the settings saved for
  that network or runs the finder for it, and stores the result in `splinter-networks.toml`. `splinter networks` lists them.
- New techniques: multi-position split (`split_pos`, markers `host`, `midhost`, `endhost`, `sld`, `midsld` with offsets),
  decoy fooling `badseq` / `badsum` / `noack`, `auto_ttl`, `fake_repeats`, `fake_split` (fakedsplit), HTTP `host_case`
  and `host_mix`, extra TLS ports.
- Strategy chains: per host / port / protocol rules in `splinter.toml`, like zapret's `--new` profiles.
- Presets `multidisorder`, `fake-badseq`, `autottl`, `chain`. The finder tries about twenty methods.
- IPv6: extension headers (hop-by-hop, destination options) are parsed, `splinter test -6`, the finder also tests IPv6
  when available, IPv6 DoH resolvers and IPv6 plain-DNS fallback.

### Changed
- `splinter find` and the app's finder start from the current settings (DNS etc.) instead of the `turkey` preset.

## [0.2.0] - 2026-12-01

### Added
- The app: one toggle, status, tray icon, *Connect when Windows starts*, GoodbyeDPI conflict detection.
- Windows service (`splinter install`, `uninstall`, `start`, `stop`).
- `splinter test`: reachability test through a clean resolver and a raw TLS handshake.
- `splinter find` / *Find the best settings*: tries split, SNI split and decoy TTL variants and saves the best one to `splinter.toml`.
- System-wide DNS-over-HTTPS (Cloudflare, Google, Quad9) with plain DNS fallback.
- Low-TTL decoys before QUIC Initial packets and Discord voice IP discovery packets.
- Split inside the TLS SNI.
- `turkey-plaindns` preset, logo and app icon, documentation about ECH.

### Changed
- Starting `splinter.exe` without arguments now opens the app. Use `splinter run` for the console mode.

## 0.1.0 - 2026-12-01 (not published)

### Added
- First version: WinDivert packet loop, 2-byte reversed TCP split, TTL decoy, DNS redirect to a resolver on a
  non-standard port, `turkey` preset matching the GoodbyeDPI-Turkey setup.

[Unreleased]: https://github.com/furkanguclu/Splinter/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/furkanguclu/Splinter/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/furkanguclu/Splinter/releases/tag/v0.2.0
