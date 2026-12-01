# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/furkanguclu/Splinter/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/furkanguclu/Splinter/releases/tag/v0.2.0
