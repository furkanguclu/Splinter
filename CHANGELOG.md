# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.4] - 2026-12-04

### Added
- Turkish documentation (`README.tr.md`) and English/Turkish app screenshots in the README.

### Fixed
- Moving or updating `splinter.exe` into a new folder no longer fails with `os error 2` (`The system cannot find the file specified`) or silently starts an older copy: starting the service now updates the Windows service path (keeping the *Connect when Windows starts* setting) and the sign-in tray task to the running executable, stopping an older running copy first if needed.
- Clear English/Turkish message when `WinDivert.dll` or `WinDivert64.sys` is missing next to `splinter.exe` (for example when started straight from inside a `.zip` archive).

## [0.2.3] - 2026-12-04

### Changed
- **No impact on games by default.** The WinDivert filter starts with `outbound` whenever no incoming packet is
  needed (every preset except `autottl`, `turkey-plaindns` and `tlsrec`), so incoming game traffic never leaves the
  kernel. Protocol, port and length tests come before the private-address range tests, and Discord's 74-byte voice
  discovery rule only matches destination ports 50000 and up, so games' STUN/UDP packets are never captured.
- Larger WinDivert queue (8192 packets / 16 MiB via `WinDivertSetParam`), crafted packets sent in one
  `WinDivertSendEx` batch, and the packet thread runs at `THREAD_PRIORITY_HIGHEST`.
- Network change detection is event driven (`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`): the
  network is only checked for ~20 s after Windows reports a change, instead of opening a UDP socket every 3 s.
  Falls back to the old polling if notifications cannot be registered.

## [0.2.2] - 2026-12-04

### Added
- **In-memory DNS cache** for DoH answers (1024 entries, LRU): TTLs clamped to 5 s – 1 h, NXDOMAIN/NODATA kept
  15 s, SERVFAIL and truncated answers never cached; cached replies preserve the query's ID/case and age record TTLs.
  The cache starts empty on every connect and network change.
- **Racing DoH**: queries go to the last fastest resolver first; after ~220 ms without an answer (or at once on
  the first query or after a failure) the other resolvers race in parallel and the fastest valid answer wins.
- **TLS record splitting (`tlsrec`)**: the ClientHello's TLS record is re-wrapped into two or more valid records at
  `--tlsrec <LIST>` positions (numbers count from the record body; `host`/`sni`, `midhost`, `endhost`, `sld`, `midsld`
  with `+N`/`-N`). Works alone or combined with TCP splitting, reverse order and decoys; connections are tracked
  and their sequence/ACK/SACK numbers translated (including retransmissions); new `tlsrec` preset and fallback finder candidates.
- **QUIC v2** (RFC 9369) Initial packet recognition alongside QUIC v1, plus chain rule and `fake_repeats` support for UDP decoys.
- **Log rotation**: `splinter.log` rotates to `splinter.log.old` on startup once it exceeds 2 MB.

### Fixed
- Tightened DoH timeouts, added dead-resolver cooldown, cached IPv6 route checks, and expanded bounded DoH worker pool so slow resolvers never stall system DNS.
- Prevented self-capture loops when a plain-DNS fallback is configured on port 53 while DoH is active.
- Resolved priority conflicts between `splinter.toml` and `splinter-networks.toml` (most recently updated wins) and displayed the active configuration source accurately in the app.
- Replaced `netsh` parsing with native Win32 WLAN API (`wlanapi`) so Turkish and non-ASCII Wi-Fi SSIDs are preserved without spawning subprocesses.
- Allowed non-elevated second launches to signal the running tray instance without triggering a redundant UAC prompt.
- Removed the `"Splinter tray"` scheduled task during `splinter uninstall` and stored pre-install autostart toggles without prematurely installing the service.
- Assigned distinct IPv4 Identification values across injected decoy and split segments and guarded against 16-bit packet length overflows on oversized LSO segments.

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

[0.2.4]: https://github.com/furkanguclu/Splinter/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/furkanguclu/Splinter/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/furkanguclu/Splinter/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/furkanguclu/Splinter/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/furkanguclu/Splinter/releases/tag/v0.2.0
