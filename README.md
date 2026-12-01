<p align="center">
  <img src="assets/logo-256.png" alt="Splinter logo" width="128" height="128">
</p>

<h1 align="center">Splinter</h1>

<p align="center">
  <b>Open-source DPI circumvention for Windows. One toggle, no VPN, no lag.</b><br>
  Written in Rust · MIT / Apache-2.0
</p>

<p align="center">
  <a href="https://github.com/furkanguclu/Splinter/actions/workflows/ci.yml"><img src="https://github.com/furkanguclu/Splinter/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/furkanguclu/Splinter/releases/latest"><img src="https://img.shields.io/github/v/release/furkanguclu/Splinter?color=22d3ee" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-a3e635" alt="Windows 10 | 11">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License">
</p>

<!--
  Screenshot: add a PNG of the app window to docs/images/app.png and uncomment.
  <p align="center"><img src="docs/images/app.png" alt="Splinter app" width="320"></p>
-->

---

## Why Splinter exists

Many internet providers block websites with **Deep Packet Inspection (DPI)**: a box in the provider's network
reads the name of the site you are opening (the *SNI* in the first TLS packet, or the `Host` header) and cuts the
connection if it is on a list. Often DNS answers are poisoned as well.

Splinter defeats that on your own computer. It does **not** route your traffic anywhere else: it is not a VPN
and not a proxy. It only reshapes the first packet of each web connection so the DPI box cannot read the
site name, and it encrypts your DNS so it cannot be poisoned. Your traffic still goes straight to the real site,
at full speed.

It is inspired by [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) and [zapret](https://github.com/bol-van/zapret),
with a focus on being **dead simple** (one toggle) and **safe for games** (game traffic is never touched).

## Features

- **One toggle.** A small app in the style of a VPN client, with a tray icon. No settings needed.
- **Works in the background.** A Windows service keeps it running when the window is closed and, if you want, starts it with Windows.
- **Finds what works on your ISP.** *Find the best settings* tests a dozen methods against blocked sites and keeps the lightest one that works.
- **Encrypted DNS for the whole system.** Every DNS query is answered over HTTPS (Cloudflare, Google or Quad9, whichever responds), with a plain-DNS fallback.
- **Discord, including voice.** Also handles QUIC (HTTP/3) and Discord's voice connection setup.
- **Game safe.** Only a handful of specific packets are ever inspected; all other traffic stays in the kernel.
- **Site tester.** `splinter test` shows which sites are blocked right now.
- **Single exe.** Plus the WinDivert driver files next to it. Nothing to install system-wide except the optional service.

## Install

1. Download the latest `splinter-x.y.z-windows-x64.zip` from the [**Releases** page](https://github.com/furkanguclu/Splinter/releases/latest) and unzip it anywhere
   (for example `C:\Program Files\Splinter`). Keep `splinter.exe`, `WinDivert.dll` and `WinDivert64.sys` together.
2. Double-click **`splinter.exe`** and accept the Administrator prompt (needed to load the packet driver).
3. Click the toggle. Done.

Windows 10 or 11, 64-bit. If you used GoodbyeDPI, the app notices and offers to stop it: two DPI tools at once do not work.

> **SmartScreen** may warn about an unsigned app. Click *More info → Run anyway*, or build it yourself (below).
> Some antivirus products flag every WinDivert-based tool because the driver can intercept traffic.

## Usage

### The app

| | |
|---|---|
| **Big toggle** | Connect / disconnect. |
| **Connect when Windows starts** | Starts the Splinter service at boot. |
| **Find the best settings for my ISP** | Runs the strategy finder and saves the result to `splinter.toml` next to the exe. |
| **Close button** | Hides to the tray. Right-click the tray icon to connect, disconnect or quit. |

Quitting the app does not disconnect you: the service keeps running until you turn the toggle off.

### Command line

The same exe works from a terminal (as Administrator, except `test`):

```text
splinter                  open the app
splinter test [SITES...]  check which sites open right now
splinter find             find the best method and save it to splinter.toml
splinter install          install and start the service (--no-autostart: not at boot)
splinter start | stop     start or stop the service
splinter uninstall        stop and remove the service
splinter run [OPTIONS]    run in the console until Ctrl+C (debugging)
splinter presets          list presets
```

<details>
<summary><code>splinter run</code> options</summary>

| Option | Meaning |
|---|---|
| `-p, --preset <NAME>` | Start from a preset instead of `splinter.toml` |
| `--split <N>` / `--split-sni` | Split after N bytes, or inside the TLS server name |
| `--no-reverse` | Send split parts in normal order |
| `--fake-ttl <TTL>` / `--no-fake` | TTL of the decoy packets, or disable them |
| `--fake-host <HOST>` | Host name inside decoy requests |
| `--doh <URL>` / `--no-doh` | DoH resolver(s), or plain DNS redirect instead |
| `--dns-addr`, `--dns-port`, `--dnsv6-addr`, `--dnsv6-port` | Plain DNS fallback resolver |
| `--no-dns` | Leave DNS alone |
| `--block-quic` | Drop HTTP/3 instead of sending a decoy before it |
| `--no-udp-fake` | No decoys for QUIC and Discord voice |
| `--print-filter` | Show the WinDivert filter and exit |
| `-v`, `-vv` | More logging |

</details>

### Presets

| Preset | What it does |
|---|---|
| `turkey` *(default)* | 2-byte reversed split, TTL 5 decoys (TCP, QUIC, Discord voice), DoH with Yandex `77.88.8.8:1253` as fallback |
| `turkey-nofake` | Same without decoys |
| `turkey-plaindns` | Same as `turkey`, but plain DNS redirect to `77.88.8.8:1253` instead of DoH (the classic GoodbyeDPI-Turkey setup) |
| `dns-only` | Only encrypted DNS |

The defaults are tuned for Turkey, where Splinter was first tested, but the techniques are generic. On other
networks, run *Find the best settings*; contributions of presets for other countries are welcome.

## How it works

Splinter uses the [WinDivert](https://reqrypt.org/windivert.html) driver to lift a few specific packets out of the
Windows network stack, change them and put them back. In short:

| Technique | Idea |
|---|---|
| **TCP split** | The first TLS/HTTP packet is cut in two (after 2 bytes, or inside the site name), so the name is never whole in one packet. |
| **Reverse order** | The second piece is sent first. Servers reassemble it, many DPI boxes do not. |
| **Decoy packet** | A fake request for a harmless site is sent first with a low TTL: it reaches the DPI box but expires before the server. |
| **UDP decoys** | The same for the first QUIC packet and Discord's voice "IP discovery" packet. |
| **Encrypted DNS** | DNS queries are answered locally over DNS-over-HTTPS, so they cannot be read or poisoned. |

Details: [docs/how-it-works.md](docs/how-it-works.md). About Encrypted Client Hello: [docs/ECH.md](docs/ECH.md).

## Games and anti-cheat

Splinter only ever looks at:

- outgoing TCP packets to ports 80/443 that **start** a TLS or HTTP request,
- outgoing DNS queries (UDP 53),
- the first QUIC packet of a connection (UDP 443),
- Discord's 74-byte voice "IP discovery" packet.

All other traffic, including all game traffic, is never copied out of the kernel, so latency is unaffected, and
local network traffic is ignored completely.

Splinter loads the WinDivert driver, like GoodbyeDPI and zapret do. **Some anti-cheat systems may refuse to run
while a packet driver is loaded, and their behaviour can change with updates.** If a game complains, turn
Splinter off from the tray before playing.

## FAQ

**Is this a VPN? Does it hide my IP?**
No. Your traffic goes directly to the sites you visit, from your own IP. Splinter only stops a middlebox from
reading the site name in the first packet. It gives you no anonymity.

**Is it fast?**
Yes. Only the first packet of each connection is touched. There is no server in between.

**Why does it need Administrator rights?**
Loading a packet driver requires them. The app asks via the normal UAC prompt.

**A site still does not open.**
Click *Find the best settings for my ISP*. If nothing works, the site may be blocked by IP address, which no
DPI trick can fix; you would need a VPN for that site.

**Does it send my data anywhere?**
No telemetry. The only third parties are the DNS-over-HTTPS resolvers you choose (default Cloudflare, Google,
Quad9) and the sites you open. `splinter test` and *Find the best settings* connect to the test sites listed in
[`probe.rs`](crates/splinter-core/src/probe.rs).

**How do I remove it?**
Turn it off, then run `splinter uninstall` as Administrator (or use the app, then delete the folder).
The WinDivert driver unloads by itself when no program uses it.

**Is it legal?**
That depends on where you live. You are responsible for how you use it.

## Limitations

- **Windows only** (x86_64). The core is portable; Linux/macOS backends are welcome contributions.
- **IP blocking** cannot be bypassed by DPI tricks.
- **ECH** cannot be added by Splinter; it depends on browser and site support (see [docs/ECH.md](docs/ECH.md)).
- **DPI changes.** Providers update their equipment; a method that works today may stop working. Re-run the finder.
- **Not anonymity.** See the FAQ.

## Building from source

Requirements: [Rust](https://rustup.rs) 1.95 or newer. On Windows, `rustup` offers to install the Visual Studio
C++ Build Tools; accept.

```bat
git clone https://github.com/furkanguclu/Splinter.git
cd Splinter
cargo build --release
```

Then put `WinDivert.dll` and `WinDivert64.sys` from the `x64` folder of
[WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) next to `target\release\splinter.exe`.

Tests run on any OS (no driver needed): `cargo test --workspace`.

Cross-compiling from Linux: `rustup target add x86_64-pc-windows-gnu`, install `mingw-w64`, then
`cargo build --release --target x86_64-pc-windows-gnu`.

### Project layout

```text
crates/
  splinter-core/       platform-independent: packet parsing, TLS/HTTP/DNS/QUIC detection, the decision
                       engine, presets, WinDivert filter builder, site probes. Fully unit tested.
  splinter-windivert/  minimal runtime-loaded WinDivert 2.x bindings
  splinter-cli/        the exe: CLI, packet loop, DoH, strategy finder, Windows service, app
assets/                logo (SVG source, PNG, app icon, GitHub social preview)
docs/                  technical documentation
```

## Contributing

Bug reports, test results from other countries and ISPs, and pull requests are very welcome.
See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately, see [SECURITY.md](SECURITY.md).

## License

Splinter is dual-licensed under **MIT OR Apache-2.0**, at your option: [LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE). Unless you state otherwise, any contribution you submit is dual-licensed the same way.

WinDivert is a separate project by basil00 under LGPL-3.0 / GPL-2.0. It is not part of this repository and is
shipped unmodified next to the exe in releases. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Credits

Ideas (not code) come from these projects. Thank you to their authors:
[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS,
[GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) by cagritaskn,
[zapret](https://github.com/bol-van/zapret) by bol-van and
[SpoofDPI](https://github.com/xvzc/SpoofDPI) by xvzc.
