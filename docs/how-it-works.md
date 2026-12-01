# How Splinter works

This page explains the techniques in more depth. Code references point into `crates/splinter-core`.

## 1. What a DPI box sees

When your browser opens `https://example.com`, the first packet of the TCP connection is a **TLS ClientHello**.
It contains the site name in clear text (the *Server Name Indication*, SNI). For plain HTTP, the first packet
contains `Host: example.com`. A DPI box reads that name and, if it is on a block list, it

- sends a TCP reset to both sides, or
- silently drops the packets so the connection times out, or
- injects a redirect to a warning page (plain HTTP).

Separately, ISP DNS servers often answer blocked names with a wrong address, and some ISPs **intercept all DNS
traffic on UDP port 53**, so changing your DNS server in Windows does not help.

## 2. Capturing only what matters

Splinter opens the WinDivert driver with a narrow filter (`filter.rs`). The kernel copies a packet to Splinter
only if it is:

| Packet | Why |
|---|---|
| Outgoing TCP to port 443 whose payload starts with `16 03` (a TLS handshake) | the ClientHello |
| Outgoing TCP to port 80 whose payload starts with an HTTP method | the HTTP request |
| Outgoing UDP to port 53 | DNS queries |
| Outgoing UDP to port 443, ≥ 1200 bytes, long-header (QUIC Initial) | HTTP/3 handshake |
| Outgoing UDP of exactly 74 bytes starting with `00 01 00 46` | Discord voice IP discovery |

Private and link-local destinations are excluded. Everything else never leaves the kernel, which is why games
and downloads are unaffected. Run `splinter run --print-filter` to see the exact filter.

## 3. TCP split and reverse order (`engine.rs`)

The captured segment is replaced by two segments with the same TCP connection:

```
original:  [ seq=1000 | 16 03 01 02 00 01 00 01 fc 03 03 ... SNI "blocked.example" ... ]

split:     [ seq=1000 | 16 03 ]
           [ seq=1002 | 01 02 00 01 00 01 fc ... SNI "blocked.example" ... ]
```

A DPI box that only looks at single packets cannot find a complete ClientHello. With **reverse order** the
second piece is sent first; the server's TCP stack puts them back together, but many DPI boxes give up on
out-of-order data. With **split inside SNI** the cut is made in the middle of the host name itself.

## 4. Decoy packets with a low TTL (`fake.rs`)

Before the real data, Splinter sends a **decoy**: a complete, valid-looking ClientHello (or HTTP request) for a
harmless site (`www.w3.org`), in the same TCP connection with the same sequence number, but with the IP **TTL set
to a small value (5 by default)**.

Every router decrements the TTL; the packet is dropped when it reaches 0. With TTL 5 the decoy travels far
enough to pass the ISP's DPI box, which then records the connection as "www.w3.org, allowed", but it expires
before reaching the real server, which therefore never sees it. The real (split) ClientHello follows and is no
longer inspected.

The right TTL depends on how many hops away the DPI box is. That is one of the things *Find the best settings*
tries (TTL 3 to 10).

## 5. UDP: QUIC and Discord voice (`udp.rs`)

- **QUIC (HTTP/3)** carries the site name inside its first, "Initial" packet. Splinter sends a low-TTL decoy
  QUIC Initial with random content before it. Alternatively, `--block-quic` drops QUIC so browsers fall back to
  TCP, where the TCP tricks apply.
- **Discord voice**: before joining a voice channel, the Discord client sends a 74-byte "IP discovery" packet to
  the voice server. Some DPI systems recognise it and block the voice flow. A low-TTL decoy with the same
  header is sent first. Only that single packet is touched; the voice stream itself is not.

## 6. Encrypted DNS (`runtime.rs`, `doh.rs`)

When DoH is enabled (default), every outgoing DNS query captured on UDP 53 is **not sent** to the network.
Instead, a worker thread sends the same query over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484))
to the first resolver that works:

1. `https://1.1.1.1/dns-query` (Cloudflare)
2. `https://8.8.8.8/dns-query` (Google)
3. `https://9.9.9.9/dns-query` (Quad9)

The URLs use IP addresses, so there is no DNS lookup needed to find the resolver and no name in the TLS
handshake that could be blocked. The answer is wrapped in a UDP packet that looks exactly like a reply from the
DNS server Windows asked, and injected **inbound**. Windows, browsers and games notice nothing.

If none of the resolvers answers, the query is sent as plain DNS to Yandex DNS on port **1253**, which ISPs that
intercept port 53 do not touch.

Without DoH (`--no-doh`), Splinter instead rewrites queries to go to that port-1253 resolver and rewrites the
replies back (a small NAT table keyed by local port and DNS transaction id, `dns.rs`).

## 7. Finding the right settings (`probe.rs`, `find.rs`)

`splinter test` resolves each test site through a clean resolver, opens a TCP connection to port 443 and sends a
ClientHello with the site's name. A ServerHello (or TLS alert) back means the server was reached; a reset,
timeout or silent close means it was blocked. No TLS library is needed because the handshake is never completed.

`splinter find`:

1. tests all sites without Splinter to see which are blocked,
2. for each candidate method (least invasive first), starts the engine with it and tests the blocked sites again
   (plus two control sites, so a method that breaks normal sites is rejected),
3. stops at the first method that opens everything, or keeps the best one,
4. saves it to `splinter.toml`.

## 8. The service and the app

`splinter.exe` is one binary with three roles:

- **app** (no arguments): elevates via UAC, shows the window and tray icon, and controls the service,
- **service** (`service-run`, started by Windows): loads `splinter.toml` (or the `turkey` preset) and runs the engine,
- **CLI** (`test`, `find`, `run`, `install`, ...).

The engine runs only in the service, so closing or quitting the app does not change your connection.
