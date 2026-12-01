# Encrypted Client Hello (ECH) and Splinter

## What ECH is

Normally the first TLS packet (ClientHello) carries the site name (SNI) in clear text. That is exactly what DPI
reads. With **ECH** the real name is encrypted with a public key the site publishes in DNS (an `HTTPS` record),
and the visible "outer" name is a shared one, for example `cloudflare-ech.com` for every Cloudflare site.

## What Splinter can do

- **Deliver ECH keys safely.** ECH keys come from DNS `HTTPS` records. With Splinter's encrypted DNS (DoH) every
  DNS query of Windows, including `HTTPS` record lookups, goes over HTTPS, so the ISP cannot strip or forge the
  keys. Browsers that support ECH can then use it.
- **Protect the outer ClientHello.** An ECH ClientHello is still a ClientHello. The split and decoy tricks apply
  to it like to any other, which helps when an ISP blocks the outer name itself (Russia blocked
  `cloudflare-ech.com` in November 2024).
- **Tell you whether ECH is blocked.** `splinter test` includes `cloudflare-ech.com`. If it shows `BLOCKED`
  without Splinter, your ISP blocks ECH itself.

## What Splinter cannot do

- **Add ECH to an app or a site.** ECH is part of the TLS handshake between the app and the server. The app must
  support it, and the site must publish an ECH key. A packet-level tool cannot turn a normal ClientHello into an
  ECH one without breaking the encryption, which would mean intercepting your TLS. Splinter will not do that.
- **Help sites without ECH.** Today mostly sites behind Cloudflare publish ECH keys. For everything else, the
  split/decoy tricks are what keeps working.

## Browsers

- **Chrome / Edge**: ECH is on by default since Chrome 117. Chrome needs the site's `HTTPS` DNS record.
  Turning on *Settings → Privacy and security → Use secure DNS* makes this the most reliable.
- **Firefox**: ECH is on by default when Firefox uses DNS-over-HTTPS (*Settings → Privacy & Security → DNS over HTTPS*).

You can check it at <https://tls-ech.dev> or <https://crypto.cloudflare.com/cdn-cgi/trace> (`sni=encrypted`).

## Sources

- [Chromium: Intent to Ship TLS Encrypted Client Hello](https://groups.google.com/a/chromium.org/g/blink-dev/c/CmlXjQeNWDI)
- [Mozilla wiki: Encrypted Client Hello](https://wiki.mozilla.org/Security/Encrypted_Client_Hello)
- [RFC 9848: ECH in SVCB/HTTPS records](https://www.rfc-editor.org/rfc/rfc9848.html)
- [heise: Russia censors Cloudflare websites (ECH block)](https://heise.de/-10012537)
- [AdGuard: ECH didn't solve censorship](https://adguard.com/fc/cs/blog/encrypted-client-hello-misconceptions-future.html)
- [CDT: the dynamics of the ECH rollout](https://cdt.org/insights/do-not-stick-out-the-dynamics-of-the-ech-rollout/)
