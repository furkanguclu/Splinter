# Security Policy

Splinter runs with Administrator rights and loads a packet driver, so security bugs matter.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
*Security* tab → *Report a vulnerability*. You will get an answer as soon as possible, and credit in the fix
unless you prefer otherwise.

Useful details: Splinter version (`splinter --version`), Windows version, steps to reproduce, impact.

## Scope

In scope, for example:

- memory safety or parsing bugs in packet handling (`splinter-core`),
- anything that lets another program or a remote party abuse the Splinter service,
- DNS answers that can be spoofed or redirected while DoH is active,
- unsafe handling of `splinter.toml` or the log file.

Out of scope: a censor being able to detect that Splinter is used. Splinter makes blocking harder; it does not
promise to be undetectable and gives no anonymity.

## Supported versions

Only the latest release gets fixes.
