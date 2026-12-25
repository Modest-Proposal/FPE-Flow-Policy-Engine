# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.2.x` release line on OpenWrt 25.12+ and modern Linux (`aarch64` and `x86_64`).

## Threat Model & Built-In Isolation

FPE (`fped`) inspects passive copies of local network packets with embedded `libnDPI` and installs TC BPF/TCX packet-marking programs into the Linux kernel. To minimize blast radius:

- **Privilege drop & capability bounding:** After opening capture sockets, netfilter conntrack, and TC BPF hooks, `fped` drops to an unprivileged `fpe:fpe` account with `NoNewPrivs=1` and retains only `CAP_NET_ADMIN` + `CAP_BPF`.
- **Authenticated local IPC:** The Live Flows query socket (`/var/run/fpe-native/flows.sock`) lives inside a `0700` directory with `0600` permissions and verifies `SO_PEERCRED` caller credentials (`root` or `fpe`).
- **Pre-DPI conntrack admission & flood isolation:** Unconfirmed/spoofed packets are isolated from `libnDPI` allocation via conntrack confirmation and bounded waiting pools.
- **Least-privilege LuCI ACLs:** `luci-app-fpe` grants zero browser-side `uci` access and scopes all RPC methods 1:1 in `/usr/share/rpcd/acl.d/luci-app-fpe.json` (verified in CI by `fpe/tests/luci-acl-scope.py`).
- **Signed OpenWrt feed & hardened binaries:** OpenWrt `apk` v3 feeds are ECDSA P-256 signed (`fpe-feed.pem`); standalone binaries compile with PIE, Full RELRO, NX, `-fstack-protector-strong`, and `_FORTIFY_SOURCE=2`.
- **Standalone `fpe-web` safeguards:** Refuses non-loopback binds without Basic/Bearer auth (unless explicitly overridden for a trusted reverse proxy), enforces `POST` + same-origin CSRF checks on `/api/rpc`, and caps RPC payloads at 128 KiB.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** on `Modest-Proposal/FPE-Flow-Policy-Engine`).

Include:
- Affected component (`fped`, eBPF program, `fpe-rpc.uc`, LuCI UI, `fpe-web`, or OpenWrt feed/packaging)
- FPE version (`fped --version` or installed package version) and OS/kernel version (`uname -a`)
- Clear reproduction steps or minimal sanitized packet/config trigger (never include private household credentials or raw personal captures)

We aim to acknowledge reports within 7 days and coordinate a fix before public disclosure.
