# Licensing and Third-Party Notices

## First-Party Licensing

- **Repository default & `fpe/` (C daemon, eBPF programs, OpenWrt init/config scripts):** Licensed under the GNU General Public License v2.0 or later (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
- **`fpe/luci/` (`luci-app-fpe` LuCI web UI, ucode RPC backend, and rpcd wrapper):** Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [fpe/luci/LICENSE](fpe/luci/LICENSE).
- **Compiled `fpe` binary distribution (`fped`):** Because `fped` statically links `libndpi.a` (licensed under `LGPL-3.0-or-later`), the combined `fpe` binary package is distributed under `GPL-3.0-or-later` (and declared in OpenWrt as `PKG_LICENSE:=GPL-2.0-or-later AND LGPL-3.0-or-later`). The OpenWrt `fpe` package installs `LICENSE`, `THIRD-PARTY-NOTICES.md`, `COPYING-nDPI`, and `ndpi-provenance.txt` under `/usr/share/fpe/`.

## Linked Libraries

| Component | Linkage | License | Source / Provenance |
| --- | --- | --- | --- |
| `libnDPI` | Static (`libndpi.a`) | `LGPL-3.0-or-later` (see notes below) | `https://github.com/ntop/nDPI/archive/c8443f9747efa204fe8673f1fae99f462267d1f5.tar.gz` (SHA-256 `866b0bca45051de17dea2c7ab097033ed3499ab2f59ad99cd85bdef45ac89b76`) |
| `libmnl` | Dynamic (`libmnl0`) | `LGPL-2.1-or-later` | Netfilter Project (`https://netfilter.org/projects/libmnl/`) |
| `libbpf` | Dynamic (`libbpf1`) | `LGPL-2.1-only OR BSD-2-Clause` | Linux kernel / `libbpf` (`https://github.com/libbpf/libbpf`) |
| `libjson-c` | Dynamic (`libjson-c5`) | `MIT` | `json-c` (`https://github.com/json-c/json-c`) |
| `musl` | Dynamic (`libc`, OpenWrt) | `MIT` | `musl` libc (`https://musl.libc.org/`) |

## Pinned `libnDPI` Audit (`--with-only-libndpi --disable-plugin-support`)

Audited against the pinned `ntop/nDPI` commit `c8443f9747efa204fe8673f1fae99f462267d1f5` (built with `--with-only-libndpi --disable-plugin-support --disable-shared --enable-static`, excluding `example/`, `tests/`, and optional plugins):

1. **Core library and dual-licensed dissectors:**
   - Core `libnDPI` is licensed under `LGPL-3.0-or-later` (full text installed as `/usr/share/fpe/COPYING-nDPI`).
   - Upstream `README.license.md` notes that three dissectors (`src/lib/protocols/dns.c`, `src/lib/protocols/quic.c`, `src/lib/protocols/tls.c`) are dual-licensed under `LGPLv3` and a commercial ntop nDPI license. FPE initializes `libnDPI` with `NDPI_LICENSE_NOT_FOR_PROFIT_LGPL` (`fpe/src/native_dpi.c`). Downstream commercial redistributors without a commercial nDPI license must review upstream `README.license.md` (and may use `NDPI_LICENSE_FOR_PROFIT_LGPL` for core LGPLv3-only components).
2. **Embedded third-party components compiled into `libndpi.a`:**
   All audited third-party sources under `src/lib/third_party/` are permissive or `LGPL-3.0-or-later`-compatible; no restricted non-LGPLv3-compatible sources are compiled into `libndpi.a`:
   - **Aho-Corasick (`ahocorasick.c`):** `LGPL-3.0-or-later` — Copyright (C) 2010–2012 Kamiar Kanani; Copyright (C) 2012–2021 ntop.org.
   - **uthash (`uthash.h`):** `BSD-1-Clause` — Copyright (C) 2003–2022 Troy D. Hanson.
   - **CRoaring (`roaring.c`, `roaring_v2.c`):** `Apache-2.0 OR MIT` — Copyright (C) 2016–2022 The CRoaring authors.
   - **libinjection (`libinjection_html5.c`, `libinjection_sqli.c`, `libinjection_xss.c`):** `BSD-3-Clause` — Copyright (C) 2012, 2016 Nick Galbreath.
   - **Patricia trie (`ndpi_patricia.c`):** `BSD-2-Clause` — Copyright (C) 1999–2013 Dave Plonka / Merit Network, Inc.
   - **NetBSD `strptime` (`strptime.c`):** `BSD-2-Clause` — Copyright (C) 1997, 1998, 2005, 2008 The NetBSD Foundation, Inc. (contributed by Klaus Klein).
   - **kdtree (`kdtree.c`):** `BSD-3-Clause` — Copyright (C) 2007–2011 John Tsiombikas.
   - **ball (`ball.c`):** `MIT` — Copyright (C) 2017 Eung Bum Lee.
   - **libcache (`libcache.c`):** `MIT` — Copyright (C) 2017 William Guglielmo.
   - **sha1-fast (`sha1-fast.c`):** `MIT` — Copyright (C) 2017 Project Nayuki.
   - **shoco (`shoco.c`):** `MIT` — Copyright (C) 2014 Christian Schramm.
   - **HyperLogLog (`hll/`):** `MIT`.
   - **gcrypt_light / mbedTLS AES-GCM subset (`gcrypt_light.c`, `gcrypt/`):** `Apache-2.0 OR GPL-2.0-or-later`.
   - **AES / SHA-1 (`aes.c`, `ndpi_sha1.c`):** Public Domain / Unlicense.
