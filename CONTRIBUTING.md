# Contributing to FPE (Flow Policy Engine)

Bug reports, test results on different OpenWrt targets, documentation improvements, and feature discussions are always welcome via GitHub Issues.

## Before Opening a Pull Request

- Please open an issue first for non-trivial features or architectural changes so we can align on scope and stock-kernel compatibility.
- Keep `fpe/bpf/fpe-mark.bpf.o` strictly stock-kernel independent (`0` externs, `0` `.ksyms`, `0` CO-RE relocations).
- Run the offline verification checks before submitting:
  ```sh
  python3 fpe/tests/luci-acl-scope.py
  node fpe/tests/ruleaudit.cjs
  node fpe/tests/rule-priorities-unit.cjs
  sh fpe/tests/native-openwrt-adapter.sh
  ```

## Licensing & Contributor Agreement

FPE is open source (`GPL-2.0-or-later` for the engine and `Apache-2.0` for `luci-app-fpe`). To preserve the option for future dual-licensing alongside the open-source releases, the project maintainer retains copyright ownership of core code; non-trivial external code contributions may require a short, lightweight Contributor License Agreement (CLA) before merge. Bug reports, hardware testing feedback, and ideas never require a CLA.
