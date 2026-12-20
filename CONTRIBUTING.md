# Contributing to FPE (Flow Policy Engine)

Bug reports, test results on different Linux/OpenWrt targets, documentation improvements, and feature requests are welcome via GitHub Issues.

## Development Workflow & Issue Screening

- Active day-to-day development happens in a private repository using an AI-assisted workflow, and verified releases are published here.
- Because of that, please keep issues actionable: include your OpenWrt/Linux version, kernel version, package version, and reproduction steps or logs (`logread`, `ubus call luci.fpe metrics`).
- Non-constructive criticism, meta-complaints about AI-assisted development, or unactionable drive-by comments will be closed to keep the tracker focused on real bugs and improvements.

## Pull Requests & Licensing

- Please open an issue before submitting a non-trivial PR so we can align on scope and stock-kernel compatibility (`fpe/bpf/fpe-mark.bpf.o` must remain strictly `0` externs, `0` `.ksyms`, `0` CO-RE relocations).
- Run the offline verification checks before submitting:
  ```sh
  python3 fpe/tests/luci-acl-scope.py
  node fpe/tests/ruleaudit.cjs
  node fpe/tests/rule-priorities-unit.cjs
  sh fpe/tests/native-openwrt-adapter.sh
  ```
- FPE is open source (`GPL-2.0-or-later` for the engine and `Apache-2.0` for `luci-app-fpe`). To preserve the option for future dual-licensing alongside the open-source releases, the project maintainer retains copyright ownership of core code; non-trivial external code contributions may require a short, lightweight Contributor License Agreement (CLA) before merge. Bug reports, hardware testing feedback, and ideas never require a CLA.
