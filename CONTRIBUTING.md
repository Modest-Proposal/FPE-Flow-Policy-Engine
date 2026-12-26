# Contributing to FPE (Flow Policy Engine)

Thank you for helping improve FPE. Bug reports, setup questions, hardware compatibility reports, documentation improvements, and pull requests are all welcome via GitHub Issues and PRs.

## Where to Start

- **Setup questions or policy sharing:** Open a **Question, Setup Help & Policy Sharing** issue.
- **Bugs or install failures:** Open a **Bug Report** issue. Diagnostics are optional if installation or startup failed — include whatever error text you saw, and ask if you'd like help safely collecting logs.
- **Hardware & link testing:** Open a **Hardware & Throughput Compatibility Report** with your router/CPU, kernel, topology, and observed CPU/RAM.
- **Security vulnerabilities:** Please do **not** open a public issue. Use [Private Vulnerability Reporting](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/security/advisories/new).

## Development Workflow & Triage Expectations

- Day-to-day development happens in a private repository with an AI-assisted workflow directed and reviewed by the maintainer, and verified releases are synced here.
- Actionable reports (platform, kernel/FPE versions, and steps or error output) are triaged first. Issues that stay reproducible and scoped to FPE behavior get prioritized fastest.

## Pull Requests & Licensing

- For non-trivial changes, please open an issue first to align on scope and stock-kernel compatibility (`fpe-mark.bpf.o` and `fpe-pair.bpf.o` must remain strictly `0` externs, `0` `.ksyms`, `0` CO-RE relocations).
- Run the offline verification checks before submitting:
  ```sh
  python3 fpe/tests/luci-acl-scope.py
  node fpe/tests/ruleaudit.cjs
  node fpe/tests/rule-priorities-unit.cjs
  sh fpe/tests/native-openwrt-adapter.sh
  ```
- FPE is open source (`GPL-2.0-or-later` for the engine and `Apache-2.0` for `luci-app-fpe`). To preserve the option for future dual-licensing alongside the open-source releases, the project maintainer retains copyright ownership of core code; non-trivial external code contributions may require a short, lightweight Contributor License Agreement (CLA) before merge. Bug reports, hardware testing feedback, and ideas never require a CLA.
