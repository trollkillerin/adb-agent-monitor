<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Contributing

Thanks for helping keep agent-driven ADB honest and observable.

- Keep the security invariants: binding only to 127.0.0.1, ::1, and CGNAT/ULA addresses of the active Android VPN interface; token
  authentication before body parsing; strict IP/port validation before any root command; verified
  disconnects; and no success message without verification.
- Never commit tokens, keystores, private keys, environment files,
  real IP addresses, logs, captures with personal data, or
  vendor-extracted assets. `tools/check_repo.py` scans the tree and
  every git object reachable from refs, HEAD, and the index (every
  path a blob ever had in a reachable commit tree, commit/tag
  messages, and author/committer/tagger identities) for these;
  unreachable objects, such as unrelated objects a pull-request
  checkout may carry, are ignored. It scans for specific
  personal/product/tool names (stored only as hashes, matched even when fragmented by
  separators, quotes, or zero-width characters), email addresses,
  personal home-directory paths, phone numbers, and device
  serial/IMEI/MAC values; it enforces SPDX headers on the current
  tree, verifies the full Apache-2.0 text in `LICENSES/` byte for
  byte, checks automatically that Markdown documentation is
  English, and never prints matched values. Graphic assets must be
  original or under a GPL-3.0-only-compatible license,
  documented with exact provenance in `NOTICE.md`.
- UI strings live in app/src/main/res/values/strings.xml (English
  base) with 12 additional language files. Add new strings to all 13
  files with matching keys and placeholders; do not leave a value
  identical to English unless it is a brand name or a true cognate
  added to the checker's allowlist with justification. If the string
  count changes, update the documented count in `README.md` in
  the same change; the checker enforces it. Recorded commands/outputs are never translated. All Markdown
  documentation in this repository is English-only (checked
  automatically by `tools/check_repo.py`), and there is exactly one
  README. Duplicate string values warn in every locale; review the
  warnings instead of silencing them.
- Build with ./tools/build-debug.sh (Android SDK platform 35 +
  build-tools 35.0.0, JDK 17, Python 3.12; the build verifies the
  JDK/Python pins) and make
  sure it still compiles before opening a pull request. Also run
  `python3 tests/test_identity_client.py`,
  `python3 tests/test_client.py`,
  `python3 tests/test_repo_tooling.py`,
  `python3 tools/check_strings.py`, and `python3 tools/check_repo.py`.
  CI runs the same checks on pull requests and builds the debug APK
  twice to verify reproducibility.
- Add a `CHANGELOG.md` entry under Unreleased for user-visible
  changes. New files carry SPDX copyright/license headers where the
  format allows comments (`GPL-3.0-only`).
- Use the issue and pull request templates; blank issues are disabled
  so reports carry the information needed to act on them. Security
  vulnerabilities must be reported privately through GitHub private
  vulnerability reporting
  (<https://github.com/trollkillerin/adb-agent-monitor/security/advisories/new>),
  as described in `SECURITY.md`, never in a public issue.
- Follow CODE_OF_CONDUCT.md. For usage questions, see SUPPORT.md.
- Describe behavior changes and their security impact in the PR. If a
  change touches endpoints, token handling, blocking, root commands or
  disconnect logic, say so explicitly; those areas get extra review.
- GitHub Actions are pinned to full commit SHAs. Do not replace a pin
  with a tag; let Dependabot propose pin updates, or update the SHA
  and its version comment together.
