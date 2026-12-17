<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

## Summary

<!-- What changes, and why? Keep it focused. -->

## Security impact

<!-- Required. State explicitly whether this touches endpoints, token
handling, blocking, root commands, disconnect logic, stored history, or
agent identity media. If it touches none of them, say so. -->

- [ ] Security impact is described above.
- [ ] No success is reported without verification.
- [ ] Binding remains limited to 127.0.0.1, ::1, and CGNAT/ULA addresses of the active Android VPN interface.
- [ ] Token authentication still happens before body parsing.
- [ ] IPs and ports are strictly validated before any root command.
- [ ] No tokens, keystores, real IP addresses, logs, personal captures, or vendor-extracted assets are included.

## Verification

- [ ] `./tools/build-debug.sh` compiles with Android SDK 35 and JDK 17.
- [ ] `python3 tests/test_identity_client.py` and `python3 tests/test_client.py` pass.
- [ ] `python3 tests/test_repo_tooling.py` passes.
- [ ] `python3 tools/check_strings.py` passes.
- [ ] `python3 tools/check_repo.py` passes.
- [ ] Manual verification, if any, is described below without personal data.

<!-- Describe manual verification here, or write "Not applicable". -->

## Strings and documentation

- [ ] New or changed UI strings exist in all 13 language files with matching keys and placeholders, or no UI strings changed.
- [ ] Recorded commands and outputs are not translated.
- [ ] All Markdown documentation is English-only, there is still exactly one README, and documentation links still work.
- [ ] `CHANGELOG.md` has an entry for this change under Unreleased, or the change is not user-visible and needs none.
- [ ] New graphic assets are original or under a GPL-3.0-only-compatible license and documented in `NOTICE.md`, or no assets changed.
- [ ] New files carry SPDX copyright/license headers where the format allows comments.

## Notes for reviewers

<!-- Compatibility notes, device/root-manager differences, or follow-ups. -->
