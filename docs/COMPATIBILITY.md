<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Compatibility matrix

This matrix records what has actually been verified on a real
device or emulator, and — just as importantly — what has not.
Root behavior, SELinux policy, and the available shell tools
vary by device, Android version, and root manager, so a feature
that works in one environment cannot be assumed to work in
another. Nothing in this table is a promise; it is a record of
evidence.

## Result states

- **Tested** — the scenario was run in the recorded environment
  and the expected outcome was verified, not just attempted.
  For example: the socket pair really disappeared, the switch
  really reverted after reopening the app, or the identity was
  really stored or really ignored. Compiling, installing, or
  launching the app is not a test result and never earns this
  state on its own.
- **Not tested** — no verified result has been recorded yet.
  This is the default state of every new row, and it says
  nothing about whether the scenario works.
- **Not compatible** — the scenario was run in the recorded
  environment and reproducibly failed there, with the failure
  evidence recorded. This state is scoped to that environment:
  it does not claim the scenario fails everywhere.

## Matrix

| Area | Environment/device | Android/API | Result | Evidence/notes |
| --- | --- | --- | --- | --- |
| Native `libsockdestroy.so` helper under SELinux enforcing | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. `getenforce` Enforcing; disconnecting the agent from the app reported verified success and the ADB socket was destroyed. |
| `app_process` fallback when the native helper is absent | Not recorded yet | Not recorded yet | Not tested | With `libsockdestroy.so` missing or not extracted, disconnecting must fall back to the Java helper via `app_process` and still verify the socket pair disappeared. |
| `app_process` fallback when the native helper exits 126 | Not recorded yet | Not recorded yet | Not tested | A helper that cannot be executed (exit 126) must trigger the fallback, not a false success or a dead end. |
| `app_process` fallback when the native helper exits 127 | Not recorded yet | Not recorded yet | Not tested | A helper that is not found (exit 127) must trigger the fallback, not a false success or a dead end. |
| Root-manager probe, grant allowed | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Turning on Allow root features and granting the prompt kept the switch on after the `id -u` probe. |
| Root-manager probe, grant denied or revoked | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. After revoking the grant and reopening, the switch turned itself off with an error. |
| Root-manager probe on app reopen | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Reopen re-probe detected the revoked grant and persisted root off. |
| Toybox awk process-tree kill (`killTree`) | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Stopping a running `sleep 120` agent command killed the tree early; command output was `Killed` and no sleep process remained. |
| Toybox awk `adbd` child stop (`stopAdbd`) | Not recorded yet | Not recorded yet | Not tested | On a device whose `awk` is Toybox, stopping `adbd` children must collect and stop the right descendants without depending on `pgrep`. |
| ABI `arm64-v8a` | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Installed and ran; native helper executed for the disconnect test. |
| ABI `armeabi-v7a` | Not recorded yet | Not recorded yet | Not tested | Install and run on an `armeabi-v7a` device; the packaged `lib/armeabi-v7a/libsockdestroy.so` must be the one extracted and executed. |
| ABI `x86_64` | Not recorded yet | Not recorded yet | Not tested | Install and run on an `x86_64` device or emulator; the packaged `lib/x86_64/libsockdestroy.so` must be the one extracted and executed. |
| ABI `x86` | Not recorded yet | Not recorded yet | Not tested | Install and run on an `x86` device or emulator; the packaged `lib/x86/libsockdestroy.so` must be the one extracted and executed. |
| Agent identity with opt-in on | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Identity accepted and shown; `send.py identity` exited 0. |
| Agent identity with opt-in off | arm64 device, root manager, Toybox 0.8.13-android | Android 17 / API 37 | Tested | 2026-12-17, v1.0.4/104 pre-release APK SHA-256 a65006ce…f0a. Identity ignored and not stored; `send.py identity` exited 2 with an explicit ignored message. |

## Recording evidence

To move a row out of **Not tested**, update it in the same
change that records the result, and include enough detail for
someone else to reproduce it:

- The app version and versionCode tested, and the APK SHA-256
  when the build is not a published release.
- The device or emulator, the Android version and API level,
  and the root manager and its version when root is involved.
- The SELinux mode (`getenforce` output) for rows that depend
  on it, and which ABI the device actually used.
- The exact steps run and the observed outcome, including how
  the outcome was verified (for example the socket pair gone
  from `ss`, the switch state after reopening the app, or the
  client exit code), plus any error text, exit code, or log
  excerpt that shows a failure.
- The date of the test, so a stale result is visible as stale
  after the relevant code changes.

Never record secrets or personal data as evidence: no pairing
token, no private IP addresses, no device serial numbers, and
no unredacted logs. Redact first, then quote only the lines
that prove the result.

If a later test contradicts an earlier row, update the row and
note what changed instead of silently overwriting history: a
result that held on one Android version or root manager version
may stop holding on the next, and the matrix should show that.
