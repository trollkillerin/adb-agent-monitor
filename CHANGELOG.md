<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Changelog

All notable changes to ADB Agent Monitor are documented here.
The format is based on Keep a Changelog, and this project uses
semantic versioning. The license is GPL-3.0-only, except for the
Material Symbols "settings" gear under the Apache License 2.0
(see `NOTICE.md`).

## Unreleased

## 1.0.5

### Fixed

- The unsigned APK now carries the same alignment extra field
  apksigner writes when signing (`tools/align_apk.py` replaces
  the zipalign step), so the unsigned build is byte-identical
  to the signed release apart from the signature itself. That
  is what F-Droid's reproducible-build verification checks
  before distributing the upstream-signed APK; with zipalign
  padding it failed the digest comparison even though every
  entry's contents matched. No app behavior changes.

## 1.0.4

### Added

- `client/send.py setup` now offers optional agent identity
  after the authenticated token verification succeeds: a display
  name and a logo path, both skippable (Enter skips, `-` clears
  a previously configured value). Entered values are validated
  with the runtime rules and stored in `config.env` with mode
  600, but nothing is sent during setup; identity is only ever
  sent later, and the app only accepts it while the user keeps
  the identity opt-in on.
- Adversarial and fault-injection tests for the client, covering
  hostile or malformed server replies and injected failures, so
  the honest-reporting rules below are checked against replies
  that try to look like success without being one.
- Compatibility matrix template in `docs/COMPATIBILITY.md`, with
  Tested / Not tested / Not compatible states for the native
  socket-destroy helper under SELinux enforcing, the
  `app_process` fallback, the root-permission probe, the Toybox
  awk process-tree collection, the packaged ABIs, and identity
  opt-in on and off. Every row starts as Not tested: a result
  only counts as tested with verified on-device evidence, not
  merely because the app compiled or installed.

### Fixed

- Dark header gradient is now pure black with varying alpha
  instead of a translucent gray band, which showed as a strip
  of light pixels in the empty header area next to the agent
  bubble.
- `client/send.py identity` now reports honest exit codes
  instead of success whenever the request was sent: exit 0 only
  when the app explicitly answers `accepted` (or the identity
  is already current / none is configured), exit 2 when the app
  answers `ignored_opt_out` because the user has not enabled
  identity opt-in and nothing was stored, and exit 1 when the
  result is not confirmed (network failure, malformed or
  unexpected reply, or rejection as invalid).

## 1.0.3

### Fixed

- Root-permission probe callbacks now check `isDestroyed()`
  before touching the UI: closing the activity while the
  `id -u` probe waits on the root manager no longer lets the
  late callback reopen the root shell or start the client poll
  and `adbd` watcher for a destroyed instance, nor update the
  Settings switch or toast from a destroyed activity. The
  persisted setting still reflects the probe result either way.

## 1.0.2

### Added

- Native `SOCK_DESTROY` helper (`app/src/main/cpp/sockdestroy.c`,
  packaged as `lib/<abi>/libsockdestroy.so` for arm64-v8a,
  armeabi-v7a, x86_64 and x86, compiled with the pinned NDK
  27.2.12479018 clang at API 26, stripped, no build-id).
  Disconnecting a client or the agent now executes it directly
  as root instead of starting an ART VM through `app_process`
  for every socket; the equivalent Java helper remains as
  fallback when the binary is missing or cannot be executed,
  and success is still only reported after `ss` verifies the
  socket pair disappeared. The manifest sets
  `extractNativeLibs=true` so the helper is extracted for direct
  execution. Building from source now also requires the pinned
  NDK; the SBOM lists it as a build tool.

### Fixed

- Directory fsync after atomic renames now opens the directory
  with `Os.open(O_RDONLY|O_DIRECTORY)` and `Os.fsync` instead of
  `FileInputStream(dir)`, which fails with EISDIR on some
  kernels/filesystems and silently skipped the sync there. It
  remains best-effort.
- Process-tree collection no longer depends on `pgrep`: the
  persistent-session tree kill, the one-shot command timeout
  kill (now the same verified script instead of a weaker
  recursive `kill -9`), stopping `adbd` children, and the
  `adbd` restart check collect descendants with one POSIX awk
  invocation per round over `/proc/<pid>/stat`, parsing each
  stat after the last `) ` so a `comm` with spaces or
  parentheses cannot shift fields, with start-time rechecks
  before signalling unchanged. The stated limits are unchanged:
  a process that already detached and reparented itself away
  from the shell may survive.
- Turning on **Allow root features** now proves root is actually
  granted to the app before arming anything: it probes `id -u`
  through the root shell (with time to answer the root manager's
  prompt) and only persists the setting when the shell really is
  uid 0. If the grant is denied, missing or times out, the
  switch reverts to off and an error is shown instead of leaving
  root features enabled but failing on every use. The grant is
  re-proved the same way when the app is reopened, so revoking
  root in the root manager and relaunching the app turns the
  setting back off instead of leaving it on.
- The event server only calls `setSoTimeout` when the header or
  body buffer is empty and the next read can actually block on
  the network, instead of once per buffered byte. Absolute
  header/total deadlines and the 408/431/400 responses are
  unchanged.

## 1.0.1

### Added

- Assisted secure client setup: `client/send.py setup` prompts for
  the event endpoint(s) and the agent machine's private-network IP,
  reads the app-generated pairing token with hidden input (never
  from argv, never through a QR code or short pairing code, and
  with no unauthenticated pairing endpoint), validates every value
  with the runtime rules, preserves other existing config keys,
  writes `config.env` and the token file atomically with mode 600
  in a mode-700 directory, and verifies the result with an
  authenticated `GET /blocked` that sends no presence and never
  lifts the reconnection block. A configuration that cannot be
  verified is reported as not verified, never as success.
- Release notes generated by `tools/release_notes.py` now embed
  this changelog entry for the released version, alongside the APK
  and signing-certificate SHA-256 digests they already carried.

### Fixed

- `RootShell` timeout, output overflow and interruption now kill
  the whole process tree still attached to the persistent root
  shell instead of only destroying the direct `su` process and
  orphaning the command's children. The shell reports its own PID
  before the first command (banner lines are discarded); the tree
  is collected repeatedly and `SIGSTOP`ped so it cannot keep
  spawning, then `SIGKILL`ed and verified gone, with each PID
  rechecked against its `/proc` start time before signalling and
  a shell-`comm` check on the tree root. Limits remain stated in
  `SECURITY.md`: a process that already detached and reparented
  itself away from the shell, or a cleanup that could not start
  because root was turned off first, can still leave descendants
  behind.

## 1.0.0

### Added

- First public release (versionCode 100): real-time display of
  every ADB command an agent runs through the included wrapper,
  with full output, connection state, and presence.
- Root features (opt-in, off by default): other ADB client
  listing, `adbd` child-process watcher, and verified socket
  disconnection of the agent, individual clients, or all clients,
  with a persistent reconnection block.
- Authenticated event server bound only to loopback and private
  VPN (CGNAT/ULA) addresses, random 256-bit pairing token,
  HTTP limits, and an ordered client spool that delivers events
  only on protocol-confirmed receipt.
- Optional agent identity (name, logo, idle/working animation),
  off by default and validated before storage.
- 13 UI languages, automatic/light/dark themes, accent colors,
  and optional glass blur (off by default).
- Reproducible release builds with pinned toolchain and fixed
  zip timestamps, SPDX SBOM, and digest-carrying release notes.
