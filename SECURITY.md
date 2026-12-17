<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Security policy

ADB Agent Monitor is a security-auditing tool, so its own limits are
documented plainly.

## Threat model

- The event server (port 5556) binds only to 127.0.0.1, ::1, and CGNAT (100.64.0.0/10) or IPv6
  ULA (fc00::/7) addresses of the active Android VPN interface --
  never to a VPN address outside those ranges and never to a
  CGNAT/ULA address of an ordinary Wi-Fi/LAN or mobile-data interface. It
  is not reachable from ordinary Wi-Fi/LAN or mobile data, and you
  must not forward it to untrusted networks. Traffic is HTTP inside
  localhost or the private tunnel.
- Every request requires a random 256-bit Bearer token, compared in
  constant time before the body is read. Duplicate Authorization
  headers and Transfer-Encoding are rejected; header and body sizes
  are capped (bodies over 4 MiB are rejected).
- The pairing token is a credential. Whoever holds it can post events
  and lift the reconnection block with allow_connect. The block is
  only a gate on wrapper reconnection (connect/pair/tcpip/reconnect):
  authenticated recent ordinary command events flushed from the spool
  are accepted and confirmed with blocked:true while it stays on, and
  those recent live command events can mark the real
  Connected/Working state; old queued or history-loaded events do not
  resurrect that state. The bundled sender daemon does not probe ADB
  and does not send presence or identity while it knows the block is
  on: it only keeps flushing the spool and polling GET /blocked, and
  identity is deferred until the block is lifted and the target
  verifies again, so presence/identity do not keep the agent marked
  Connected during the block. It does not stop an existing or
  automatically re-established ADB transport or ordinary commands, and
  it does not protect against a compromised sender. "Disconnect
  agent" enables this same block before destroying the agent socket
  (and keeps it on even without root), so disconnecting the agent
  also blocks wrapper reconnection until an explicit allow_connect.
  Presence is sent only while the stored ADB target verifies as state
  "device" (adb get-state/devices) and the block is not on. Store
  the token and the client configuration with mode 600, never commit them, and rotate the
  token in Settings if it may have leaked. Assisted setup
  (`client/send.py setup`) does not change this model: it reads the
  app-generated token with hidden input (never argv, no QR code, no
  short pairing code, no unauthenticated pairing endpoint),
  validates the endpoint/agent IP with the runtime rules, writes
  both files atomically mode 600, and verifies with an
  authenticated GET /blocked that sends no presence and never
  lifts the block.
- Only commands routed through client/adb-agent-monitor.sh are recorded
  with output. Raw adb bypassing the wrapper is visible only as an
  adbd child process when root watching is on, and then only as the
  executable (first ARGS token, which may be a path) and argument count (and pid/ppid): the watcher
  never persists the full command line or arguments, which can carry
  tokens or paths, and never the output.
- Root features (client listing, adbd watcher, socket destruction,
  adb_keys editing, adbd restart) require both the app's own
  "Allow root features" switch (Settings -> Connection, off by
  default; nothing runs as root until it is turned on, and turning
  it off closes the persistent root shell) and your root manager's
  grant. Review what you grant; the app's root commands validate IPs
  and ports strictly and quote or Base64-encode shell parameters.
  Not all root commands share one execution path. Read-only polling
  (client listing, the adbd watcher, disconnect verification
  snapshots, reading adb_keys for the forget-client chooser) runs
  through one persistent `su` session, serialized one command at a
  time, with an 8-second timeout and a 1,000,000-character output
  cap per command. Before the first command on a session the shell
  reports its own self-reported PID ($$, banner lines discarded);
  on timeout, overflow or interruption that PID is used to kill
  the whole process tree still attached to the shell as root:
  descendants are collected repeatedly and SIGSTOPped so they
  cannot keep spawning, then SIGKILLed and verified gone
  (zombies count as gone), each PID rechecked against its /proc
  start time before signalling so a reused PID is never killed,
  and the tree root must still have a shell comm or the kill
  refuses. A process that already detached and reparented itself
  away from the shell before the timeout cannot be attributed to
  the command safely and may survive; if root was turned off
  before the cleanup could start, no new su runs for it and the
  fallback is `destroyForcibly()` on the direct `su` process
  only. State-changing actions (socket
  destruction, adbd restart, stopping adbd child processes,
  adb_keys editing) each run instead as a separate one-shot
  `su -c` process outside the persistent session, with a 20-second
  wait, output drained and discarded, and only the exit code
  acted on. On that timeout the shell's own self-reported PID
  (printed as the first stdout line before the command runs, so
  command output cannot spoof it; no reflection on hidden
  `Process` internals, which have no public API 26 equivalent)
  is used to kill the whole process tree as root. If no PID was
  captured -- for example the root prompt was never granted or a
  shell banner preceded the marker -- or root was turned off
  meanwhile, the fallback is `destroyForcibly()` on the direct
  `su` process only, and descendants it already spawned may
  survive. Socket destruction prefers the bundled native helper
  (`lib/<abi>/libsockdestroy.so`, this project's own C code,
  libc/bionic only, executed directly as root so no ART VM is
  started through `app_process`); if that binary is missing or
  cannot be executed, the equivalent Java helper runs through
  `app_process` instead. Either way success is only reported
  after `ss` verifies the socket pair disappeared, so a helper
  failure is never a false success. Process-tree collection
  reads `/proc/<pid>/stat` with one POSIX awk invocation per
  round and does not depend on `pgrep`.

## Reporting a vulnerability

Report security vulnerabilities privately through GitHub private
vulnerability reporting, not in a public issue:

<https://github.com/trollkillerin/adb-agent-monitor/security/advisories/new>

That link opens a draft security advisory visible only to you and the
maintainer. It works once private vulnerability reporting is enabled
for the repository (maintainer: **Settings -> Security -> Private
vulnerability reporting**; see `docs/RELEASING.md`). If the link is
not available yet, do not post the details publicly: open an issue
that only asks for a private reporting channel, with no technical
details, and wait for the maintainer to enable it.

Please include reproduction steps and the affected version. Do not
include your token, real IP addresses, or device logs containing
personal data in reports. Give the maintainer a reasonable chance to
fix the issue before public disclosure; the advisory thread is where
the fix and disclosure timing are coordinated.

## Agent identity media

Sent agent identity (name, logo, idle/working animations) is ignored
unless the user enables it in Settings; it is off by default.
Enabling it adds `"identityRequested": true` to authenticated
responses only (unauthenticated answers always carry false) until an
identity is accepted; the client treats it as a prompt to configure
and resend identity, never as an instruction to run anything else.
While
the reconnection block is on, the sender daemon does not send
identity (or presence) at all; identity is deferred until the block
is lifted and the ADB target verifies again. When
enabled, identity arrives only inside Bearer-authenticated events. The
app never downloads remote URLs and never reads arbitrary paths pushed
over ADB: the agent downloads any logo on its own side and sends the
bytes in the identity request. Accepted media is validated by magic
bytes, decoded bounds, size and SHA-256 (logo PNG/JPEG/WebP up to
256 KiB and 512x512; animations GIF/animated WebP up to 1 MiB,
512x512, 240 frames, 10 s; no video), stored in app-private storage,
and can be reset to generic in Settings. Invalid or oversized media
is rejected without affecting the event server. A manual name in
Settings takes priority over a sent name; with no name, a localized
generic is shown.
