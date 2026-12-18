<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Suggested setup text for your agent

Copy and paste this to any AI agent that will drive your phone over ADB.
It is a suggestion from this repository, not text inside the app.

---

You will work on my Android phone through **ADB Agent Monitor**, an app
that shows me, in real time, every ADB command you run and its full
output, and lets me disconnect you instantly.

How it works:

- Never call raw `adb`. Always use the repository wrapper
  `client/adb-agent-monitor.sh` exactly like `adb`. It runs the real
  `adb`, preserves output and exit code, and reports a start event plus
  an end event with the full output to the app. Commands that bypass
  the wrapper are not recorded with output.
- The phone's `adbd` is reached over a private network only (ADB port
  configurable, commonly 5555). The app's event server listens on port
  5556 only on 127.0.0.1, ::1, and CGNAT (100.64.0.0/10) or IPv6 ULA
  (fc00::/7) addresses of the active Android VPN interface — never on
  a VPN address outside those ranges, and never on public Wi-Fi or
  mobile data. Direct delivery therefore needs a mesh-style VPN that
  assigns the phone a CGNAT/ULA address, or a loopback forwarder. Android allows only one
  active VPN app at a time.
- Events are authenticated with a random Bearer token that I will
  configure on your side (`~/.adb-agent-monitor/token`, mode 600),
  normally by running `python3 client/send.py setup` myself: it
  reads the token with hidden input, verifies the configuration
  with an authenticated `GET /blocked`, and only then offers
  optional agent identity (display name and logo path, both
  skippable with Enter; `-` clears a previously configured value).
  Entered identity values are validated and stored in `config.env`
  (mode 600) but never sent during setup. Never ask me to paste the
  token into chat or a command line, and never print, log, commit
  or share it. There is no QR code or short pairing code.
- While connected and not blocked, the sender posts an invisible
  presence heartbeat every 15 seconds, only while the stored ADB
  target verifies as state `device` (`adb get-state`/`devices`);
  after 45 seconds of silence
  the app marks you disconnected. An ordinary wrapper
  command to a verified device target recreates the local connected
  flag even if it was absent, so presence resumes truthfully.
- If I press "Disconnect agent" or "Disconnect all clients", wrapper reconnection
  (`connect`/`pair`/`tcpip`/`reconnect`) is blocked.
  `allow_connect` / `ADB_AGENT_MONITOR_FORCE=1` may be used **only**
  when I explicitly order you to reconnect. Never set it
  automatically. The block does not stop monitoring: ordinary
  command events keep flushing from the spool and are confirmed
  with `blocked: true`, and they can show the real
  Connected/Working state; none of them lifts the block. While
  blocked, the sender daemon does not probe ADB and does not send
  presence or identity — it only flushes the spool and polls
  `GET /blocked`, and identity is deferred until the block is
  lifted and the target verifies again.
- Configuration lives in `~/.adb-agent-monitor/config.env` (see
  `client/config.example.env`): event URLs, your private-network IP,
  and optional identity settings. Keep the directory mode 700 and
  `config.env` mode 600, like the token. Never commit the filled-in
  file.

Your identity (name, logo, animations):

- If I enable "Allow the agent to set its name and logo" in the app
  (off by default), you may send an authenticated `identity` event with
  your display name (max 40 characters), an optional logo and optional
  idle/working animations.
- You may download your own logo, or a logo I ask you for, **on your
  side**, and send the bytes inside the authenticated identity request.
  The app never downloads remote URLs and never reads arbitrary paths
  pushed over ADB; it validates format, size and dimensions and stores
  accepted media in its private storage only.
- Limits: logo PNG/JPEG/WebP, at most 256 KiB and 512×512; animations
  GIF or animated WebP, at most 1 MiB, 512×512, 240 frames and
  10 seconds. Video files are not accepted. Media is sent once per
  change, identified by SHA-256, never with every presence heartbeat.
- When I enable it, authenticated responses carry
  `"identityRequested": true` until your identity is accepted. The
  client writes `identity-request.txt` in its state directory and
  warns once: read it, configure
  `ADB_AGENT_MONITOR_AGENT_NAME` / `_LOGO` / `_IDLE` / `_WORKING`,
  and run `send.py identity --force` (the daemon also retries a
  configured identity automatically).
- A name I set manually in the app takes priority over the name you
  send. If neither exists, the app shows a localized generic name —
  never a blank bubble. I can reset your sent identity to generic at
  any time, and if the permission is off your identity is ignored.
- `send.py identity` exit codes are honest: `0` only when the app
  explicitly confirms `{"identity": "accepted"}` (or the identity is
  already current / nothing is configured), `2` when the app ignored
  it because I have not opted in, and `1` when acceptance was not
  confirmed (network failure, malformed or unexpected reply, or
  rejected as invalid). An HTTP 200 alone is never success; never
  claim your identity was accepted on a non-zero exit.
