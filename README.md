<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

<div align="center">

<img src="docs/assets/icon.svg" width="112" height="112" alt="ADB Agent Monitor icon">

# ADB Agent Monitor

**Built by AI. Audited in the open.**

Watch every ADB command your agent runs on your Android device — in real time, with its full output — and cut the connection the moment you decide to.

</div>

<p>
<a href="https://github.com/trollkillerin/adb-agent-monitor/releases/latest"><img src="docs/assets/badges/version.svg" width="102" height="20" alt="Latest release: v1.0.5"></a> <a href="#requirements"><img src="docs/assets/badges/android.svg" width="100" height="20" alt="Android 8.0+ (API 26+)"></a> <a href="#requirements"><img src="docs/assets/badges/root.svg" width="100" height="20" alt="Root required for full features"></a> <a href="NOTICE.md"><img src="docs/assets/badges/license.svg" width="146" height="20" alt="License: GPL-3.0-only, except one Apache-2.0 asset"></a> <a href="NOTICE.md"><img src="docs/assets/badges/asset.svg" width="120" height="20" alt="One asset: Apache-2.0"></a> <a href="#languages"><img src="docs/assets/badges/languages.svg" width="94" height="20" alt="13 languages"></a> <img src="docs/assets/badges/built-by-ai.svg" width="88" height="20" alt="Built by AI">
</p>

ADB Agent Monitor is an advanced-user tool for people who let an AI agent — or any automation — drive their Android phone over ADB and refuse to take its word for what it did. The phone shows each command and its complete output as it happens, lists the other ADB clients connected to the device, and lets you disconnect the agent (which also enables the reconnection block), stop the running command, or disconnect everyone and block reconnection until you explicitly allow it again.

> [!WARNING]
> **Advanced users only. Use at your own risk.**
>
> This is not a general-audience app and it is not distributed through Google Play. Full functionality requires root, ADB access, and a private network between the agent machine and the phone. Review the source code before granting root to any app, including this one.
>
> Receiving and displaying command events works without root. Listing other ADB clients, watching `adbd` child processes, forgetting ADB keys, stopping commands, and disconnecting sockets require root: **Allow root features** must be turned on in the app (it is off by default) and root must be granted in your root manager. Granting root in the manager alone does not enable the app's root features.
>
> The reconnection block is a gate on reconnecting (`connect`/`pair`/`tcpip`/`reconnect` through the wrapper), not a stop on monitoring: authenticated recent ordinary command events flushed from the spool are still accepted and confirmed with `blocked: true`, and they can truthfully show Connected/Working while the block stays on. The bundled sender daemon, however, does not probe ADB and does not send presence or identity while it knows the block is on; it only keeps flushing the spool and polling `GET /blocked`, and identity is deferred until the block is lifted and the ADB target verifies again. It does **not** stop whoever holds the pairing token: the token holder can send `allow_connect` and lift the block. Protect the token like a password.

## Features

<p align="center">
<img src="docs/assets/screenshots/screenshot-1-working.png" width="220" alt="Working state with live ADB command history and full output">
</p>

**Working — live command history.** Every wrapped ADB command appears with its output, exit code, failed connections, and disconnects. The history is searchable, with long-press to copy a command or its output. Output capture is capped per stream; see the limits below for the exact truncation and binary-output rules. **Working** means connected *and* at least one wrapped command is in flight (its start event arrived, its end event has not).

<p align="center">
<img src="docs/assets/screenshots/screenshot-2-connected.png" width="220" alt="Connected state with command history">
</p>

**Connected — connection state at a glance.** The agent bubble shows **Working**, **Connected**, or **Disconnected**. Presence is an invisible heartbeat every 15 seconds, sent only while the stored ADB target verifies as state `device` (`adb get-state`/`devices`), and marked disconnected after 45 seconds of silence; a command still in flight while presence is lost shows as **Disconnected**, not Working. From this screen, with root, disconnecting a client destroys its exact TCP socket in the kernel with `SOCK_DESTROY` and verifies that it disappeared before reporting success. **Disconnect all + persistent block** restarts `adbd`, disconnects every client, and blocks wrapper reconnection (`connect`/`pair`/`tcpip`/`reconnect`) until a human explicitly allows it with `allow_connect`; monitoring does not stop, stale queued events cannot lift the block, and old or history-loaded events do not resurrect connection state. Other ADB clients are listed every 3 seconds with root; long-press a client to forget its key, hide it, or disconnect exactly that client. The root process watcher checks child processes of `adbd` once per second, so commands that bypass the wrapper still leave a trace; for privacy it records only the executable (first ARGS token, which may be a path) and the number of arguments (plus pid/ppid), never the full argument list or command line, and never the output.

<p align="center">
<img src="docs/assets/screenshots/screenshot-3-settings.png" width="220" alt="Settings: connection, display, and language sections">
</p>

**Settings — connection, display, and language.** **Allow root features** is off by default: receiving and displaying command events works without root, while client listing, the `adbd` watcher, key forgetting, stopping commands, and disconnecting sockets require this switch on and root granted in your root manager. **Optional agent identity** lets the agent send its name, logo, and idle/working animations only if the user enables it here; it is off by default. The masked **Authentication token** row opens the pairing-token controls. Display opens theme, accent, and blur options, and **13 UI languages** follow the system language by default, with a manual override in the separate Settings → Language section, including Arabic RTL layout.

<p align="center">
<img src="docs/assets/screenshots/screenshot-4-display.png" width="220" alt="Display settings: autoscroll, blur, command text size, and theme">
</p>

**Display — reading and appearance controls.** **Pause autoscroll** stops new commands from scrolling the list to the bottom, while reopening the app still shows the latest command. **Enable blur** is off by default, leaving only transparency, which is lighter on low-end devices. Command text size is adjustable, and **automatic, light, and dark themes** follow the system theme by default, with a persistent manual override and accent-color selector, including a custom HEX color. Each preset accent is one exact RGB, identical in the light and dark themes, except white becomes black in the light theme and black becomes white in the dark theme; a custom HEX color may be contrast-adjusted per theme. Buttons use elastic feedback — press, drag resistance, stretch, and bounce — implemented in this project's own code.

## Controls on the phone

Long-press the agent bubble to open its controls:

- **Disconnect agent** — enables the persistent reconnection block first (persisted before anything else, and it stays on even without root or if socket destruction fails), then destroys only the agent's ADB socket in the kernel and verifies that exact socket pair disappeared before reporting success. Without the block, the agent's next ordinary command would silently reconnect the socket that was just destroyed; lifting it requires an explicit `allow_connect`, exactly like **Disconnect all clients**.
- **Stop the agent's running command** — stops the agent command currently executing on the device.
- **Disconnect all clients** — restarts `adbd`, disconnects every ADB client, and blocks the agent from reconnecting through the wrapper until a human explicitly allows it again. Ordinary commands are still recorded and shown while blocked; they never lift the block.

Long-press any other ADB client bubble to forget its ADB key, hide that client, or disconnect exactly that client. Client listing, socket disconnection, key forgetting, and stopping commands require **Allow root features** to be on in Settings and root granted in your root manager; receiving and displaying command events works without root.

## How it works

The agent never calls `adb` directly. It calls the wrapper in [`client/`](client/), which runs the real `adb`, preserves its output and exit code, and reports events to the app. Events are queued locally and delivered in order; an event leaves the spool only after the app answers HTTP 200, so events wait instead of being lost when the phone is unreachable.

```mermaid
flowchart LR
    subgraph Agent["Agent machine"]
        A["AI agent / automation"]
        W["client/adb-agent-monitor.sh<br/>wrapper"]
        S["client/send.py<br/>event sender + spool"]
        A --> W
        W --> S
    end

    subgraph Phone["Android phone"]
        D["adbd<br/>ADB port 5555"]
        M["ADB Agent Monitor<br/>event server port 5556"]
        U["You: watch, stop,<br/>disconnect, block"]
        M --> U
    end

    W -->|"ADB commands<br/>private network"| D
    S -->|"command_start / *_end<br/>Bearer-token authenticated"| M
    S -.->|"presence every 15 s<br/>GET /blocked"| M
    M -.->|"disconnect / block<br/>root, SOCK_DESTROY"| D
```

While the block is on, the sender daemon keeps flushing its spool and polling `GET /blocked`, but it never probes ADB and never sends presence or identity: probing could resurrect the transport the user just disconnected, and presence would mark the agent Connected again. Identity is deferred until the block is lifted and the stored ADB target verifies as state `device` again. The app confirms flushed ordinary command events with HTTP 200 and `blocked: true`; HTTP 423 is only the `GET /blocked` answer while blocked, or an older server rejecting an event, and is never a delivery confirmation.

The event server listens only on 127.0.0.1, ::1, and CGNAT (`100.64.0.0/10`) or IPv6 ULA (`fc00::/7`) addresses that belong to the active Android VPN interface — never on a VPN address outside those ranges, never on a CGNAT/ULA address of an ordinary Wi-Fi/LAN or mobile-data interface, and never on any other address. Accepted peers must likewise be loopback, CGNAT, or ULA, and once the agent's address is known, direct non-loopback peers are restricted to that address (loopback forwarders stay allowed). A commercial VPN that happens to assign a CGNAT address on its tunnel cannot be distinguished from a mesh VPN by address alone; the pairing token is what authenticates requests. Every request requires a random 256-bit pairing token, compared in constant time before the request body is read.

The app does not depend on any specific private-network product, but the addressing rule above is exact: direct event delivery needs the phone to have a CGNAT address on its active Android VPN interface (the range mesh VPNs assign), or a loopback forwarder on the phone. A tunnel that only assigns RFC 1918 or other non-CGNAT addresses cannot reach the event server directly. Remember that Android allows only one active VPN app at a time.

## Requirements

| Requirement | Details |
| --- | --- |
| Android | 8.0 or newer (API 26+). Android 14+ foreground-service rules apply. |
| Root | Required for full features: client listing, `adbd` watcher, key forgetting, stopping commands, and socket disconnection. Both **Allow root features** in the app (off by default) and a grant in your root manager are required. Event display works without root. |
| ADB access | `adbd` must be reachable from the agent machine, ideally through a private network. Never expose ADB to the public internet. |
| Private network | Any private network or tunnel that makes the phone reachable from the agent machine. |
| Agent machine | A shell environment for the wrapper and Python 3 for the event sender. |
| Pairing token | Generated by the app; copied by the user into the client configuration with restrictive file permissions. |

Root is granted through your root manager, like any other app, and separately gated by the app's own **Allow root features** switch in **Settings → Connection**, which is off by default: nothing runs as root until you turn it on, and turning it off closes the persistent root shell. ADB Agent Monitor never grants itself anything.

Visual compatibility by Android version:

- **Glass blur is optional and off by default** (Settings → Display): the bubbles are translucent only, with no background blur, until you enable it.
- **Android 12+ (API 31+):** with blur enabled, full glass blur behind the bubbles, using the platform render-effect blur.
- **Android 8.0-11 (API 26-30):** the bubbles stay translucent, but without the platform background blur effect.
- **Android 9+ (API 28+):** animated agent identity (animated GIF/WebP idle and working animations).
- **Android 8.0-8.1 (API 26-27):** static agent logo or generic identity instead of animations.
- Elastic button feedback works on every supported Android version.

## Quick start

### 1. Install and open the app

Build it from source as described below, or install the APK from the [latest release](https://github.com/trollkillerin/adb-agent-monitor/releases/latest) after verifying its checksum and signing certificate as described there. Open it once so it generates its random pairing token. Find the token in **Settings → Connection**. If you want client listing, the watcher, and disconnect features, also turn on **Allow root features** in **Settings → Connection** — it is off by default, and root features stay off until you enable it — and grant root in your root manager when the first root action prompts (or beforehand). Enabling only one of the two is not enough.

### 2. Configure the client

On the agent machine, run the assisted setup:

```bash
python3 client/send.py setup
```

It prompts for the app's event endpoint (a local forwarder such as `http://127.0.0.1:5556/event`, or the phone's private-VPN address), this machine's private-network IP, and the pairing token from **Settings → Connection**, which it reads with hidden input. There is no QR code, no short pairing code and no unauthenticated pairing endpoint: the token stays the random 256-bit value the app generated, and it is never taken from the command line, where it would land in shell history and process listings. Setup validates every value, preserves other existing config keys, writes `~/.adb-agent-monitor/config.env` and `~/.adb-agent-monitor/token` atomically with mode 600 in a mode-700 directory, and verifies the result with an authenticated `GET /blocked` that sends no presence and never lifts the reconnection block. If the app does not answer authoritatively, it says the configuration is not verified instead of claiming success. Non-interactive values are available as `--event-urls` and `--agent-ip` (plus `--yes` / `--no-test`); the token is still read with hidden input.

Manual configuration remains possible: copy `client/config.example.env` to `~/.adb-agent-monitor/config.env`, fill in your addresses, put the token in `~/.adb-agent-monitor/token`, and keep the directory mode 700 and both files mode 600. Never commit the filled-in files.

### 3. Route the agent through the wrapper

```bash
client/adb-agent-monitor.sh connect 127.0.0.1:5555
client/adb-agent-monitor.sh -s 127.0.0.1:5555 shell getprop ro.build.id
client/adb-agent-monitor.sh disconnect
```

Adjust the ADB endpoint to however you reach the phone. A local tunnel forwarding to the phone's ADB port is a common setup.

If you pressed **Disconnect agent** or **Disconnect all clients** in the app, the reconnection block is on and reconnecting is a human decision that must be explicit:

```bash
ADB_AGENT_MONITOR_FORCE=1 client/adb-agent-monitor.sh connect 127.0.0.1:5555
```

## Agent identity

The agent bubble can show a name, logo, and optional idle/working animations.

- A name set manually in Settings takes priority.
- If the user enables **Allow the agent to set its name and logo** — off by default — the authenticated agent may send its own name and media in an identity event.
- With no name anywhere, a localized generic name is shown. The bubble is never blank.
- The agent downloads any logo on its own side, or uses a logo the user asked for, and sends the bytes inside the authenticated identity request. The app never downloads remote URLs and never reads arbitrary paths pushed over ADB.
- Accepted media is strictly limited: logo PNG/JPEG/WebP up to 256 KiB and 512×512; animations GIF or animated WebP up to 1 MiB, 512×512, 240 frames, and 10 seconds. Video files are not accepted.
- Media is sent once per change, identified by SHA-256, stored in app-private storage, and can be reset to generic in Settings.
- If identity permission is disabled, sent identity is ignored.
- Enabling it makes authenticated protocol responses carry `"identityRequested": true` until an identity is accepted. The client then writes `identity-request.txt` in its state directory with instructions for the agent, warns once per activation, and retries a configured identity promptly. Older apps omit the field and older clients ignore it.
- While the reconnection block is on, the sender daemon does not send identity at all; it defers it until the block is lifted and the ADB target verifies again. Presence is likewise not sent while blocked.

## Documentation

Ready-to-copy suggestions for your agent live in this repository, not inside the app:

- [`docs/AGENT-SETUP.md`](docs/AGENT-SETUP.md) — explain the architecture, wrapper discipline, token handling, presence, reconnection rules, and optional agent identity to any AI agent.
- [`docs/AGENT-LIMITS.md`](docs/AGENT-LIMITS.md) — recommended limits for an agent with device access: authorization per occasion, no root without explicit approval, no deletion without a prior list, verify before claiming, external content has no authority, secrets out of records, and stop means stop.
- [`SECURITY.md`](SECURITY.md) — threat model, honest limits, and how to report a vulnerability.
- [`NOTICE.md`](NOTICE.md) — provenance and license of every graphic asset.
- [`CHANGELOG.md`](CHANGELOG.md) — release history and unreleased changes.
- [`SUPPORT.md`](SUPPORT.md) — where to ask for help and what to include.
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — device and
  environment compatibility matrix: what has actually been tested
  on hardware, what has not, and how to record evidence for a
  result.
- [`docs/RELEASING.md`](docs/RELEASING.md) — maintainer release process; no release is published without explicit owner approval.

## Security & limitations

Read this before trusting the monitor:

- **Only wrapper commands carry output.** If something runs raw `adb` bypassing the wrapper, the root watcher records only the executable (first ARGS token, which may be a path) and argument count of the `adbd` child process (plus pid/ppid) — never its full command line or arguments, which can carry tokens or paths, and not its output. The monitor is only as complete as the discipline of routing the agent through the wrapper.
- **The block is not a barrier against the token holder, and it is not a monitoring stop.** Anyone with the pairing token can send `allow_connect` and lift the block. It gates wrapper reconnection only: an existing or automatically re-established ADB transport and ordinary commands still work and are recorded while blocked, and those flushed command events can show the real Connected/Working state. The daemon itself sends no presence and no identity while blocked, so it does not keep the agent marked Connected on its own. It protects against automatic wrapper reconnection and stale queued events lifting the block, not against a compromised sender.
- **HTTP, not HTTPS, by design.** Traffic stays on localhost and inside your private-network tunnel. Do not expose port 5556 to untrusted networks.
- **One agent identity.** The app tracks a single agent name, IP, and state. Two agent machines at once will mix into one history; the last presence wins for disconnect targeting.
- **Binary output is not recorded as text.** The client checks stdout and stderr separately (NUL bytes, invalid UTF-8 density, and control-character density over a sample). A stream judged binary is recorded as a note with its exact byte size and SHA-256, not as corrupt text. As a second layer, the app replaces text that still looks binary (at least 200 characters with more than 10% replacement characters in the first 4,000) with `[binary output omitted]`, without a size.
- **Very large output is truncated at capture, and copying truncates too.** The client keeps the head and tail of each stream, up to 512 KiB per stream; beyond that the middle is dropped and the event is flagged as truncated. Separately, long-press copy puts at most 500,000 characters on the clipboard and says so in the toast when it truncates. The event server also rejects request bodies over 4 MiB.
- **Root behavior depends on your device.** `su` prompts, socket destruction, and foreground-service behavior vary by root manager, kernel, and Android version.
- **History is capped.** The app keeps up to 5,000 events and roughly 8 MiB of history. An output longer than 65,536 characters (UTF-16 code units, not bytes) is stored in an app-private file and referenced from the event log; shorter outputs are stored inline.

The event server rejects duplicate `Authorization` headers and `Transfer-Encoding`, caps header and body sizes, strictly validates IPs and ports before any root shell command, quotes or Base64-encodes shell parameters, and canonicalizes output file paths against traversal. Not every root command uses the same execution path. Read-only polling — listing ADB clients, the `adbd` watcher, disconnect verification snapshots, and reading `adb_keys` for the forget-client chooser — runs through one persistent `su` session (`RootShell`), serialized one command at a time, with an 8-second timeout and a 1,000,000-character output cap per command; that session's stderr is drained and discarded, not shown. Before the first command on a session the shell reports its own PID (banner lines are discarded). On timeout, output overflow or interruption, that PID is used to kill the whole process tree still attached to the shell — descendants are collected repeatedly and `SIGSTOP`ped so they cannot keep spawning, then `SIGKILL`ed and verified gone, each PID rechecked against its `/proc` start time before signalling — and the next command starts a fresh session. A process that already detached and reparented itself away from the shell before the timeout cannot be attributed to the command safely and may survive, as may descendants when root was turned off before the cleanup could start (no new `su` runs after opt-out; the fallback is `destroyForcibly()` on the direct `su` process only). The state-changing actions — destroying sockets (through the bundled native `libsockdestroy.so` helper when it can be executed, with the Java helper via `app_process` as fallback), restarting `adbd`, stopping `adbd` child processes, and editing `adb_keys` — instead each run as a separate one-shot `su -c` process, outside the persistent session, with a 20-second wait, output drained and discarded, and only the exit code acted on. On that timeout the shell's own self-reported PID (printed as the first stdout line before the command runs; no reflection on hidden `Process` internals) is used to kill the whole process tree as root; if no PID was captured — for example the root prompt was never granted — or root was turned off meanwhile, the fallback is `destroyForcibly()` on the direct `su` process only, and descendants it already spawned may survive. See [`SECURITY.md`](SECURITY.md) for the full model.

## Languages

The UI ships in 13 languages, 129 strings each: English, Spanish, Simplified Chinese, Portuguese, French, German, Italian, Japanese, Korean, Russian, Hindi, Arabic with RTL layout, and Indonesian. That count is machine-checked: `tools/check_strings.py` fails if the documented count and the base resource file disagree.

By default it follows the system language, falling back to English. **Settings → Language**, its own section separate from Display, offers Automatic plus every language above. The choice is persistent and applies to activities, dialogs, toasts, search, settings, and the service notification. Recorded commands and outputs are never translated.

These are technical translations produced for this project and have **not** been reviewed by native speakers, including Simplified Chinese. Corrections from native speakers are very welcome.

## Build from source

No Gradle required. With an Android SDK (platform 35, build-tools 35.0.0, NDK 27.2.12479018 for the native `SOCK_DESTROY` helper), JDK 17, and Python 3.12 (the build verifies the JDK major and Python minor against the pinned toolchain and refuses anything else):

```bash
ANDROID_HOME=/path/to/android-sdk ./tools/build-debug.sh
```

This produces `build/adb-agent-monitor-debug.apk`, signed with a throwaway debug key generated locally and reused on later builds. It is a debug build, clearly not for distribution as a release.

Builds are reproducible with the documented toolchain: zip timestamps are pinned to a fixed epoch, `315532800` (1980-01-01T00:00:00Z, the earliest DOS zip timestamp), source and class lists are sorted, and the resource zip and APK are normalized before alignment and signing. The epoch is deliberately fixed in `tools/build-common.sh` and `tools/normalize_zip.py`, not taken from the HEAD/tag commit time or from an ambient `SOURCE_DATE_EPOCH`: a release APK may be built before the final release commit and tag exist, so a commit-derived epoch would make rebuilding from that tag produce a different SHA-256. With the fixed epoch, rebuilding the same source from the release tag (or a tarball) with the same pinned toolchain and the same signing key produces the identical APK; do not set `SOURCE_DATE_EPOCH` expecting it to change APK timestamps — the build overrides it for the APK (the release workflow still uses it to stamp the SBOM). Building twice and comparing hashes verifies it:

```bash
ANDROID_HOME=/path/to/android-sdk ./tools/build-debug.sh
sha256sum build/adb-agent-monitor-debug.apk
ANDROID_HOME=/path/to/android-sdk ./tools/build-debug.sh
sha256sum build/adb-agent-monitor-debug.apk
```

CI and the release workflow run exactly that two-build comparison and fail on a mismatch; both install sdkmanager from the command-line tools archive pinned by build number and SHA-256 in `tools/setup-android-sdk.sh`, not from the runner image. For a release, `tools/build-release.sh` signs with the owner's key, taking the keystore path and passwords from the environment only; passwords are passed to `apksigner` through the environment, never as command-line arguments. Keep that keystore out of version control. The included `.gitignore` already excludes keystores, private keys, environment files, tokens, local configuration, logs, and APKs.

## Contributing

Contributions are welcome, especially native-speaker translation fixes, compatibility reports from other root managers and Android versions, and security review.

Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) first. In short: keep the security invariants, never commit tokens, keystores, real IP addresses, logs, or vendor-extracted assets, and describe the security impact of behavior changes explicitly. CI builds the debug APK twice, compares the hashes, and runs the client, tooling, language, and repository hygiene checks on every pull request.

## License

Copyright (C) 2026 trollkillerin.

[GPL-3.0-only](LICENSE). If you improve it, the improvements stay open. One graphic asset, the Material Symbols "settings" gear, is third-party work under the Apache License 2.0: the full license text is in [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt) and ships inside the APK at `assets/licenses/Apache-2.0.txt` (with [`LICENSES/NOTICE.txt`](LICENSES/NOTICE.txt) beside it). See [`NOTICE.md`](NOTICE.md) for the exact provenance of every asset.
