<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Changelog

All notable changes to ADB Agent Monitor are documented here.
The format is based on Keep a Changelog, and this project uses
semantic versioning. The license is GPL-3.0-only, except for the
Material Symbols "settings" gear under the Apache License 2.0
(see `NOTICE.md`).

## Unreleased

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
