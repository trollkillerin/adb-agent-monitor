<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# F-Droid submission preparation

This project is prepared for the main F-Droid repository:

- Store listing metadata lives in `fastlane/metadata/android/`
  (en-US and es-ES: title, short and full descriptions,
  per-version changelogs, icon, phone screenshots). F-Droid
  reads it from this repository on every release.
- A draft fdroiddata recipe lives in
  `docs/fdroid/org.adbagentmonitor.yml`. To submit, copy it to
  `metadata/org.adbagentmonitor.yml` in a fdroiddata fork,
  validate with `fdroid lint` and `fdroid build`, then open a
  merge request titled `New App: org.adbagentmonitor`.

The build is reproducible: rebuilding a release tag with the
pinned toolchain (Android platform 35, build-tools 35.0.0,
NDK 27.2.12479018, JDK 17, Python 3.12) produces a
byte-identical unsigned APK, so F-Droid can verify the
upstream-signed binary through `Binaries` and
`AllowedAPKSigningKeys` instead of re-signing with a different
key. That keeps GitHub and F-Droid builds interchangeable for
updates. The F-Droid buildserver ships newer JDK and Python
versions, so the recipe downloads the pinned JDK 17 and
Python 3.12 archives (SHA-256 verified) and installs the
pinned SDK, all outside the source tree under `/tmp`, before
building.

Known review points to expect:

- The build is a custom shell pipeline without Gradle; the
  recipe installs the pinned SDK/NDK with the project's own
  setup script.
- Full functionality needs root and ADB, enabled by the user;
  receiving and displaying events works without root.
- The project history is young; F-Droid usually prefers a few
  months of visible maintenance before inclusion.
