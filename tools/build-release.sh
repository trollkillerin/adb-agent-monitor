#!/bin/bash
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
# Build a release-signed APK without Gradle. See
# tools/build-common.sh for the reproducibility measures.
#
# Required environment:
#   ANDROID_HOME or ANDROID_SDK_ROOT with platform 35 + build-tools 35.0.0
#   RELEASE_KEYSTORE        path to the owner's release keystore
#   RELEASE_KEYSTORE_PASSWORD
#   RELEASE_KEY_ALIAS
#   RELEASE_KEY_PASSWORD
#
# The keystore and passwords must come from the owner's secret store.
# They are never generated or committed by this script. Passwords are
# handed to apksigner through the environment (env:NAME), never as
# command-line arguments, so they do not appear in process listings.
# Output: build/adb-agent-monitor-release.apk and its .sha256 file.
# Zip timestamps use the fixed epoch in tools/build-common.sh
# (315532800), never the commit/tag time or an ambient
# SOURCE_DATE_EPOCH, so rebuilding this source from the release tag
# with the same pinned toolchain and signing key reproduces the
# identical APK SHA-256.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/build-common.sh
. tools/build-common.sh

missing=0
for name in RELEASE_KEYSTORE RELEASE_KEYSTORE_PASSWORD RELEASE_KEY_ALIAS RELEASE_KEY_PASSWORD; do
  if [ -z "${!name:-}" ]; then
    echo "Missing required release signing variable: $name" >&2
    missing=1
  fi
done
[ "$missing" -eq 0 ] || { echo "Refusing to build an unsigned or debug-signed release." >&2; exit 1; }
[ -f "$RELEASE_KEYSTORE" ] || { echo "Release keystore not found at RELEASE_KEYSTORE path." >&2; exit 1; }
export RELEASE_KEYSTORE_PASSWORD RELEASE_KEY_PASSWORD

build_unsigned_apk

"$APKSIGNER" sign --ks "$RELEASE_KEYSTORE" \
  --ks-pass env:RELEASE_KEYSTORE_PASSWORD \
  --ks-key-alias "$RELEASE_KEY_ALIAS" \
  --key-pass env:RELEASE_KEY_PASSWORD \
  --out build/adb-agent-monitor-release.apk build/aligned.apk
"$APKSIGNER" verify --verbose build/adb-agent-monitor-release.apk
(cd build && sha256sum adb-agent-monitor-release.apk > adb-agent-monitor-release.apk.sha256)
echo "Built build/adb-agent-monitor-release.apk"
cat build/adb-agent-monitor-release.apk.sha256
