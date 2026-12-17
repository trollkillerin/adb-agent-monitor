#!/bin/bash
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
# Build a DEBUG APK of ADB Agent Monitor without Gradle, using only the
# Android SDK command-line tools: aapt2 + javac + d8 + zipalign +
# apksigner. See tools/build-common.sh for the reproducibility measures.
#
# Requirements:
#   ANDROID_HOME (or ANDROID_SDK_ROOT) pointing at an SDK with
#     platforms/android-35/android.jar and build-tools/35.0.0/
#   A JDK 17 (JAVA_HOME or javac/keytool in PATH).
#   Python 3 for tools/normalize_zip.py.
#
# The APK is signed with a throwaway debug key generated under build/ on
# first use and reused afterwards. It is NOT a release build and must
# never be distributed as one. The well-known debug password is passed
# to keytool/apksigner through the environment, never on the command
# line, so the same pattern is safe to copy for real keys.
# Output: build/adb-agent-monitor-debug.apk
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/build-common.sh
. tools/build-common.sh

build_unsigned_apk

export ADB_AGENT_MONITOR_DEBUG_PASSWORD="android"
if [ ! -f build/debug.keystore ]; then
  "$KEYTOOL" -genkeypair -keystore build/debug.keystore \
    -storepass:env ADB_AGENT_MONITOR_DEBUG_PASSWORD \
    -keypass:env ADB_AGENT_MONITOR_DEBUG_PASSWORD \
    -alias androiddebugkey -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Android Debug,O=ADB Agent Monitor,C=US" \
    >/dev/null 2>&1
fi
"$APKSIGNER" sign --ks build/debug.keystore \
  --ks-pass env:ADB_AGENT_MONITOR_DEBUG_PASSWORD \
  --key-pass env:ADB_AGENT_MONITOR_DEBUG_PASSWORD \
  --out build/adb-agent-monitor-debug.apk build/aligned.apk
"$APKSIGNER" verify build/adb-agent-monitor-debug.apk
echo "Built build/adb-agent-monitor-debug.apk (DEBUG signature, not for distribution)"
