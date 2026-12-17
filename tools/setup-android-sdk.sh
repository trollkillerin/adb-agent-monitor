#!/bin/bash
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
# Install the pinned Android SDK command-line tools and the exact
# SDK packages passed as arguments, into a fresh SDK root.
#
# The command-line tools archive (which provides sdkmanager) is
# pinned by build number and SHA-256 and verified before anything
# from it runs; the runner image's preinstalled sdkmanager is never
# used, because its version floats with the image. Bump the build
# number and the hash together, from Google's repository, and keep
# tools/generate_sbom.py in sync (the tooling tests check this).
# sdkmanager then installs exactly the requested package versions
# (platform and build-tools are pinned by the callers) and verifies
# each package against Google's repository metadata.
#
# Usage:
#   ANDROID_SDK_ROOT=/path/to/sdk tools/setup-android-sdk.sh \
#       "platforms;android-35" "build-tools;35.0.0"
# Prints the SDK root on stdout's last line and appends
# ANDROID_HOME/ANDROID_SDK_ROOT to $GITHUB_ENV when running in
# GitHub Actions. Requires curl, unzip, sha256sum, and JDK 17.
set -euo pipefail

CMDLINE_TOOLS_BUILD="13114758"
CMDLINE_TOOLS_SHA256="7ec965280a073311c339e571cd5de778b9975026cfcbe79f2b1cdcb1e15317ee"
CMDLINE_TOOLS_ARCHIVE="commandlinetools-linux-${CMDLINE_TOOLS_BUILD}_latest.zip"
CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/${CMDLINE_TOOLS_ARCHIVE}"

sdk_root="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
[ -n "$sdk_root" ] || {
  echo "Set ANDROID_SDK_ROOT to the SDK directory to create." >&2
  exit 1
}
[ "$#" -ge 1 ] || {
  echo "Pass the exact SDK packages to install as arguments." >&2
  exit 1
}
for tool in curl unzip sha256sum; do
  command -v "$tool" >/dev/null || {
    echo "Missing required tool: $tool" >&2
    exit 1
  }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 \
  --output "$work/$CMDLINE_TOOLS_ARCHIVE" "$CMDLINE_TOOLS_URL"
printf '%s  %s\n' "$CMDLINE_TOOLS_SHA256" \
  "$work/$CMDLINE_TOOLS_ARCHIVE" | sha256sum --check --strict -

mkdir -p "$sdk_root/cmdline-tools"
unzip -q "$work/$CMDLINE_TOOLS_ARCHIVE" -d "$work/unpacked"
# The archive contains a single cmdline-tools/ directory; the SDK
# layout sdkmanager expects is cmdline-tools/latest/bin/sdkmanager.
rm -rf "$sdk_root/cmdline-tools/latest"
mv "$work/unpacked/cmdline-tools" "$sdk_root/cmdline-tools/latest"

sdkmanager="$sdk_root/cmdline-tools/latest/bin/sdkmanager"
[ -x "$sdkmanager" ] || {
  echo "sdkmanager missing after unpacking: $sdkmanager" >&2
  exit 1
}
"$sdkmanager" --version
# Accept licenses non-interactively; a closed pipe from `yes` after
# the last prompt is expected and not an error.
yes | "$sdkmanager" --sdk_root="$sdk_root" --licenses >/dev/null || true
"$sdkmanager" --sdk_root="$sdk_root" "$@"
"$sdkmanager" --sdk_root="$sdk_root" --list_installed

if [ -n "${GITHUB_ENV:-}" ]; then
  {
    echo "ANDROID_HOME=$sdk_root"
    echo "ANDROID_SDK_ROOT=$sdk_root"
  } >> "$GITHUB_ENV"
fi
echo "$sdk_root"
