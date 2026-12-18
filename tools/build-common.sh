#!/bin/bash
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
# Shared reproducible build steps for build-debug.sh and
# build-release.sh. Sourced, not executed directly.
#
# Reproducibility measures:
#   * Every zip entry timestamp is pinned to the fixed epoch
#     REPRODUCIBLE_EPOCH below (315532800, 1980-01-01T00:00:00Z, the
#     earliest DOS zip timestamp). It is deliberately NOT derived
#     from the HEAD/tag commit time and NOT taken from an ambient
#     SOURCE_DATE_EPOCH: a release APK may be built before the final
#     release commit and tag exist, and a commit-derived epoch would
#     then make rebuilding from that tag produce a different
#     SHA-256. The fixed epoch makes the APK byte-identical from a
#     pre-tag tree, from the release tag, or from a tarball, given
#     the same source, pinned toolchain, and signing key. (The
#     release workflow's SOURCE_DATE_EPOCH still stamps the SBOM;
#     it must not leak into APK timestamps, so it is overridden
#     here for the build.)
#   * Source and class file lists are sorted with LC_ALL=C, so file
#     system traversal order cannot change the output.
#   * javac runs with -g:none and -proc:none, so no debug attributes
#     or annotation-processor output vary between machines.
#   * tools/normalize_zip.py rewrites the resource zip and the APK
#     with sorted entries, fixed timestamps, permissions, and
#     compression before alignment and signing. Stored entries
#     are aligned by tools/align_apk.py with the same alignment
#     extra field apksigner writes, so signing only appends the
#     signature and the unsigned APK stays byte-identical to the
#     signed one apart from it (F-Droid reproducible builds).
#   * TZ=UTC and LC_ALL=C remove locale/timezone variation.
# With the same pinned toolchain (platform 35, build-tools 35.0.0,
# NDK 27.2.12479018, JDK 17, Python 3.12) and the same signing key,
# two builds produce
# identical APKs. The JDK major and Python minor are verified below
# and the build refuses anything else, instead of silently producing
# a different APK; patch levels float within those pins in CI (the
# two-build comparison in the workflows catches a patch-level change
# that alters output). The GitHub runner label is pinned
# (ubuntu-24.04) but GitHub does not let a workflow pin the exact
# runner image version; sdkmanager itself is pinned by version and
# SHA-256 in tools/setup-android-sdk.sh, which both workflows use
# instead of the runner image's preinstalled copy.
# The full Apache-2.0 license text and its NOTICE ship inside the
# APK at assets/licenses/, because the Material Symbols gear asset
# is redistributed in the APK under that license; the same files
# live in the repository under LICENSES/ (the text is hash-pinned
# by tools/check_repo.py, and tools/generate_sbom.py refuses an APK
# whose bundled copy does not match).
# The debug keystore is generated once under build/ and reused, so
# debug builds are reproducible on one machine; release builds are
# reproducible wherever the owner's key is used.

# Pinned toolchain. Keep in sync with tools/generate_sbom.py and the
# workflows; the tooling tests fail if these drift apart.
BUILD_TOOLS_VERSION="35.0.0"
PLATFORM_VERSION="35"
# Pinned NDK for the native SOCK_DESTROY helper
# (app/src/main/cpp/sockdestroy.c). Install with
# tools/setup-android-sdk.sh "ndk;$NDK_VERSION"; the workflows and
# tools/generate_sbom.py carry the same literal and the tooling
# tests fail if they drift apart.
NDK_VERSION="27.2.12479018"
JDK_VERSION="17"
PYTHON_VERSION="3.12"
MIN_SDK_VERSION="26"
TARGET_SDK_VERSION="35"
# Fixed zip-entry epoch for every build; see the header comment.
# Keep in sync with DOS_MIN_EPOCH in tools/normalize_zip.py and the
# documented value in README.md / docs/RELEASING.md; the tooling
# tests fail if these drift apart.
REPRODUCIBLE_EPOCH="315532800"

build_unsigned_apk() {
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  [ -n "$sdk" ] || { echo "Set ANDROID_HOME to your Android SDK." >&2; return 1; }
  local bt="$sdk/build-tools/$BUILD_TOOLS_VERSION"
  local jar="$sdk/platforms/android-$PLATFORM_VERSION/android.jar"
  local javac="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
  [ -n "${JAVA_HOME:-}" ] && export PATH="$JAVA_HOME/bin:$PATH"
  local tool
  for tool in "$bt/aapt2" "$bt/d8" "$bt/apksigner"; do
    [ -x "$tool" ] || { echo "Missing or not executable: $tool" >&2; return 1; }
  done
  [ -f "$jar" ] || { echo "Missing: $jar" >&2; return 1; }
  command -v python3 >/dev/null || { echo "Missing: python3" >&2; return 1; }
  command -v "$javac" >/dev/null || { echo "Missing: $javac" >&2; return 1; }

  # Pinned toolchain verification: exact build-tools/platform come
  # from the SDK paths above; the JDK major and Python minor must
  # match the pins the SBOM and workflows declare.
  local javac_version python_version
  javac_version="$("$javac" -version 2>&1 | awk '{print $2}')"
  case "$javac_version" in
    "$JDK_VERSION"|"$JDK_VERSION".*) ;;
    *)
      echo "JDK $JDK_VERSION is required (javac reports ${javac_version:-unknown})." >&2
      return 1
      ;;
  esac
  python_version="$(python3 -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
  if [ "$python_version" != "$PYTHON_VERSION" ]; then
    echo "Python $PYTHON_VERSION is required (python3 reports $python_version)." >&2
    return 1
  fi

  # Force the fixed epoch, overriding any ambient SOURCE_DATE_EPOCH
  # (the release workflow sets that variable for the SBOM) and never
  # consulting git: the commit/tag time must not reach the APK.
  SOURCE_DATE_EPOCH="$REPRODUCIBLE_EPOCH"
  export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C

  rm -rf build/gen build/classes build/dex build/native build/res.zip \
    build/res-normalized.zip build/unsigned.apk build/with-dex.apk \
    build/aligned.apk
  mkdir -p build/gen build/classes build/dex build/native

  # Native SOCK_DESTROY helper for every ABI, API 26 (minSdk),
  # packaged as lib/<abi>/libsockdestroy.so and executed directly
  # (extractNativeLibs=true); SockDestroy.java stays as fallback.
  # Deterministic flags: no build-id, no .ident, source paths
  # remapped, stripped. The clang driver names embed the API
  # level, so an NDK without API 26 sysroots fails loudly here.
  local ndk_bin="$sdk/ndk/$NDK_VERSION/toolchains/llvm/prebuilt/linux-x86_64/bin"
  [ -x "$ndk_bin/llvm-strip" ] || {
    echo "Missing pinned NDK $NDK_VERSION under $sdk/ndk;" \
      "install it with tools/setup-android-sdk.sh \"ndk;$NDK_VERSION\"" >&2
    return 1
  }
  local abi_triple abi triple clang
  for abi_triple in \
      "arm64-v8a:aarch64-linux-android" \
      "armeabi-v7a:armv7a-linux-androideabi" \
      "x86_64:x86_64-linux-android" \
      "x86:i686-linux-android"; do
    abi="${abi_triple%%:*}"
    triple="${abi_triple#*:}"
    clang="$ndk_bin/${triple}${MIN_SDK_VERSION}-clang"
    [ -x "$clang" ] || {
      echo "Missing NDK clang driver: $clang" >&2
      return 1
    }
    mkdir -p "build/native/$abi"
    "$clang" -O2 -std=c11 -Wall -Wextra -fPIE -pie \
      -fno-ident -ffile-prefix-map="$PWD=." \
      -Wl,--build-id=none \
      -o "build/native/$abi/libsockdestroy.so" \
      app/src/main/cpp/sockdestroy.c
    "$ndk_bin/llvm-strip" --strip-all \
      "build/native/$abi/libsockdestroy.so"
  done

  "$bt/aapt2" compile --dir app/src/main/res -o build/res.zip
  python3 tools/normalize_zip.py build/res.zip build/res-normalized.zip
  "$bt/aapt2" link -o build/unsigned.apk \
    -I "$jar" --manifest app/src/main/AndroidManifest.xml \
    --java build/gen --min-sdk-version "$MIN_SDK_VERSION" \
    --target-sdk-version "$TARGET_SDK_VERSION" \
    build/res-normalized.zip

  find app/src/main/java build/gen -name '*.java' | LC_ALL=C sort \
    > build/sources.txt
  "$javac" -encoding UTF-8 -source "$JDK_VERSION" -target "$JDK_VERSION" \
    -g:none -proc:none \
    -cp "$jar" -d build/classes @build/sources.txt

  local classes=()
  mapfile -t classes < <(find build/classes -name '*.class' | LC_ALL=C sort)
  "$bt/d8" --lib "$jar" --min-api "$MIN_SDK_VERSION" \
    --output build/dex "${classes[@]}"

  [ -f LICENSES/Apache-2.0.txt ] || {
    echo "Missing: LICENSES/Apache-2.0.txt (full Apache-2.0 text)" >&2
    return 1
  }
  [ -f LICENSES/NOTICE.txt ] || {
    echo "Missing: LICENSES/NOTICE.txt" >&2
    return 1
  }
  python3 tools/normalize_zip.py build/unsigned.apk build/with-dex.apk \
    --add classes.dex=build/dex/classes.dex \
    --add assets/licenses/Apache-2.0.txt=LICENSES/Apache-2.0.txt \
    --add assets/licenses/NOTICE.txt=LICENSES/NOTICE.txt \
    --add-exec lib/arm64-v8a/libsockdestroy.so=build/native/arm64-v8a/libsockdestroy.so \
    --add-exec lib/armeabi-v7a/libsockdestroy.so=build/native/armeabi-v7a/libsockdestroy.so \
    --add-exec lib/x86_64/libsockdestroy.so=build/native/x86_64/libsockdestroy.so \
    --add-exec lib/x86/libsockdestroy.so=build/native/x86/libsockdestroy.so
  python3 tools/align_apk.py build/with-dex.apk build/aligned.apk

  # Expose the tool paths to the signing step in the caller.
  APKSIGNER="$bt/apksigner"
  KEYTOOL="${JAVA_HOME:+$JAVA_HOME/bin/}keytool"
}
