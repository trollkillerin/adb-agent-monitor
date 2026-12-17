#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Generate a deterministic SPDX 2.3 JSON SBOM for a release APK.

The app has no third-party runtime libraries: it is Android
framework code compiled with aapt2/javac/d8 plus this project's own
native SOCK_DESTROY helper (app/src/main/cpp/sockdestroy.c, compiled
with the pinned NDK clang for four ABIs, libc/bionic only). The one
third-party component shipped inside the APK is the Material Symbols
"settings" gear asset (Apache License 2.0, see NOTICE.md), and the
SBOM lists it explicitly instead of implying the APK is
single-license. The SBOM also lists the pinned build toolchain
(Android build-tools/platform, NDK, JDK, and Python, which rewrites
the zip deterministically) as build tools, and states the absence
of bundled libraries explicitly instead of implying a dependency
scan happened.

Hashes and file analysis: every package that can be hashed carries
SHA-256 checksums (the APK, the gear source asset, and the pinned
command-line tools archive). When the CLI analyzes a real APK, the
APK package is filesAnalyzed with a packageVerificationCode and a
files section carrying SHA-1 and SHA-256 for every entry, including
the gear and the bundled Apache-2.0 license text; the CLI refuses
an APK whose bundled license text is missing or does not match the
pinned repository copy, or whose gear source asset has drifted from
its pinned hash. Packages that are not file-analyzed say so
explicitly (filesAnalyzed: false) instead of implying a scan.

Determinism: the SBOM creation timestamp (only the SBOM's; APK zip
timestamps use the fixed epoch 315532800 in tools/build-common.sh
and tools/normalize_zip.py, never this variable) comes from
SOURCE_DATE_EPOCH, which the release workflow pins to the released
commit. There is no silent
default: a missing or invalid epoch is an error, because an
SBOM stamped 1970 (or "now") would not be reproducible.

Usage:
    SOURCE_DATE_EPOCH=<commit epoch> generate_sbom.py \
        --apk build/adb-agent-monitor-release.apk \
        [--manifest app/src/main/AndroidManifest.xml] \
        --output sbom.spdx.json
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import zipfile
from pathlib import Path

from release_notes import sha256_file
from validate_release_tag import manifest_version

# Keep in sync with the pinned toolchain in tools/build-common.sh and
# the workflows. The tooling tests fail if these drift apart.
BUILD_TOOLS_VERSION = "35.0.0"
PLATFORM_VERSION = "35"
NDK_VERSION = "27.2.12479018"
JDK_VERSION = "17"
PYTHON_VERSION = "3.12"
# Keep in sync with tools/setup-android-sdk.sh.
CMDLINE_TOOLS_BUILD = "13114758"
CMDLINE_TOOLS_SHA256 = (
    "7ec965280a073311c339e571cd5de778b9975026cfcbe79f2b1cdcb1e15317ee")
# Pinned hashes of the redistributed third-party asset and of the
# full Apache-2.0 text bundled with it (repo and APK assets).
GEAR_SOURCE_PATH = "app/src/main/res/drawable/ic_settings_qs.xml"
GEAR_SOURCE_SHA256 = (
    "567fb1836b3b51a62bf051782e6bceb1cee668339d6896e95154690718ef6e34")
APACHE_LICENSE_PATH = "LICENSES/Apache-2.0.txt"
APACHE_LICENSE_ASSET = "assets/licenses/Apache-2.0.txt"
APACHE_LICENSE_SHA256 = (
    "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def _package(name, spdx_id, version, license_id, copyright_text,
             supplier, download, comment, purpose="OTHER",
             sha256=None):
    package = {
        "name": name,
        "SPDXID": spdx_id,
        "versionInfo": version,
        "supplier": supplier,
        "downloadLocation": download,
        "filesAnalyzed": False,
        "licenseConcluded": license_id,
        "licenseDeclared": license_id,
        "copyrightText": copyright_text,
        "primaryPackagePurpose": purpose,
        "comment": comment,
    }
    if sha256 is not None:
        package["checksums"] = [{
            "algorithm": "SHA256",
            "checksumValue": sha256,
        }]
    return package


def analyze_apk(apk_path):
    """SPDX file entries for every entry of a real APK.

    Returns (files, verification_code). Raises ValueError if the
    bundled Apache-2.0 license text is missing or does not match
    the pinned repository copy: an APK redistributing the gear
    without its license text must not get a clean SBOM.
    """
    files = []
    sha1_values = []
    license_seen = False
    with zipfile.ZipFile(apk_path) as archive:
        names = sorted(name for name in archive.namelist()
                       if not name.endswith("/"))
        for index, name in enumerate(names):
            data = archive.read(name)
            sha1 = hashlib.sha1(data).hexdigest()
            sha256 = hashlib.sha256(data).hexdigest()
            sha1_values.append(sha1)
            if name == APACHE_LICENSE_ASSET:
                license_seen = True
                if sha256 != APACHE_LICENSE_SHA256:
                    raise ValueError(
                        f"bundled {APACHE_LICENSE_ASSET} does not "
                        f"match the pinned Apache-2.0 text")
            if name in ("res/drawable/ic_settings_qs.xml",
                        APACHE_LICENSE_ASSET):
                license_id = "Apache-2.0"
                copyright_text = "Copyright Google LLC" \
                    if name.endswith("ic_settings_qs.xml") \
                    else "NOASSERTION"
            elif name.startswith("META-INF/"):
                license_id = "NOASSERTION"
                copyright_text = "NOASSERTION"
            else:
                license_id = "GPL-3.0-only"
                copyright_text = "Copyright (C) 2026 trollkillerin"
            files.append({
                "name": f"./{name}",
                "SPDXID": f"SPDXRef-File-{index}",
                "checksums": [
                    {"algorithm": "SHA1", "checksumValue": sha1},
                    {"algorithm": "SHA256", "checksumValue": sha256},
                ],
                "licenseConcluded": license_id,
                "copyrightText": copyright_text,
            })
    if not license_seen:
        raise ValueError(
            f"APK does not bundle {APACHE_LICENSE_ASSET}; refusing "
            f"to generate an SBOM for an APK that redistributes "
            f"the Apache-2.0 gear without its license text")
    # SPDX package verification code: SHA-1 of the concatenated,
    # sorted SHA-1 checksums of the analyzed files.
    verification = hashlib.sha1(
        "".join(sorted(sha1_values)).encode("ascii")).hexdigest()
    return files, verification


def build_sbom(apk_name, apk_sha256, version, epoch, files=None,
               verification_code=None):
    if not _SHA256_RE.match(apk_sha256 or ""):
        raise ValueError("APK SHA-256 must be 64 lowercase hex digits")
    if not _VERSION_RE.match(version or ""):
        raise ValueError(f"version {version!r} is not X.Y.Z")
    if not isinstance(epoch, int) or epoch <= 0:
        raise ValueError("epoch must be a positive SOURCE_DATE_EPOCH")
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
    apk = _package(
        "ADB Agent Monitor", "SPDXRef-Package-APK", version,
        "GPL-3.0-only AND Apache-2.0",
        "Copyright (C) 2026 trollkillerin; Material Symbols "
        "\"settings\" icon Copyright Google LLC",
        "Person: trollkillerin", "NOASSERTION",
        "No third-party runtime libraries are bundled; the APK "
        "contains only this project's code (including the native "
        "libsockdestroy.so helper for four ABIs, libc/bionic only), "
        "Android framework calls, and the Material Symbols gear "
        "asset listed separately.",
        purpose="APPLICATION")
    apk["fileName"] = apk_name
    apk["checksums"] = [{
        "algorithm": "SHA256",
        "checksumValue": apk_sha256,
    }]
    gear = _package(
        "Material Symbols \"settings\" icon",
        "SPDXRef-Package-MaterialSymbolsSettings", "NOASSERTION",
        "Apache-2.0", "Copyright Google LLC",
        "Organization: Google LLC",
        "https://fonts.google.com/icons",
        "Third-party graphic asset shipped inside the APK as "
        "res/drawable/ic_settings_qs.xml (source: "
        "app/src/main/res/drawable/ic_settings_qs.xml, whose "
        "SHA-256 is this package checksum; Filled style, "
        "FILL 1, wght 400, GRAD 0, opsz 24; path data unchanged, "
        "fill color set). The full Apache-2.0 text ships in the "
        "repository at LICENSES/Apache-2.0.txt and inside the APK "
        "at assets/licenses/Apache-2.0.txt. See NOTICE.md for "
        "exact provenance.",
        sha256=GEAR_SOURCE_SHA256)
    build_tools = _package(
        "Android SDK build-tools", "SPDXRef-Package-BuildTools",
        BUILD_TOOLS_VERSION, "Apache-2.0",
        "Copyright Google LLC and the Android Open Source Project",
        "Organization: Google LLC",
        "https://developer.android.com/tools/releases/build-tools",
        f"Build tool only (aapt2, d8, zipalign, apksigner), with "
        f"platform android-{PLATFORM_VERSION}. Not shipped inside "
        f"the APK.")
    ndk = _package(
        "Android NDK", "SPDXRef-Package-NDK", NDK_VERSION,
        "Apache-2.0",
        "Copyright Google LLC and the Android Open Source Project",
        "Organization: Google LLC",
        "https://developer.android.com/ndk",
        "Build tool only (pinned clang compiling "
        "app/src/main/cpp/sockdestroy.c for arm64-v8a, "
        "armeabi-v7a, x86_64 and x86 at API 26, stripped, no "
        "build-id). The compiled helper ships inside the APK; "
        "the NDK itself does not.")
    cmdline_tools = _package(
        "Android SDK command-line tools",
        "SPDXRef-Package-CmdlineTools", CMDLINE_TOOLS_BUILD,
        "Apache-2.0",
        "Copyright Google LLC and the Android Open Source Project",
        "Organization: Google LLC",
        "https://dl.google.com/android/repository/"
        f"commandlinetools-linux-{CMDLINE_TOOLS_BUILD}_latest.zip",
        "Build tool only (sdkmanager, pinned by build number and "
        "the SHA-256 archive checksum recorded here; see "
        "tools/setup-android-sdk.sh). Not shipped inside the APK.",
        sha256=CMDLINE_TOOLS_SHA256)
    jdk = _package(
        "OpenJDK", "SPDXRef-Package-JDK", JDK_VERSION,
        "GPL-2.0-only WITH Classpath-exception-2.0",
        "Copyright Oracle and/or its affiliates and the OpenJDK "
        "contributors",
        "Organization: OpenJDK",
        "https://openjdk.org/",
        "Build tool only (javac, keytool). The exact patch level "
        "floats within the pinned major version in CI; see "
        "docs/RELEASING.md. Not shipped inside the APK.")
    python = _package(
        "Python", "SPDXRef-Package-Python", PYTHON_VERSION,
        "PSF-2.0", "Copyright Python Software Foundation",
        "Organization: Python Software Foundation",
        "https://www.python.org/",
        "Build tool only (tools/normalize_zip.py deterministic zip "
        "rewrite and release tooling). The exact patch level floats "
        "within the pinned minor version in CI. Not shipped inside "
        "the APK.")
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"adb-agent-monitor-{version}",
        "documentNamespace":
            f"https://github.com/trollkillerin/adb-agent-monitor/sbom/"
            f"{version}/{apk_sha256}",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: tools/generate_sbom.py"],
        },
        "packages": [apk, gear, build_tools, ndk, cmdline_tools,
                     jdk, python],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
            {
                "spdxElementId": "SPDXRef-Package-APK",
                "relationshipType": "CONTAINS",
                "relatedSpdxElement":
                    "SPDXRef-Package-MaterialSymbolsSettings",
            },
            {
                "spdxElementId": "SPDXRef-Package-CmdlineTools",
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
            {
                "spdxElementId": "SPDXRef-Package-NDK",
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
            {
                "spdxElementId": "SPDXRef-Package-BuildTools",
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
            {
                "spdxElementId": "SPDXRef-Package-JDK",
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
            {
                "spdxElementId": "SPDXRef-Package-Python",
                "relationshipType": "BUILD_TOOL_OF",
                "relatedSpdxElement": "SPDXRef-Package-APK",
            },
        ],
    }
    if files is not None:
        if not verification_code:
            raise ValueError(
                "filesAnalyzed requires a packageVerificationCode")
        apk["filesAnalyzed"] = True
        apk["packageVerificationCode"] = {
            "packageVerificationCodeValue": verification_code,
            "packageVerificationCodeExcludedFiles": [],
        }
        apk["hasFiles"] = [entry["SPDXID"] for entry in files]
        document["files"] = files
    return document


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument(
        "--manifest", default="app/src/main/AndroidManifest.xml")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    raw_epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    try:
        epoch = int(raw_epoch)
        if epoch <= 0:
            raise ValueError
    except ValueError:
        print("::error::SOURCE_DATE_EPOCH must be set to a positive "
              "epoch (the release workflow pins it to the released "
              "commit); refusing to stamp the SBOM with a default "
              "date.", file=sys.stderr)
        return 1
    apk_path = Path(args.apk)
    try:
        # The gear source asset must still match its pinned hash;
        # if it changed, NOTICE.md and the pin change together.
        manifest_path = Path(args.manifest)
        repo_root = manifest_path.resolve().parents[3] \
            if len(manifest_path.resolve().parents) > 3 else Path(".")
        gear_source = repo_root / GEAR_SOURCE_PATH
        if gear_source.is_file() and \
                sha256_file(gear_source) != GEAR_SOURCE_SHA256:
            raise ValueError(
                f"{GEAR_SOURCE_PATH} does not match its pinned "
                f"SHA-256; update NOTICE.md and the SBOM pin "
                f"together")
        files, verification = analyze_apk(apk_path)
        sbom = build_sbom(apk_path.name, sha256_file(apk_path),
                          manifest_version(args.manifest), epoch,
                          files=files,
                          verification_code=verification)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    Path(args.output).write_text(
        json.dumps(sbom, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(f"Wrote {args.output}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
