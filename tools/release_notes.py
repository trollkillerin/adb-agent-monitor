#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Generate release notes that always carry the artifact digests.

The release workflow uses this instead of generated notes, so the APK
SHA-256 and the signing-certificate SHA-256 are part of the published
notes by construction and can never be forgotten or drift from the
uploaded files. With --changelog, the version's CHANGELOG.md entry
is embedded in the notes, so every release is documented in place;
a missing, empty or still-pending entry fails instead of publishing
notes without a changelog.

Usage:
    release_notes.py --tag v1.0.1 --apk build/adb-agent-monitor-release.apk \
        --cert-digest <hex from apksigner> [--sbom NAME] \
        [--changelog CHANGELOG.md] --output NOTES.md
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_digest(value, label):
    """Validate a SHA-256 digest, accepting colon-separated hex."""
    compact = (value or "").replace(":", "").replace(" ", "").strip()
    if not HEX64_RE.match(compact):
        raise ValueError(f"{label} is not a SHA-256 digest: {value!r}")
    return compact.lower()


def changelog_entry(text, version):
    """The CHANGELOG.md section body for one version, without its
    heading. Raises ValueError when the section is missing, empty
    or still marked pending, so a release cannot ship with notes
    that silently omit its documented changes."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == f"## {version}":
            start = index + 1
            break
    if start is None:
        raise ValueError(f"CHANGELOG.md has no ## {version} entry")
    body = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        body.append(line)
    entry = "\n".join(body).strip()
    if not entry:
        raise ValueError(f"CHANGELOG.md ## {version} entry is empty")
    if "pending" in entry.lower() and "not yet released" in \
            entry.lower():
        raise ValueError(
            f"CHANGELOG.md ## {version} entry is still marked pending")
    return entry


def build_notes(tag, apk_name, apk_sha256, cert_digest, sbom_name=None,
                changelog_text=None):
    apk_sha256 = normalize_digest(apk_sha256, "APK digest")
    cert_digest = normalize_digest(cert_digest, "certificate digest")
    version = tag[1:] if tag.startswith("v") else tag
    if changelog_text is not None:
        changed = [changelog_entry(changelog_text, version), ""]
    else:
        changed = [
            f"See the {version} entry in `CHANGELOG.md` in this "
            "repository for the changes in this release.",
            "",
        ]
    lines = [
        f"# ADB Agent Monitor {tag}",
        "",
        "Advanced users only. Use at your own risk. Review the source "
        "code before granting root to any app, including this one.",
        "",
        "## What's changed",
        "",
    ] + changed + [
        "## Requirements",
        "",
        "- Android 8.0 or newer (API 26+).",
        "- Root for full functionality (client listing, the `adbd` "
        "watcher, key forgetting, stopping commands, and socket "
        "disconnection): turn on **Allow root features** in the app "
        "(Settings -> Connection; off by default) and grant root in "
        "your root manager. Receiving and displaying command events "
        "works without root.",
        "- ADB access and a private network between the agent machine "
        "and the phone. Never expose ADB to the public internet.",
        "",
        "## Artifacts",
        "",
        f"- `{apk_name}`",
        f"  - SHA-256: `{apk_sha256}`",
        f"  - Signing certificate SHA-256: `{cert_digest}`",
        f"- `{apk_name}.sha256` (checksum file)",
    ]
    if sbom_name:
        lines.append(f"- `{sbom_name}` (SPDX software bill of materials)")
    lines += [
        "",
        "## Verify before installing",
        "",
        "```bash",
        f"sha256sum -c {apk_name}.sha256",
        f"apksigner verify --verbose --print-certs {apk_name}",
        "```",
        "",
        "The checksum must match the SHA-256 above, and the signer "
        "certificate SHA-256 digest printed by `apksigner` must match "
        "the signing certificate digest above. Do not install an APK "
        "whose checksum or certificate does not match.",
        "",
        "When this repository is public, the release workflow also "
        "publishes a build-provenance attestation for the APK; verify "
        "it with `gh attestation verify` against this repository.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--cert-digest", required=True)
    parser.add_argument("--sbom", default=None,
                        help="SBOM asset file name, if one is uploaded")
    parser.add_argument("--changelog", default=None,
                        help="CHANGELOG.md to embed the version entry "
                             "from; a missing/pending entry fails")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    apk_path = Path(args.apk)
    try:
        changelog_text = Path(args.changelog).read_text(
            encoding="utf-8") if args.changelog else None
        notes = build_notes(args.tag, apk_path.name, sha256_file(apk_path),
                            args.cert_digest, args.sbom,
                            changelog_text=changelog_text)
    except (OSError, ValueError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    Path(args.output).write_text(notes, encoding="utf-8")
    print(f"Wrote {args.output} with APK and certificate digests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
