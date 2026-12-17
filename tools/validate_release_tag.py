#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Validate a release tag before anything is built or published.

Rules enforced:
  * The tag is exactly vX.Y.Z (no prefix, suffix, or leading zeros).
  * X.Y.Z equals android:versionName in the app manifest.
  * If the tag already exists in the repository, it must point at the
    commit being released (HEAD). A tag pointing anywhere else is a
    hard failure, never moved.
  * If the tag does not exist yet, the release workflow creates it at
    the dispatched commit; this script only reports that fact.

Usage:
    validate_release_tag.py --tag v1.0.0 \
        [--manifest app/src/main/AndroidManifest.xml] [--repo .]
"""
import argparse
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TAG_RE = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def manifest_version(manifest_path):
    """Return android:versionName from an AndroidManifest.xml file."""
    root = ET.parse(manifest_path).getroot()
    version = root.get(f"{ANDROID_NS}versionName")
    if not version:
        raise ValueError(f"no android:versionName in {manifest_path}")
    return version


def tag_version(tag):
    """Return the X.Y.Z part of a vX.Y.Z tag, or None if malformed."""
    match = TAG_RE.match(tag or "")
    if not match:
        return None
    return ".".join(match.groups())


def _git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), *args],
                            capture_output=True, text=True)
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def validate(tag, manifest_path, repo):
    """Return (problems, notes) for releasing `tag` from `repo` HEAD."""
    problems = []
    notes = []
    version = tag_version(tag)
    if version is None:
        problems.append(f"tag {tag!r} is not exactly vX.Y.Z")
        return problems, notes
    try:
        declared = manifest_version(manifest_path)
    except (OSError, ValueError, ET.ParseError) as exc:
        problems.append(str(exc))
        return problems, notes
    if version != declared:
        problems.append(
            f"tag {tag} does not match manifest versionName {declared}")
    head = _git(repo, "rev-parse", "HEAD^{commit}")
    if head is None:
        problems.append(f"cannot resolve HEAD in {repo}")
        return problems, notes
    tagged = _git(repo, "rev-parse", "-q", "--verify",
                  f"refs/tags/{tag}^{{commit}}")
    if tagged is None:
        notes.append(
            f"tag {tag} does not exist yet; it will be created at "
            f"HEAD {head}")
    elif tagged != head:
        problems.append(
            f"tag {tag} already exists and points at {tagged}, "
            f"not at HEAD {head}; refusing to move or reuse it")
    else:
        notes.append(f"tag {tag} already exists at HEAD {head}")
    return problems, notes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument(
        "--manifest", default="app/src/main/AndroidManifest.xml")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    problems, notes = validate(args.tag, Path(args.manifest), Path(args.repo))
    for note in notes:
        print(note)
    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        return 1
    print(f"Release tag {args.tag} is valid for this commit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
