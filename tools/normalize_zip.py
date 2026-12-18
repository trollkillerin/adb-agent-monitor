#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Rewrite a zip/APK deterministically for reproducible builds.

Entries are sorted by name, timestamps are pinned to the fixed epoch
315532800 (1980-01-01T00:00:00Z, the earliest DOS zip timestamp)
unless --epoch is given explicitly, permissions and extra fields are
fixed, and compression is re-applied at a fixed level. The ambient
SOURCE_DATE_EPOCH environment variable is deliberately ignored: a
release APK may be built before the final release commit/tag exists,
so a commit- or environment-derived epoch would make rebuilding from
that tag produce a different SHA-256. (SOURCE_DATE_EPOCH still stamps
the SBOM via tools/generate_sbom.py; it must not reach APK
timestamps.) Each entry keeps its original compression type, so
stored (uncompressed) APK entries such as resources.arsc stay stored;
tools/align_apk.py runs afterwards in the build scripts and
restores alignment padding.

Usage:
    normalize_zip.py INPUT OUTPUT [--epoch SECONDS] [--add NAME=PATH ...]
                       [--add-exec NAME=PATH ...]

--add-exec is --add with the entry mode fixed to 0755 instead of
0644, for the native helper binaries under lib/<abi>/ that Android
extracts and the app executes directly.
"""
import argparse
import sys
import time
import zipfile
from pathlib import Path

# DOS timestamps cover 1980-01-01 through 2107-12-31, at 2-second steps.
DOS_MIN_EPOCH = 315532800  # 1980-01-01T00:00:00Z
DOS_MAX_EPOCH = 4354819198  # 2107-12-31T23:59:58Z


def dos_date_time(epoch):
    epoch = max(DOS_MIN_EPOCH, min(DOS_MAX_EPOCH, int(epoch)))
    parts = time.gmtime(epoch)
    return (parts.tm_year, parts.tm_mon, parts.tm_mday,
            parts.tm_hour, parts.tm_min, parts.tm_sec - parts.tm_sec % 2)


def normalize(input_path, output_path, epoch, additions=()):
    """Write a deterministic copy of input_path to output_path.

    additions is an iterable of (entry_name, file_path) or
    (entry_name, file_path, mode) tuples that are inserted,
    replacing any existing entry with the same name. The mode
    defaults to 0644; native helpers pass 0755.
    """
    date_time = dos_date_time(epoch)
    entries = {}
    with zipfile.ZipFile(input_path) as source:
        for info in source.infolist():
            if info.is_dir():
                continue
            entries[info.filename] = (info.compress_type,
                                      source.read(info.filename), 0o644)
    for addition in additions:
        name, path = addition[0], addition[1]
        mode = addition[2] if len(addition) > 2 else 0o644
        entries[name] = (zipfile.ZIP_DEFLATED,
                         Path(path).read_bytes(), mode)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as target:
        for name in sorted(entries):
            compress_type, data, mode = entries[name]
            info = zipfile.ZipInfo(name, date_time=date_time)
            info.compress_type = compress_type
            info.create_system = 3  # Unix, regardless of build host
            info.external_attr = mode << 16
            info.internal_attr = 0
            info.extra = b""
            info.comment = b""
            target.writestr(info, data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument(
        "--epoch", type=int, default=DOS_MIN_EPOCH,
        help="seconds since the epoch (default: the fixed epoch "
             "315532800; SOURCE_DATE_EPOCH is ignored on purpose, "
             "see the module docstring)")
    parser.add_argument("--add", action="append", default=[],
                        metavar="NAME=PATH",
                        help="insert or replace an entry from a file")
    parser.add_argument("--add-exec", action="append", default=[],
                        metavar="NAME=PATH",
                        help="like --add, with entry mode 0755 "
                             "(native helpers under lib/<abi>/)")
    args = parser.parse_args(argv)
    additions = []
    for flag, items, mode in (("--add", args.add, 0o644),
                              ("--add-exec", args.add_exec, 0o755)):
        for item in items:
            name, sep, path = item.partition("=")
            if not sep or not name or not path:
                parser.error(f"{flag} expects NAME=PATH, got {item!r}")
            additions.append((name, path, mode))
    normalize(args.input, args.output, args.epoch, additions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
