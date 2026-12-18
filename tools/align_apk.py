#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Align stored APK entries the way apksigner expects them.

Stored (uncompressed) entries such as resources.arsc must start at
a 4-byte-aligned offset so Android can mmap them. zipalign pads
the local header with a zeroed extra field, but apksigner rewrites
that padding into its own alignment extra field (id 0xd935) when
signing. The signed APK therefore differs from the zipaligned
unsigned APK in more than the signature, which breaks F-Droid's
reproducible-build verification: copying the signature onto the
unsigned APK must reproduce the signed APK byte for byte.

This tool writes the apksigner-style alignment extra field
directly, so the unsigned APK is already in the exact layout
apksigner produces and signing only appends the signature. It
replaces the zipalign step in tools/build-common.sh.

Usage:
    align_apk.py INPUT OUTPUT
"""
import struct
import sys
from pathlib import Path

LOCAL_HEADER = struct.Struct("<IHHHHHIIIHH")
CENTRAL_HEADER = struct.Struct("<IHHHHHHIIIHHHHHII")
EOCD = struct.Struct("<IHHHHIIH")
ALIGNMENT_EXTRA_ID = 0xD935
ALIGNMENT = 4


def _strip_alignment_extra(extra):
    """Drop existing alignment/padding extra fields, keep the rest."""
    kept = bytearray()
    pos = 0
    while pos + 4 <= len(extra):
        field_id, size = struct.unpack_from("<HH", extra, pos)
        field = extra[pos:pos + 4 + size]
        if len(field) != 4 + size:
            raise ValueError("truncated extra field")
        if field_id not in (0, ALIGNMENT_EXTRA_ID):
            kept += field
        pos += 4 + size
    if pos != len(extra):
        # zipalign padding can be a bare 2-byte zero field with no
        # size; anything else malformed is an error.
        if extra[pos:] != b"\x00" * (len(extra) - pos):
            raise ValueError("malformed extra field")
    return bytes(kept)


def _alignment_extra(offset, name, extra):
    """Extra field aligning the entry data at ALIGNMENT bytes."""
    base = offset + LOCAL_HEADER.size + len(name) + len(extra)
    # The field itself is 4 header bytes + 2 alignment bytes +
    # padding; the data must start aligned after all of it.
    padding = (-(base + 6)) % ALIGNMENT
    return extra + struct.pack(
        "<HHH", ALIGNMENT_EXTRA_ID, 2 + padding, ALIGNMENT) \
        + b"\x00" * padding


def align(data):
    """Return data with stored entries apksigner-aligned."""
    entries = []
    pos = 0
    while data[pos:pos + 4] == b"PK\x03\x04":
        (signature, version, flags, method, mod_time, mod_date, crc,
         compressed_size, size, name_len, extra_len) = \
            LOCAL_HEADER.unpack_from(data, pos)
        if flags & 0x8:
            raise ValueError("data descriptors are not supported")
        name_start = pos + LOCAL_HEADER.size
        extra_start = name_start + name_len
        data_start = extra_start + extra_len
        entries.append({
            "header": (version, flags, method, mod_time, mod_date,
                       crc, compressed_size, size),
            "name": data[name_start:extra_start],
            "extra": data[extra_start:data_start],
            "data": data[data_start:data_start + compressed_size],
        })
        pos = data_start + compressed_size
    if not entries:
        raise ValueError("no local file entries found")
    central_start = pos
    eocd_start = data.rfind(b"PK\x05\x06")
    if eocd_start < central_start:
        raise ValueError("no end of central directory found")
    (signature, disk, central_disk, disk_entries, total_entries,
     central_size, central_offset, comment_len) = \
        EOCD.unpack_from(data, eocd_start)
    if disk or central_disk or disk_entries != total_entries \
            or total_entries != len(entries) or comment_len:
        raise ValueError("unsupported zip layout")
    if central_offset != central_start \
            or central_start + central_size != eocd_start:
        raise ValueError("central directory does not follow entries")

    out = bytearray()
    offsets = []
    for entry in entries:
        extra = _strip_alignment_extra(entry["extra"])
        if entry["header"][2] == 0:  # stored: align the data
            extra = _alignment_extra(len(out), entry["name"], extra)
        offsets.append(len(out))
        version, flags, method, mod_time, mod_date, crc, \
            compressed_size, size = entry["header"]
        out += LOCAL_HEADER.pack(
            0x04034B50, version, flags, method, mod_time, mod_date,
            crc, compressed_size, size, len(entry["name"]), len(extra))
        out += entry["name"] + extra + entry["data"]

    central = bytearray()
    pos = central_start
    for index, entry in enumerate(entries):
        fields = list(CENTRAL_HEADER.unpack_from(data, pos))
        name_len, extra_len, comment_len = fields[10], fields[11], \
            fields[12]
        record_end = pos + CENTRAL_HEADER.size + name_len \
            + extra_len + comment_len
        name = data[pos + CENTRAL_HEADER.size:
                    pos + CENTRAL_HEADER.size + name_len]
        if name != entry["name"]:
            raise ValueError("central directory order mismatch")
        fields[16] = offsets[index]
        central += CENTRAL_HEADER.pack(*fields)
        central += data[pos + CENTRAL_HEADER.size:record_end]
        pos = record_end
    if pos != eocd_start:
        raise ValueError("central directory size mismatch")

    out += central
    out += EOCD.pack(0x06054B50, 0, 0, len(entries), len(entries),
                     len(central), len(out) - len(central), 0)
    return bytes(out)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    Path(argv[1]).write_bytes(align(Path(argv[0]).read_bytes()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
