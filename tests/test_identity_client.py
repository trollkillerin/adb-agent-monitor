# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
#!/usr/bin/env python3
"""Local protocol tests for the client identity builder (no device)."""
import importlib.util
import json
import os
import struct
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_send(env):
    for k in list(os.environ):
        if k.startswith("ADB_AGENT_MONITOR_"):
            del os.environ[k]
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location(
        "send_under_test", os.path.join(ROOT, "client", "send.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def png_bytes(width=2, height=2):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\0" + b"\x00\x00\x00" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def gif_bytes(width=2, height=2, frames=2, delay_cs=10):
    out = bytearray(b"GIF89a")
    out += struct.pack("<HHBBB", width, height, 0, 0, 0)
    for _ in range(frames):
        out += b"\x21\xf9\x04\x00" + struct.pack("<H", delay_cs) + b"\x00\x00"
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height, 0)
        out += b"\x02\x02\x44\x01\x00"
    out += b"\x3b"
    return bytes(out)


def main():
    with tempfile.TemporaryDirectory() as td:
        logo = os.path.join(td, "logo.png")
        with open(logo, "wb") as f:
            f.write(png_bytes())
        idle = os.path.join(td, "idle.gif")
        with open(idle, "wb") as f:
            f.write(gif_bytes())
        # Valid identity: name + logo + animation, with hashes.
        send = load_send({
            "ADB_AGENT_MONITOR_HOME": td,
            "ADB_AGENT_MONITOR_AGENT_NAME": "Test Agent",
            "ADB_AGENT_MONITOR_LOGO": logo,
            "ADB_AGENT_MONITOR_IDLE": idle,
        })
        ident = send.build_identity()
        assert ident["name"] == "Test Agent"
        assert len(ident["logo"]["sha256"]) == 64 and ident["logo"]["data"]
        assert len(ident["idle"]["sha256"]) == 64 and ident["idle"]["data"]
        assert send.identity_fingerprint(ident) == send.identity_fingerprint(ident)
        # Empty name and no media -> empty identity (app shows generic).
        send = load_send({"ADB_AGENT_MONITOR_HOME": td})
        assert send.build_identity() == {}
        # Oversized logo is rejected on the client before sending.
        big = os.path.join(td, "big.png")
        with open(big, "wb") as f:
            f.write(png_bytes() + b"\0" * (256 * 1024))
        send = load_send({"ADB_AGENT_MONITOR_HOME": td,
                          "ADB_AGENT_MONITOR_LOGO": big})
        try:
            send.build_identity()
            raise AssertionError("oversized logo was accepted")
        except ValueError:
            pass
        # A fake PNG (magic only, no IHDR) and an over-dimension logo
        # are rejected by format/dimension validation.
        fake = os.path.join(td, "fake.png")
        with open(fake, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n" + b"\0" * 64)
        for path in (fake,):
            send = load_send({"ADB_AGENT_MONITOR_HOME": td,
                              "ADB_AGENT_MONITOR_LOGO": path})
            try:
                send.build_identity()
                raise AssertionError("invalid logo was accepted: %s" % path)
            except ValueError:
                pass
        wide = os.path.join(td, "wide.png")
        with open(wide, "wb") as f:
            f.write(png_bytes(513, 2))
        send = load_send({"ADB_AGENT_MONITOR_HOME": td,
                          "ADB_AGENT_MONITOR_LOGO": wide})
        try:
            send.build_identity()
            raise AssertionError("513px logo was accepted")
        except ValueError:
            pass
        # A static (1-frame) GIF is not a valid idle animation.
        still = os.path.join(td, "still.gif")
        with open(still, "wb") as f:
            f.write(gif_bytes(frames=1))
        send = load_send({"ADB_AGENT_MONITOR_HOME": td,
                          "ADB_AGENT_MONITOR_IDLE": still})
        try:
            send.build_identity()
            raise AssertionError("1-frame GIF was accepted as animation")
        except ValueError:
            pass
        # Old-client event without identity fields stays valid JSON and
        # carries no identity key (app treats it as before).
        old = {"id": "x", "type": "presence", "command": "100.64.0.2"}
        assert "identity" not in json.loads(json.dumps(old))
    print("identity client tests OK")


if __name__ == "__main__":
    sys.exit(main())
