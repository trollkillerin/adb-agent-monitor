# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
#!/usr/bin/env python3
"""Broad local tests for the ADB Agent Monitor client (no device).

Covers: reconnection gate + global-option parsing, config.env parser,
endpoint validation/redirects/blocked delivery/423, spool
atomicity/permissions/
quarantine/TTL/truncation, symlink resolution, streaming/binary/
Ctrl-C, argv/log forge resistance, flock/PID identity/blocked polling,
and identity validation/backoff/marker invalidation.
"""
import contextlib
import fcntl
import io
import importlib.util
import json
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRAPPER = os.path.join(ROOT, "client", "adb-agent-monitor.sh")
SEND = os.path.join(ROOT, "client", "send.py")
TOKEN = "test-token-1234567890"
# App-generated shape (64 lowercase hex, many distinct digits) for
# setup tests; built by repetition so no long literal sits in tree.
PAIRING_VALUE = "0123456789abcdef" * 4


def load_send(env):
    for k in list(os.environ):
        if k.startswith("ADB_AGENT_MONITOR_") or k.startswith("FAKE_ADB_"):
            del os.environ[k]
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location(
        "send_under_test_%d" % time.time_ns(), SEND)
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


def jpeg_bytes(width=2, height=2):
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) \
        + b"\x01\x11\x00"
    sos = b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00\x00\x3f\x00"
    # Entropy data includes a stuffed FF (FF00) and a restart marker.
    scan = b"\x12\x34\xff\x00\x56\xff\xd0\x78"
    return b"\xff\xd8\xff\xe0" + struct.pack(">H", 4) + b"\x00\x00" + sof \
        + sos + scan + b"\xff\xd9"


def webp_bytes(width=2, height=2, frames=0, duration_ms=100):
    def chunk(tag, data):
        return tag + struct.pack("<I", len(data)) + data \
            + (b"\0" if len(data) % 2 else b"")
    if frames:
        vp8x = bytes([0x02, 0, 0, 0]) \
            + (width - 1).to_bytes(3, "little") \
            + (height - 1).to_bytes(3, "little")
        body = chunk(b"VP8X", vp8x) + chunk(b"ANIM", b"\0" * 6)
        for _ in range(frames):
            bits = (width - 1) | ((height - 1) << 14)
            frame_image = chunk(
                b"VP8L", b"\x2f" + bits.to_bytes(4, "little"))
            anmf = (b"\0" * 6
                    + (width - 1).to_bytes(3, "little")
                    + (height - 1).to_bytes(3, "little")
                    + duration_ms.to_bytes(3, "little")
                    + b"\0" + frame_image)
            body += chunk(b"ANMF", anmf)
    else:
        bits = (width - 1) | ((height - 1) << 14)
        body = chunk(b"VP8L", b"\x2f" + bits.to_bytes(4, "little"))
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body


def gif_bytes(width=2, height=2, frames=2, delay_cs=10):
    out = bytearray(b"GIF89a")
    out += struct.pack("<HHBBB", width, height, 0, 0, 0)
    for _ in range(frames):
        out += b"\x21\xf9\x04\x00" + struct.pack("<H", delay_cs) + b"\x00\x00"
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height, 0)
        out += b"\x02\x02\x44\x01\x00"
    out += b"\x3b"
    return bytes(out)


class FakeServer:
    """Event server double: /event + /blocked with a block state."""

    def __init__(self):
        self.blocked = False
        self.allow_clears = True
        self.events = []
        self.requests = []          # (method, path, authorization)
        self.redirect_to = None
        self.event_status = None    # forced status for POST /event
        self.identity_reset = False
        self.explicit = True        # JSON verdict bodies (new protocol)
        self.identity_verdict = "accepted"
        self.allow_verdict = None   # forced allowConnect verdict
        self.allow_reply_blocked = False  # 200 allow + blocked:true
        self.unconfirmed_blocked = False  # 200 blocked:true, no verdict
        self.seen_ids = set()
        self.event_reply = None   # (code, body bytes) forced POST reply
        self.blocked_reply = None  # (code, body bytes) forced GET reply
        self.event_delay = 0      # seconds to delay POST replies
        self.expected_token = TOKEN
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, code, body=None, extra=None, verdict=None):
                if body is None:
                    if outer.explicit:
                        payload = {"ok": 200 <= code < 300,
                                   "blocked": outer.blocked,
                                   "identityReset": outer.identity_reset}
                        if verdict:
                            payload.update(verdict)
                        body = json.dumps(payload).encode()
                    else:
                        body = b"ok"
                self.send_response(code)
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                if outer.identity_reset:
                    self.send_header("X-Identity-Reset", "1")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.requests.append(
                    ("GET", self.path, self.headers.get("Authorization")))
                if self.path == "/blocked":
                    if self.headers.get("Authorization") != \
                            "Bearer " + outer.expected_token:
                        self._reply(401)
                    elif outer.blocked_reply is not None:
                        code, reply_body = outer.blocked_reply
                        self._reply(code, body=reply_body)
                    else:
                        self._reply(423 if outer.blocked else 200)
                else:
                    self._reply(404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                outer.requests.append(
                    ("POST", self.path, self.headers.get("Authorization")))
                if outer.redirect_to:
                    self._reply(302, b"", {"Location": outer.redirect_to})
                    return
                if self.headers.get("Authorization") != \
                        "Bearer " + outer.expected_token:
                    self._reply(401)
                    return
                if outer.event_delay:
                    time.sleep(outer.event_delay)
                if outer.event_reply is not None:
                    code, reply_body = outer.event_reply
                    self._reply(code, body=reply_body)
                    return
                if outer.event_status:
                    self._reply(outer.event_status)
                    return
                try:
                    event = json.loads(body.decode())
                except Exception:
                    self._reply(400)
                    return
                if outer.unconfirmed_blocked:
                    self._reply(200, body=json.dumps(
                        {"blocked": True}).encode())
                    return
                outer.events.append(event)
                duplicate = event.get("id") in outer.seen_ids
                outer.seen_ids.add(event.get("id"))
                if event.get("type") == "allow_connect":
                    if outer.allow_reply_blocked:
                        # A blocked:true answer never confirms an
                        # unblock, even with an accepted verdict.
                        self._reply(200, verdict={
                            "allowConnect": "accepted",
                            "status": "accepted",
                            "duplicate": duplicate})
                        return
                    if outer.allow_verdict:
                        verdict = outer.allow_verdict
                        if verdict in ("accepted", "duplicate"):
                            outer.blocked = False
                        code = 200 if verdict in ("accepted", "duplicate") else 409
                        self._reply(code, verdict={
                            "allowConnect": verdict,
                            "duplicate": duplicate})
                        return
                    if outer.allow_clears:
                        outer.blocked = False
                        self._reply(200, verdict={
                            "allowConnect": "duplicate" if duplicate
                            else "accepted", "duplicate": duplicate})
                    else:
                        self._reply(409, verdict={
                            "allowConnect": "duplicate_blocked",
                            "duplicate": duplicate})
                    return
                if event.get("type") == "identity":
                    code = 422 if outer.identity_verdict == \
                        "rejected_invalid" else 200
                    self._reply(code, verdict={
                        "identity": outer.identity_verdict,
                        "status": outer.identity_verdict,
                        "duplicate": duplicate})
                    return
                # Blocked or not, authenticated events are accepted
                # and confirmed; the body reports blocked:true while
                # the reconnection block stays on. (event_status=423
                # simulates an older server rejecting with 423.)
                self._reply(200, verdict={
                    "status": "duplicate" if duplicate else "accepted",
                    "duplicate": duplicate})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        # Deadline tests deliberately abandon slow replies.
        self.httpd.handle_error = lambda *args: None
        self.port = self.httpd.server_address[1]
        self.url = "http://127.0.0.1:%d/event" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def types(self):
        return [e.get("type") for e in self.events]


class ClientTestCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="aam-test-")
        self.state = os.path.join(self.td, "state")
        os.makedirs(self.state)
        self.token_path = os.path.join(self.state, "token")
        with open(self.token_path, "w") as f:
            f.write(TOKEN + "\n")
        os.chmod(self.token_path, 0o600)
        self.server = FakeServer()
        # addCleanup is LIFO: kill the daemon first, then stop the
        # server, then remove the temp state.
        self.addCleanup(shutil.rmtree, self.td, True)
        self.addCleanup(self.server.stop)
        self.addCleanup(self._kill_daemon)

    def _kill_daemon(self):
        pid_file = os.path.join(self.state, "spool", ".daemon.pid")
        if not os.path.exists(pid_file) and not os.path.exists(
                os.path.join(self.state, "spool", ".daemon.lock")):
            return
        for _ in range(20):
            try:
                with open(pid_file) as f:
                    pid = json.load(f)["pid"]
                os.kill(pid, signal.SIGTERM)
                return
            except ProcessLookupError:
                return
            except Exception:
                time.sleep(0.1)

    def env(self, **extra):
        env = dict(os.environ)
        for k in list(env):
            if k.startswith("ADB_AGENT_MONITOR_") \
                    or k.startswith("FAKE_ADB_"):
                del env[k]
        env.update({
            "ADB_AGENT_MONITOR_HOME": self.state,
            "ADB_AGENT_MONITOR_EVENT_URLS": self.server.url,
            "ADB_AGENT_MONITOR_TIMEOUT": "1",
        })
        env.update(extra)
        return env

    def load(self, **extra):
        return load_send(self.env(**extra))

    def spool(self):
        return os.path.join(self.state, "spool")

    def queued_events(self):
        out = []
        spool = self.spool()
        if os.path.isdir(spool):
            for name in sorted(os.listdir(spool)):
                if name.endswith(".json") and not name.startswith("."):
                    with open(os.path.join(spool, name)) as f:
                        out.append(json.load(f))
        return out

    def wait_for(self, predicate, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.1)
        return predicate()


class ConfigParserTests(ClientTestCase):
    def test_grammar_allowlist_and_no_execution(self):
        send = self.load()
        pwn = os.path.join(self.td, "pwned")
        text = "\n".join([
            "# comment",
            "ADB_AGENT_MONITOR_AGENT_NAME=Your Agent  # trailing comment",
            "export ADB_AGENT_MONITOR_AGENT_IP = 100.64.0.2",
            "ADB_AGENT_MONITOR_LOG='/path/with # hash/and spaces.log'",
            'ADB_AGENT_MONITOR_ADB="/opt/my adb/adb" # comment',
            "ADB_AGENT_MONITOR_TIMEOUT=0.5",
            "ADB_AGENT_MONITOR_AGENT_NAME=Last Wins",
            "EVIL_KEY=$(touch %s)" % pwn,
            "ADB_AGENT_MONITOR_FORCE=1",
            "ADB_AGENT_MONITOR_HOME=/tmp/elsewhere",
            "not a config line",
            "ADB_AGENT_MONITOR_LOGO=$(touch %s)" % pwn,
            "ADB_AGENT_MONITOR_IDLE='unterminated",
            'ADB_AGENT_MONITOR_WORKING="bad\\qescape"',
            "ADB_AGENT_MONITOR_EVENT_URLS=http://127.0.0.1:5556/event#frag",
            "",
        ])
        values, warnings = send.parse_config_text(text)
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_NAME"], "Last Wins")
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_IP"], "100.64.0.2")
        self.assertEqual(values["ADB_AGENT_MONITOR_LOG"],
                         "/path/with # hash/and spaces.log")
        self.assertEqual(values["ADB_AGENT_MONITOR_ADB"], "/opt/my adb/adb")
        self.assertNotIn("EVIL_KEY", values)
        self.assertNotIn("ADB_AGENT_MONITOR_FORCE", values)
        self.assertNotIn("ADB_AGENT_MONITOR_HOME", values)
        self.assertNotIn("ADB_AGENT_MONITOR_IDLE", values)
        self.assertNotIn("ADB_AGENT_MONITOR_WORKING", values)
        # Literal, never executed:
        self.assertEqual(values["ADB_AGENT_MONITOR_LOGO"],
                         "$(touch %s)" % pwn)
        self.assertFalse(os.path.exists(pwn))
        self.assertTrue(warnings)

    def test_name_with_spaces_unquoted_and_quoted(self):
        send = self.load()
        for raw in ("Your Agent", "'Your Agent'", '"Your Agent"'):
            values, _ = send.parse_config_text(
                "ADB_AGENT_MONITOR_AGENT_NAME=%s\n" % raw)
            self.assertEqual(
                values["ADB_AGENT_MONITOR_AGENT_NAME"], "Your Agent")

    def test_env_wins_over_file_and_config_chmod(self):
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_AGENT_NAME=From File\n"
                    "ADB_AGENT_MONITOR_AGENT_IP=100.64.0.9\n")
        os.chmod(config, 0o644)
        os.chmod(self.token_path, 0o644)
        send = load_send(self.env(
            ADB_AGENT_MONITOR_AGENT_NAME="From Env"))
        self.assertEqual(send.AGENT_NAME, "From Env")
        self.assertEqual(send.AGENT_IP, "100.64.0.9")
        # config/token tightened to 600 by the client
        self.assertEqual(stat.S_IMODE(os.stat(config).st_mode), 0o600)
        self.assertEqual(send.token(), TOKEN)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.token_path).st_mode), 0o600)

    def test_empty_env_value_wins_over_file(self):
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_AGENT_NAME=From File\n")
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME=""))
        self.assertEqual(send.AGENT_NAME, "")


class SetupTests(ClientTestCase):
    def load_bare(self):
        # No endpoint/agent-IP environment: setup must write config
        # that stands on its own, with no env override masking it.
        return load_send({"ADB_AGENT_MONITOR_HOME": self.state})

    def run_setup(self, send, answers, secrets, **kwargs):
        answer_iter = iter(answers)
        secret_iter = iter(secrets)
        printed = []
        # Answers beyond the list are blank: the optional identity
        # prompts after verification are skipped unless a test
        # supplies values for them.
        def ask(prompt=""):
            try:
                return next(answer_iter)
            except StopIteration:
                return ""
        rc = send.setup(
            input_fn=ask,
            password_fn=lambda prompt="": next(secret_iter),
            out_fn=printed.append, **kwargs)
        return rc, "\n".join(printed)

    def test_setup_writes_private_config_and_verifies(self):
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_AGENT_NAME=Your Agent\n"
                    "ADB_AGENT_MONITOR_TIMEOUT=1\n")
        os.chmod(config, 0o600)
        self.server.expected_token = PAIRING_VALUE
        send = self.load_bare()
        rc, printed = self.run_setup(
            send,
            [self.server.url, "100.64.0.9", "y"],
            [PAIRING_VALUE])
        self.assertEqual(rc, 0, printed)
        self.assertIn("Verified", printed)
        self.assertNotIn(PAIRING_VALUE, printed)
        with open(config) as f:
            text = f.read()
        self.assertNotIn(PAIRING_VALUE, text)
        values, warnings = send.parse_config_text(text)
        self.assertEqual(warnings, [])
        self.assertEqual(values["ADB_AGENT_MONITOR_EVENT_URLS"],
                         self.server.url)
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_IP"],
                         "100.64.0.9")
        # Other existing keys survive the merge, spaces included.
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_NAME"],
                         "Your Agent")
        self.assertEqual(values["ADB_AGENT_MONITOR_TIMEOUT"], "1")
        with open(self.token_path) as f:
            self.assertEqual(f.read().strip(), PAIRING_VALUE)
        self.assertEqual(
            stat.S_IMODE(os.stat(config).st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.token_path).st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.state).st_mode), 0o700)
        self.assertEqual(send.check(), [])
        # Verification was the authenticated block poll only: no
        # presence/event was posted and the block was not lifted.
        self.assertEqual([r[0] for r in self.server.requests],
                         ["GET"])

    def test_setup_rejects_weak_token_then_accepts_strong(self):
        send = self.load_bare()
        rc, printed = self.run_setup(
            send, [], ["short", "a" * 64, PAIRING_VALUE],
            event_urls=self.server.url, agent_ip="100.64.0.9",
            assume_yes=True, test_connection=False)
        self.assertEqual(rc, 0, printed)
        self.assertIn("not an app-generated token", printed)
        with open(self.token_path) as f:
            self.assertEqual(f.read().strip(), PAIRING_VALUE)

    def test_setup_abort_writes_nothing(self):
        send = self.load_bare()
        with self.assertRaises(send.MonitorError):
            self.run_setup(
                send, [self.server.url, "100.64.0.9", "n"],
                [PAIRING_VALUE])
        self.assertFalse(os.path.exists(
            os.path.join(self.state, "config.env")))
        with open(self.token_path) as f:
            self.assertEqual(f.read().strip(), TOKEN)

    def test_setup_identity_optional_stored_not_sent(self):
        logo = os.path.join(self.td, "logo.png")
        with open(logo, "wb") as f:
            f.write(png_bytes())
        self.server.expected_token = PAIRING_VALUE
        send = self.load_bare()
        rc, printed = self.run_setup(
            send, [self.server.url, "100.64.0.9", "y",
                   "My Agent", logo],
            [PAIRING_VALUE])
        self.assertEqual(rc, 0, printed)
        config = os.path.join(self.state, "config.env")
        values, warnings = send.parse_config_text(open(config).read())
        self.assertEqual(warnings, [])
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_NAME"],
                         "My Agent")
        self.assertEqual(values["ADB_AGENT_MONITOR_LOGO"], logo)
        self.assertEqual(stat.S_IMODE(os.stat(config).st_mode), 0o600)
        # Stored only: setup sent nothing but the /blocked check.
        self.assertEqual([r[0] for r in self.server.requests],
                         ["GET"])
        self.assertEqual(self.server.events, [])

    def test_setup_identity_skip_preserves_and_dash_clears(self):
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_AGENT_NAME=Kept Agent\n"
                    "ADB_AGENT_MONITOR_LOGO=/kept/logo.png\n")
        os.chmod(config, 0o600)
        self.server.expected_token = PAIRING_VALUE
        send = self.load_bare()
        # Blank name/logo answers keep the pending identity.
        rc, printed = self.run_setup(
            send, [self.server.url, "100.64.0.9", "y", "", ""],
            [PAIRING_VALUE])
        self.assertEqual(rc, 0, printed)
        values, _ = send.parse_config_text(open(config).read())
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_NAME"],
                         "Kept Agent")
        self.assertEqual(values["ADB_AGENT_MONITOR_LOGO"],
                         "/kept/logo.png")
        # "-" clears both.
        rc, printed = self.run_setup(
            send, [self.server.url, "100.64.0.9", "y", "-", "-"],
            [PAIRING_VALUE])
        self.assertEqual(rc, 0, printed)
        values, _ = send.parse_config_text(open(config).read())
        self.assertNotIn("ADB_AGENT_MONITOR_AGENT_NAME", values)
        self.assertNotIn("ADB_AGENT_MONITOR_LOGO", values)

    def test_setup_identity_invalid_reprompts(self):
        self.server.expected_token = PAIRING_VALUE
        send = self.load_bare()
        rc, printed = self.run_setup(
            send, [self.server.url, "100.64.0.9", "y",
                   "x" * 41, "Ok Name",
                   "/nonexistent/logo.png", ""],
            [PAIRING_VALUE])
        self.assertEqual(rc, 0, printed)
        self.assertIn("Invalid agent name", printed)
        self.assertIn("Invalid logo", printed)
        config = os.path.join(self.state, "config.env")
        values, _ = send.parse_config_text(open(config).read())
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_NAME"],
                         "Ok Name")
        self.assertNotIn("ADB_AGENT_MONITOR_LOGO", values)

    def test_setup_token_never_from_argv(self):
        send = self.load_bare()
        with self.assertRaises(send.MonitorError):
            send._parse_setup_args(["--token", PAIRING_VALUE])
        with self.assertRaises(send.MonitorError):
            send._parse_setup_args(
                ["--token" + "=" + PAIRING_VALUE])
        self.assertEqual(
            send.main(["setup", "--token", PAIRING_VALUE]), 1)

    def test_setup_invalid_flag_values_write_nothing(self):
        send = self.load_bare()
        with self.assertRaises(send.MonitorError):
            self.run_setup(
                send, [], [PAIRING_VALUE],
                event_urls="http://192.168.1.5:5556/event",
                agent_ip="100.64.0.9", assume_yes=True)
        with self.assertRaises(send.MonitorError):
            self.run_setup(
                send, [], [PAIRING_VALUE],
                event_urls=self.server.url, agent_ip="8.8.8.8",
                assume_yes=True)
        self.assertFalse(os.path.exists(
            os.path.join(self.state, "config.env")))

    def test_setup_unverified_is_reported_not_claimed(self):
        # Server expects a different token: files are written, but
        # setup must say "not verified" and return failure.
        self.server.expected_token = PAIRING_VALUE[::-1]
        send = self.load_bare()
        rc, printed = self.run_setup(
            send, [], [PAIRING_VALUE],
            event_urls=self.server.url, agent_ip="100.64.0.9",
            assume_yes=True)
        self.assertEqual(rc, 1, printed)
        self.assertIn("Not verified", printed)
        self.assertNotIn(PAIRING_VALUE, printed)
        self.assertTrue(os.path.exists(
            os.path.join(self.state, "config.env")))

    def test_setup_refuses_shared_custom_token_directory(self):
        shared = os.path.join(self.td, "shared")
        os.makedirs(shared)
        os.chmod(shared, 0o755)
        send = load_send({
            "ADB_AGENT_MONITOR_HOME": self.state,
            "ADB_AGENT_MONITOR_TOKEN_FILE":
                os.path.join(shared, "token"),
        })
        with self.assertRaises(send.MonitorError):
            self.run_setup(
                send, [], [PAIRING_VALUE],
                event_urls=self.server.url, agent_ip="100.64.0.9",
                assume_yes=True, test_connection=False)
        # The shared directory was not chmodded as a side effect.
        self.assertEqual(
            stat.S_IMODE(os.stat(shared).st_mode), 0o755)
        self.assertFalse(os.path.exists(
            os.path.join(shared, "token")))

    def test_setup_keeps_existing_strong_token_on_blank(self):
        with open(self.token_path, "w") as f:
            f.write(PAIRING_VALUE + "\n")
        os.chmod(self.token_path, 0o600)
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_EVENT_URLS=%s\n"
                    "ADB_AGENT_MONITOR_AGENT_IP=100.64.0.9\n"
                    % self.server.url)
        os.chmod(config, 0o600)
        self.server.expected_token = PAIRING_VALUE
        send = self.load_bare()
        # Blank endpoint keeps the default; "-" clears the agent IP;
        # blank secret keeps the configured token.
        rc, printed = self.run_setup(
            send, ["", "-", "y"], [""])
        self.assertEqual(rc, 0, printed)
        with open(self.token_path) as f:
            self.assertEqual(f.read().strip(), PAIRING_VALUE)
        values, _ = send.parse_config_text(
            open(config).read())
        self.assertNotIn("ADB_AGENT_MONITOR_AGENT_IP", values)


class EndpointTests(ClientTestCase):
    def test_validation_table(self):
        send = self.load()
        ok = [
            "http://127.0.0.1:5556/event",
            "http://127.5.0.9/event",
            "http://[::1]:5556/event",
            "http://localhost:5556/event",
            "http://LOCALHOST.:5556/event",
            "http://100.64.0.2:5556/event",
            "http://100.127.255.254:5556/event",
            # ULA (fc00::/7): the other private VPN range the app
            # listens on, boundaries included.
            "http://[fc00::1]:5556/event",
            "http://[fd00::1]:5556/event",
            "http://[fdff:ffff::1]:5556/event",
            # LAN addresses only over https: cleartext http there
            # would expose the bearer token on a shared LAN.
            "https://10.0.0.5:5556/event",
            "https://172.16.3.4:5556/event",
            "https://192.168.1.5:5556/event",
            "https://[fd00::1]:5556/event",
            "https://phone.example.org/event",
            "https://8.8.8.8/event",
            "https://100.64.0.2/event",
        ]
        # example.org is a placeholder domain: move it to the bad list.
        ok.remove("https://phone.example.org/event")
        ok.append("https://monitor.home.arpa/event")
        bad = [
            "http://100.x.y.z:5556/event",          # example placeholder
            "http://8.8.8.8:5556/event",            # public http
            "http://phone.local:5556/event",        # http hostname
            "http://10.0.0.5:5556/event",           # LAN http: token
            "http://172.16.3.4:5556/event",         # LAN http: token
            "http://192.168.1.5:5556/event",        # LAN http: token
            "http://169.254.1.5:5556/event",        # link-local http
            "http://[fe00::1]:5556/event",          # just outside ULA
            "http://[fe80::1]:5556/event",          # link-local http
            "http://[2001:4860:4860::8888]:5556/event",  # public http
            "https://999.1.1.1/event",              # malformed IPv4
            "https://127.000.0.1/event",            # leading-zero IPv4
            "https://-bad-.home.arpa/event",        # hyphen-edged label
            "https://a..b.home.arpa/event",         # empty label
            "https://_under.home.arpa/event",       # underscore label
            "https://host_name.home.arpa/event",    # underscore label
            "https://" + "a" * 64 + ".home.arpa/event",  # label > 63
            "http://192.0.2.1/event",               # documentation net
            "https://example.com/event",
            "https://monitor.example/event",
            "https://monitor.test/event",
            "https://monitor.invalid/event",
            "https://your-server.test/event",
            "ftp://127.0.0.1/event",
            "http://user:pass@127.0.0.1/event",
            "http://127.0.0.1/event?x=1",
            "http://127.0.0.1/event#frag",
            "http://127.0.0.1/other",
            "http://127.0.0.1:99999/event",
            "http://0.0.0.0/event",
            "http://[::]/event",
            "",
            "not a url",
        ]
        for url in ok:
            # Always the (ok, error) pair -- localhost once returned
            # a socket list instead.
            self.assertEqual(send.validate_event_url(url), (True, ""), url)
        for url in bad:
            valid, err = send.validate_event_url(url)
            self.assertFalse(valid, "%s accepted" % url)
            self.assertTrue(err, url)

    def test_placeholder_config_is_a_check_problem(self):
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="http://100.x.y.z:5556/event",
            ADB_AGENT_MONITOR_AGENT_IP="100.x.y.z"))
        problems = send.check()
        self.assertTrue(any("endpoint" in p for p in problems), problems)
        self.assertTrue(any("AGENT_IP" in p for p in problems), problems)

    def test_redirect_never_followed_with_authorization(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.redirect_to = other.url
        send = self.load()
        with self.assertRaises(send.HttpStatusError) as ctx:
            send.post_detailed(b'{"type":"command_end"}')
        self.assertEqual(ctx.exception.status, 302)
        self.assertEqual(other.requests, [])  # Authorization never replayed

    def test_blocked_event_accepted_confirmed_preserving_connected(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.blocked = True
        os.makedirs(self.spool(), exist_ok=True)
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        result = send.post_detailed(
            b'{"type":"command_end","epoch":9999999999}')
        self.assertEqual(result.status, 200)
        self.assertIs(result.json().get("blocked"), True)
        self.assertEqual(result.json().get("status"), "accepted")
        # Delivery confirmed while blocked: .blocked recorded,
        # .connected preserved, no bypass via the second endpoint.
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        self.assertEqual(other.requests, [])
        self.assertTrue(self.server.blocked)

    def test_423_protocol_body_is_authoritative_preserves_connected(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.blocked = True
        # Older server rejecting events: 423 with the authenticated
        # protocol body {"ok": false, "blocked": true, ...}.
        self.server.event_status = 423
        os.makedirs(self.spool(), exist_ok=True)
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        with self.assertRaises(send.BlockedError):
            send.post_detailed(b'{"type":"command_end"}')
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        self.assertEqual(other.requests, [])  # no bypass via 2nd endpoint

    def test_bare_blocked_200_is_unauthenticated_claim_not_a_block(self):
        # {"blocked": true} alone (no ok verdict) is not the
        # authenticated protocol body: no .blocked, no abort, the
        # next endpoint delivers; alone it fails closed with the
        # event still queued and no poisoned .blocked.
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.blocked = True
        self.server.unconfirmed_blocked = True  # bare {"blocked": true}
        send = self.load()
        send.ensure_state()
        result = send.post_detailed(
            b'{"type":"command_end"}',
            urls=[self.server.url, other.url])
        self.assertEqual(result.endpoint, other.url)
        self.assertEqual(other.types(), ["command_end"])
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertFalse(send.flush_once())
        self.assertEqual(send.queued(), 1)
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.server.unconfirmed_blocked = False
        self.server.blocked = False
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)

    def test_unauthenticated_423_and_blocked_claims_try_next_endpoint(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        send = self.load()
        send.ensure_state()
        claims = [
            (423, b""),
            (423, b"Locked"),
            (423, json.dumps({"blocked": True}).encode()),
            # ok contradicts the status: not a protocol answer.
            (423, json.dumps({"ok": True, "blocked": True,
                              "identityReset": False}).encode()),
            (423, json.dumps({"ok": False, "blocked": False,
                              "identityReset": False}).encode()),
            (200, json.dumps({"blocked": True}).encode()),
            (200, json.dumps({"ok": False, "blocked": True,
                              "identityReset": False,
                              "status": "accepted"}).encode()),
            (200, json.dumps({"ok": True, "blocked": True,
                              "identityReset": False,
                              "status": "accepted",
                              "duplicate": "no"}).encode()),
        ]
        for code, body in claims:
            self.server.event_reply = (code, body)
            other.events.clear()
            other.requests.clear()
            result = send.post_detailed(
                b'{"type":"command_end"}',
                urls=[self.server.url, other.url])
            self.assertEqual(result.endpoint, other.url, (code, body))
            self.assertEqual(other.types(), ["command_end"], (code, body))
            self.assertFalse(
                os.path.exists(os.path.join(self.spool(), ".blocked")),
                (code, body))
        # Alone, an unauthenticated claim fails closed (not
        # BlockedError, no .blocked): the caller keeps the event.
        self.server.event_reply = (423, b"Locked")
        with self.assertRaises(send.InvalidResponseError):
            send.post_detailed(b'{"type":"command_end"}',
                               urls=[self.server.url])
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_protocol_blocked_200_without_verdict_sets_blocked(self):
        # Authenticated protocol body claiming the block, but no
        # delivery verdict: .blocked is recorded, delivery is not
        # confirmed, and no other endpoint is tried.
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.event_reply = (200, json.dumps(
            {"ok": True, "blocked": True,
             "identityReset": False}).encode())
        send = self.load()
        send.ensure_state()
        with self.assertRaises(send.BlockedError):
            send.post_detailed(b'{"type":"command_end"}',
                               urls=[self.server.url, other.url])
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertEqual(other.requests, [])

    def test_allow_connect_blocked_true_never_confirms_unblock(self):
        send = self.load()
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        self.server.blocked = True
        self.server.allow_reply_blocked = True
        self.assertEqual(send.gate(True, ["connect", "127.0.0.1:5555"]), 10)
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        self.assertTrue(self.server.blocked)

    def test_poll_blocked_starts_with_last_good_endpoint(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        other.blocked = True
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".last-endpoint"),
                        other.url + "\n")
        # First configured endpoint would say 200; the last-good one
        # (which answered before) says 423 and is asked first.
        self.assertTrue(send.poll_blocked())
        self.assertEqual(self.server.requests, [])
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        # Server unblocks: poll clears the local flag.
        other.blocked = False
        self.assertFalse(send.poll_blocked())
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_poll_unauthenticated_423_claim_tries_next_endpoint(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        send.ensure_state()
        blocked_flag = os.path.join(self.spool(), ".blocked")
        for code, body in (
                (423, b"Locked"),
                (423, json.dumps({"blocked": True}).encode()),
                (423, json.dumps({"ok": True, "blocked": True,
                                  "identityReset": False}).encode()),
                # blocked:true on a status the protocol does not
                # define for reporting the block is not a signal.
                (503, json.dumps({"ok": False, "blocked": True,
                                  "identityReset": False}).encode()),
                (200, json.dumps({"blocked": True}).encode())):
            self.server.blocked_reply = (code, body)
            other.blocked = False
            # The genuine endpoint answers not-blocked: the claim
            # on the first route neither sets .blocked nor aborts.
            self.assertFalse(send.poll_blocked(), (code, body))
            self.assertFalse(os.path.exists(blocked_flag), (code, body))
            # Forget the last-good endpoint so the claim is asked
            # first again on the next round.
            os.unlink(os.path.join(self.spool(), ".last-endpoint"))
        # Genuine endpoint blocked (423 protocol body): poll learns
        # the block despite the claim on the first route.
        self.server.blocked_reply = (423, b"Locked")
        other.blocked = True
        self.assertTrue(send.poll_blocked())
        self.assertTrue(os.path.exists(blocked_flag))
        # Alone, a bare claim is no authoritative answer: None
        # (gate fails closed), existing flag untouched...
        send = self.load()
        self.server.blocked_reply = (423, b"Locked")
        self.assertIsNone(send.poll_blocked())
        self.assertTrue(os.path.exists(blocked_flag))
        self.assertEqual(
            send.gate(False, ["connect", "127.0.0.1:5555"]), 11)
        self.assertTrue(os.path.exists(blocked_flag))
        # ...and with no flag recorded it creates none.
        os.unlink(blocked_flag)
        self.assertIsNone(send.poll_blocked())
        self.assertFalse(os.path.exists(blocked_flag))
        self.assertEqual(
            send.gate(False, ["connect", "127.0.0.1:5555"]), 11)
        self.assertFalse(os.path.exists(blocked_flag))

    def test_gate_bare_allow_rejection_and_bare_423_check_unconfirmed(self):
        send = self.load()
        send.ensure_state()
        blocked_flag = os.path.join(self.spool(), ".blocked")
        # Bare verdict, no protocol body: not a rejection, no flag.
        self.server.event_reply = (409, json.dumps(
            {"allowConnect": "rejected_stale"}).encode())
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 11)
        self.assertFalse(os.path.exists(blocked_flag))
        # Authenticated rejection that says the block is off:
        # refused, but no .blocked is recorded.
        self.server.event_reply = (409, json.dumps(
            {"ok": False, "blocked": False, "identityReset": False,
             "allowConnect": "rejected_future",
             "status": "rejected_future",
             "duplicate": False}).encode())
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 10)
        self.assertFalse(os.path.exists(blocked_flag))
        # allow_connect confirmed, then a bare 423 from /blocked:
        # unconfirmed (11), existing flag kept, none created anew.
        self.server.event_reply = None
        self.server.blocked = True
        send.write_flag(blocked_flag, "1\n")
        self.server.blocked_reply = (423, b"Locked")
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 11)
        self.assertTrue(os.path.exists(blocked_flag))
        # A 423 with the protocol body still reports the block.
        self.server.blocked_reply = (423, json.dumps(
            {"ok": False, "blocked": True,
             "identityReset": False}).encode())
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 10)
        self.assertTrue(os.path.exists(blocked_flag))

    def test_gate_bare_rejection_falls_back_to_genuine_endpoint(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        other.blocked = True
        self.server.event_reply = (409, json.dumps(
            {"allowConnect": "duplicate_blocked",
             "blocked": True}).encode())
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 0)
        self.assertEqual(other.types(), ["allow_connect"])
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_gate_authenticated_allow_rejection_no_bypass(self):
        # The mirror image: a protocol-valid rejection is
        # definitive -- the second endpoint is not tried for an
        # allow_connect the real server already refused.
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.blocked = True
        self.server.allow_verdict = "duplicate_blocked"
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        send.ensure_state()
        self.assertEqual(
            send.gate(True, ["connect", "127.0.0.1:5555"]), 10)
        self.assertEqual(other.requests, [])
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))


class SpoolTests(ClientTestCase):
    def test_enqueue_atomic_permissions_and_delivery(self):
        send = self.load()
        send.ensure_state()
        for path in (self.state, self.spool(),
                     os.path.join(self.spool(), "dead-letter")):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700, path)
        path = send.enqueue_bytes(
            json.dumps({"type": "command_end", "output": "hi"}).encode(),
            spawn_flush=False)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        leftovers = [n for n in os.listdir(self.spool())
                     if n.startswith(".tmp-")]
        self.assertEqual(leftovers, [])
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])
        self.assertEqual(send.queued(), 0)

    def test_corrupt_and_control_events_quarantined_not_blocking(self):
        send = self.load()
        send.ensure_state()
        # Corrupt JSON sorts before the valid event.
        with open(os.path.join(self.spool(), "000-corrupt.json"), "w") as f:
            f.write("{not json")
        with open(os.path.join(self.spool(), "001-allow.json"), "w") as f:
            json.dump({"type": "allow_connect"}, f)
        with open(os.path.join(self.spool(), "002-unknown.json"), "w") as f:
            json.dump({"type": "mystery"}, f)
        send.enqueue_bytes(
            json.dumps({"type": "command_end"}).encode(), spawn_flush=False)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])
        dead = os.listdir(os.path.join(self.spool(), "dead-letter"))
        quarantined = [n for n in dead if n.endswith(".json")
                       and not n.endswith(".reason.json")]
        self.assertEqual(len(quarantined), 3, dead)
        for name in quarantined:
            mode = stat.S_IMODE(os.stat(
                os.path.join(self.spool(), "dead-letter", name)).st_mode)
            self.assertEqual(mode, 0o600)
            with open(os.path.join(self.spool(), "dead-letter",
                                   name + ".reason.json")) as f:
                self.assertIn("reason", json.load(f))

    def test_enqueue_refuses_control_events(self):
        send = self.load()
        for etype in ("allow_connect", "presence", "identity"):
            with self.assertRaises(send.MonitorError):
                send.enqueue_bytes(json.dumps({"type": etype}).encode(),
                                   spawn_flush=False)

    def test_server_rejection_quarantines_but_auth_failure_keeps_queue(self):
        send = self.load()
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.server.event_status = 400
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        dead = os.listdir(os.path.join(self.spool(), "dead-letter"))
        self.assertTrue(any(n.endswith(".json")
                            and not n.endswith(".reason.json") for n in dead))
        # 401 (bad token) must not destroy the queue.
        self.server.event_status = None
        with open(self.token_path, "w") as f:
            f.write("wrong-token\n")
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertFalse(send.flush_once())
        self.assertEqual(send.queued(), 1)

    def test_ttl_moves_to_dead_letter_and_purges(self):
        send = self.load()
        send.ensure_state()
        path = send.enqueue_bytes(
            json.dumps({"type": "command_end"}).encode(), spawn_flush=False)
        old = time.time() - send.SPOOL_TTL_SECONDS - 60
        os.utime(path, (old, old))
        moved, _purged = send.cleanup_spool()
        self.assertEqual(moved, 1)
        self.assertEqual(send.queued(), 0)
        dead_dir = os.path.join(self.spool(), "dead-letter")
        dead_files = [n for n in os.listdir(dead_dir)
                      if n.endswith(".json")
                      and not n.endswith(".reason.json")]
        self.assertEqual(len(dead_files), 1)
        dead_path = os.path.join(dead_dir, dead_files[0])
        older = time.time() - send.DEAD_TTL_SECONDS - 60
        os.utime(dead_path, (older, older))
        _moved, purged = send.cleanup_spool()
        self.assertEqual(purged, 1)
        self.assertFalse(os.path.exists(dead_path))
        self.assertFalse(os.path.exists(dead_path + ".reason.json"))

    def test_event_cap_truncation_is_marked(self):
        send = self.load()
        event = {"type": "command_end", "argv": ["shell", "x" * 5000],
                 "command": "shell " + "x" * 5000,
                 "output": "A" * 100000 + "TAIL-MARKER",
                 "stderr": "B" * 100000, "exit": 0}
        capped, encoded = send.truncate_event(event, max_bytes=8192)
        self.assertLessEqual(len(encoded), 8192)
        self.assertTrue(capped["truncated"])
        self.assertIn("output", capped["truncatedFields"])
        self.assertGreater(capped["originalBytes"], 8192)
        self.assertIn("truncated", capped["output"])
        json.loads(encoded.decode())  # still valid JSON

    def test_flush_continues_while_blocked_without_clearing(self):
        self.server.blocked = True
        send = self.load()
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])
        self.assertEqual(send.queued(), 0)
        # Block stays recorded and .connected is preserved.
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        self.assertTrue(self.server.blocked)

    def test_flush_flock_excludes_concurrent_flush(self):
        send = self.load()
        send.ensure_state()
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        lock_path = os.path.join(self.spool(), ".flush.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            send.flush_once()  # another flush owns it: must not deliver
            self.assertEqual(self.server.events, [])
            self.assertEqual(send.queued(), 1)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])


class IdentityTests(ClientTestCase):
    def write_media(self, name, data):
        path = os.path.join(self.td, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_format_and_dimension_validation(self):
        send = self.load()
        valid = [
            ("logo", png_bytes(512, 512)),
            ("logo", jpeg_bytes(10, 10)),
            ("logo", webp_bytes(10, 10)),
            ("idle", gif_bytes(frames=240, delay_cs=4)),     # 9.6 s
            ("idle", webp_bytes(frames=2, duration_ms=5000)),
            ("working", gif_bytes(frames=2)),
        ]
        for kind, data in valid:
            send.validate_identity_media(kind, data)
        invalid = [
            ("logo", png_bytes(513, 2)),
            ("logo", jpeg_bytes(2, 513)),
            ("logo", webp_bytes(600, 2)),
            ("logo", gif_bytes()),                            # GIF logo
            ("logo", b"\x89PNG\r\n\x1a\n" + b"\0" * 64),      # fake PNG
            ("logo", b"not an image at all........"),
            ("idle", png_bytes()),                            # static logo fmt
            ("idle", webp_bytes()),                           # static WebP
            ("idle", gif_bytes(frames=1)),                    # not animated
            ("idle", gif_bytes(frames=241, delay_cs=1)),      # too many
            ("idle", gif_bytes(frames=2, delay_cs=600)),      # 12 s
            ("idle", webp_bytes(frames=2, duration_ms=6000)),  # 12 s
            ("idle", gif_bytes(width=513)),
        ]
        for kind, data in invalid:
            with self.assertRaises(ValueError, msg="%s %r" % (kind, data[:8])):
                send.validate_identity_media(kind, data)

    def test_name_validation(self):
        send = self.load()
        self.assertEqual(send.validate_agent_name("  Your Agent "), "Your Agent")
        self.assertEqual(send.validate_agent_name(""), "")
        self.assertEqual(send.validate_agent_name("   "), "")
        with self.assertRaises(ValueError):
            send.validate_agent_name("x" * 41)
        # Canonical form identical to the server's sanitizeAgentName:
        # whitespace collapsed, control/FORMAT/bidi dropped -- the
        # name fingerprinted here is the name stored there.
        self.assertEqual(send.validate_agent_name("Your   Agent"),
                         "Your Agent")
        self.assertEqual(send.validate_agent_name("bad\nname"), "badname")
        # Tab/newline are ISO controls on the server: dropped,
        # not collapsed to a space.
        self.assertEqual(send.validate_agent_name("a\tb"), "ab")
        self.assertEqual(send.validate_agent_name("a\u2003b"), "a b")
        self.assertEqual(
            send.validate_agent_name("A\u200cB\u00adC\u202eD"), "ABCD")
        with self.assertRaises(ValueError):
            send.validate_agent_name("\u200b\u202e")  # canonicalizes empty

    def test_marker_bound_to_server_token_reset_and_age(self):
        logo = self.write_media("logo.png", png_bytes())
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent",
                                  ADB_AGENT_MONITOR_LOGO=logo))
        sent = []
        real_post = send.post_detailed

        def fake_post(payload, urls=None, deadline=None):
            sent.append(json.loads(payload.decode()))
            return send.PostResult(
                self.server.url, 200,
                json.dumps({"ok": True, "blocked": False,
                            "identity": "accepted"}).encode())

        send.post_detailed = fake_post
        try:
            self.assertEqual(send.send_identity(), "accepted")
            self.assertEqual(send.send_identity(), "already_current")
            self.assertEqual(len(sent), 1)
            # Token change invalidates the marker.
            with open(self.token_path, "w") as f:
                f.write("another-token-987654321\n")
            self.assertEqual(send.send_identity(), "accepted")
            # Server (endpoint set) change invalidates it too.
            os.environ["ADB_AGENT_MONITOR_EVENT_URLS"] = \
                "http://127.0.0.1:9/event"
            send.refresh_config()
            self.assertEqual(send.send_identity(), "accepted")
            os.environ["ADB_AGENT_MONITOR_EVENT_URLS"] = self.server.url
            send.refresh_config()
            self.assertEqual(send.send_identity(), "accepted")
            self.assertEqual(send.send_identity(), "already_current")
            # Explicit local reset.
            self.assertTrue(send.reset_identity_marker())
            self.assertEqual(send.send_identity(), "accepted")
            # Server-signalled reset drops the marker.
            self.assertTrue(send._note_identity_reset(
                {"X-Identity-Reset": "1"},
                json.dumps({"ok": True, "blocked": False,
                            "identityReset": True}).encode()))
            # A stray header/body from a wrong service is not trusted.
            self.assertFalse(send._note_identity_reset(
                {"X-Identity-Reset": "1"}, b"ok"))
            self.assertEqual(send.send_identity(), "accepted")
            # Age: marker older than the resend interval is stale.
            marker_path = os.path.join(self.spool(), ".identity-marker")
            with open(marker_path) as f:
                marker = json.load(f)
            marker["sent_at"] = int(time.time()) \
                - send.IDENTITY_RESEND_SECONDS - 1
            with open(marker_path, "w") as f:
                json.dump(marker, f)
            self.assertEqual(send.send_identity(), "accepted")
            # Marker is private.
            self.assertEqual(
                stat.S_IMODE(os.stat(marker_path).st_mode), 0o600)
        finally:
            send.post_detailed = real_post

    def test_identity_requested_signal_once_and_rearm(self):
        send = self.load()
        body = lambda v: json.dumps(
            {"ok": True, "blocked": False, "identityReset": False,
             "identityRequested": v}).encode()
        marker = os.path.join(self.spool(), ".identity-marker")
        os.makedirs(self.spool(), exist_ok=True)
        with open(marker, "w") as f:
            f.write("{}")
        # Unauthenticated/wrong-shaped answers never trigger it.
        self.assertFalse(send._note_identity_requested({}, b"ok", 200))
        self.assertFalse(send._note_identity_requested(
            {}, body(True), 401))
        self.assertTrue(os.path.exists(marker))
        # First true: instruction written, marker dropped, flagged.
        self.assertTrue(send._note_identity_requested(
            {}, body(True), 200))
        self.assertTrue(send._identity_requested_signalled)
        self.assertFalse(os.path.exists(marker))
        instruction, notified = send._identity_request_paths()
        with open(instruction) as f:
            text = f.read()
        self.assertIn("ADB_AGENT_MONITOR_AGENT_NAME", text)
        self.assertIn("send.py identity --force", text)
        self.assertTrue(os.path.exists(notified))
        # Second true in the same activation: no re-warn marker churn.
        mtime = os.stat(notified).st_mtime_ns
        self.assertTrue(send._note_identity_requested(
            {}, body(True), 200))
        self.assertEqual(os.stat(notified).st_mtime_ns, mtime)
        # False rearms: next activation notifies again.
        self.assertFalse(send._note_identity_requested(
            {}, body(False), 200))
        self.assertFalse(os.path.exists(notified))
        # Non-boolean field is not a protocol body at all.
        bad = json.dumps({"ok": True, "blocked": False,
                          "identityRequested": "yes"}).encode()
        self.assertIsNone(send._protocol_body(bad))
        ok, _ = send._delivery_confirmed(
            {"ok": True, "blocked": False, "status": "accepted",
             "identityRequested": "yes"})
        self.assertFalse(ok)
        # Absent field (older app) is fine and silent.
        self.assertFalse(send._note_identity_requested(
            {}, json.dumps({"ok": True, "blocked": False}).encode(),
            200))

    def test_backoff_grows_caps_and_resets(self):
        send = self.load()
        bo = send.Backoff(3, 60)
        delays = [bo.failure(1000.0, jitter=False) for _ in range(8)]
        self.assertEqual(delays[:4], [3, 6, 12, 24])
        self.assertTrue(all(d <= 60 for d in delays))
        bo.success(1000.0, 15)
        self.assertEqual(bo.failures, 0)
        self.assertEqual(bo.next_at, 1015.0)



class Regression011Tests(ClientTestCase):
    """Client audit regressions."""

    def run_identity_cli(self, send):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = send.main(["identity", "--force"])
        return rc, out.getvalue(), err.getvalue()

    def test_identity_exit_codes_honest(self):
        send = self.load(ADB_AGENT_MONITOR_AGENT_NAME="Your Agent")
        # accepted -> 0
        self.server.identity_verdict = "accepted"
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 0, err)
        self.assertIn("accepted", out)
        # ignored because the user has not opted in -> 2, never 0
        self.server.identity_verdict = "ignored_opt_out"
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 2, out + err)
        self.assertIn("ignored", err)
        # rejected as invalid -> 1
        self.server.identity_verdict = "rejected_invalid"
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 1, out + err)
        # HTTP 200 with malformed JSON -> not confirmed, 1
        self.server.event_reply = (200, b"not json at all")
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not confirmed", err)
        # HTTP 200 with an unexpected identity verdict -> 1
        self.server.event_reply = (200, json.dumps(
            {"ok": True, "blocked": False, "identityReset": False,
             "identity": "maybe", "status": "maybe"}).encode())
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not confirmed", err)
        # Bare HTTP 200 without the explicit verdict -> 1
        self.server.event_reply = (200, b"ok")
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 1, out + err)
        self.server.event_reply = None

    def test_identity_exit_code_timeout_and_disconnect(self):
        send = self.load(ADB_AGENT_MONITOR_AGENT_NAME="Your Agent")
        # Server slower than the 1 s test deadline -> 1.
        self.server.event_delay = 2
        rc, out, err = self.run_identity_cli(send)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not confirmed", err)
        self.server.event_delay = 0
        # Nothing listening at the endpoint -> 1.
        dead = self.load(
            ADB_AGENT_MONITOR_AGENT_NAME="Your Agent",
            ADB_AGENT_MONITOR_EVENT_URLS="http://127.0.0.1:1/event")
        rc, out, err = self.run_identity_cli(dead)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not confirmed", err)

    def test_identity_marker_survives_flush_not_quarantined(self):
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent"))
        self.assertEqual(send.send_identity(), "accepted")
        marker = os.path.join(self.spool(), ".identity-marker")
        self.assertTrue(os.path.exists(marker))
        with open(marker, "rb") as f:
            before = f.read()
        # The marker is not a queued event: flush neither delivers
        # nor quarantines it, and identity is not resent.
        self.assertEqual(send.queued(), 0)
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        with open(marker, "rb") as f:
            self.assertEqual(f.read(), before)
        dead = os.path.join(self.spool(), "dead-letter")
        self.assertEqual(os.listdir(dead), [])
        self.assertEqual(send.send_identity(), "already_current")
        self.assertEqual(self.server.types(), ["identity"])
        # A legacy .identity.json marker (older client) is likewise
        # excluded from spool enumeration, never quarantined.
        legacy = os.path.join(self.spool(), ".identity.json")
        os.replace(marker, legacy)
        self.assertEqual(send.queued(), 0)
        self.assertTrue(send.flush_once())
        self.assertTrue(os.path.exists(legacy))
        self.assertEqual(os.listdir(dead), [])
        self.assertEqual(send.send_identity(), "already_current")

    def test_truncate_huge_argv_and_non_utf8(self):
        send = self.load()
        # Thousands of medium argv elements: shrinking only the
        # largest field per pass could not fit this and raised.
        event = {"type": "command_end",
                 "argv": ["shell"] + ["x" * 200] * 5000,
                 "command": "shell " + "x" * 200 * 5000,
                 "output": "A" * 50000, "stderr": "", "exit": 0}
        capped, encoded = send.truncate_event(event, max_bytes=8192)
        self.assertLessEqual(len(encoded), 8192)
        self.assertTrue(capped["truncated"])
        self.assertIn("argv", capped["truncatedFields"])
        self.assertEqual(capped["originalArgvCount"], 5001)
        json.loads(encoded.decode())
        # One giant non-UTF-8 element plus its exact-bytes base64.
        argv = ["shell", "echo\udcff" * 30000]
        event = send.build_event("command_end", 0, "cid", argv,
                                 "", "", "")
        capped, encoded = send.truncate_event(event, max_bytes=8192)
        self.assertLessEqual(len(encoded), 8192)
        self.assertTrue(capped["truncated"])
        json.loads(encoded.decode())
        # Many non-UTF-8 elements (argvBytesB64 bulk shrinks too,
        # staying parallel with argv).
        argv = ["shell"] + ["\udcff" * 100] * 2000
        event = send.build_event("command_end", 0, "cid", argv,
                                 "", "", "")
        capped, encoded = send.truncate_event(event, max_bytes=8192)
        self.assertLessEqual(len(encoded), 8192)
        self.assertEqual(len(capped["argv"]),
                         len(capped["argvBytesB64"]))
        json.loads(encoded.decode())

    def test_validate_agent_ip_rejects_public(self):
        send = self.load()
        for value in ("100.64.0.2", "10.0.0.2", "172.31.0.2",
                      "192.168.1.2", "127.0.0.1", "169.254.1.2",
                      "::1", "fd00::2", "fe80::2",
                      "::ffff:100.64.0.2"):
            self.assertEqual(send.validate_agent_ip(value), (True, ""),
                             value)
        for value in ("8.8.8.8", "1.1.1.1", "172.32.0.2",
                      "192.169.1.2", "100.128.0.2", "11.0.0.2",
                      "2001:db8::1", "::ffff:8.8.8.8",
                      "192.0.2.1", "0.0.0.0", "fe80::1%eth0",
                      "phone.local", ""):
            ok, err = send.validate_agent_ip(value)
            self.assertFalse(ok, value)
            self.assertTrue(err, value)

    def test_empty_home_never_resolves_to_cwd(self):
        send = self.load()
        # Empty/relative HOME and empty state-home override fall
        # back to the passwd home, never "/" or the cwd.
        self.assertEqual(
            send._resolve_state_home(
                {"HOME": "", "ADB_AGENT_MONITOR_HOME": ""},
                passwd_home="/home/example"),
            "/home/example/.adb-agent-monitor")
        self.assertEqual(
            send._resolve_state_home(
                {"HOME": "relative/home"},
                passwd_home="/home/example"),
            "/home/example/.adb-agent-monitor")
        self.assertEqual(
            send._resolve_state_home({}, passwd_home=""),
            "/nonexistent/adb-agent-monitor")
        self.assertTrue(os.path.isabs(send._resolve_state_home(
            {"ADB_AGENT_MONITOR_HOME": "relative/state"})))
        # Importing with HOME="" (and no override) does not point
        # state at the cwd or "/".
        env = self.env(HOME="")
        del env["ADB_AGENT_MONITOR_HOME"]
        result = subprocess.run(
            [sys.executable, "-c",
             "import importlib.util,sys;"
             "spec=importlib.util.spec_from_file_location('s',sys.argv[1]);"
             "m=importlib.util.module_from_spec(spec);"
             "spec.loader.exec_module(m);print(m.STATE_HOME)",
             SEND],
            env=env, cwd=self.td, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30)
        state_home = result.stdout.decode().strip()
        self.assertTrue(os.path.isabs(state_home), result.stderr)
        self.assertTrue(state_home.endswith(".adb-agent-monitor"))
        self.assertNotEqual(os.path.dirname(state_home), self.td)
        self.assertFalse(os.path.exists(os.path.join(self.td, "spool")))

    def test_parse_adb_argv_matches_shell_parser(self):
        send = self.load()
        cases = [
            (["connect", "127.0.0.1:5555"],
             ("connect", "127.0.0.1:5555", "")),
            (["-s", "x", "connect", "h:1"], ("connect", "h:1", "x")),
            (["-sx", "connect", "h:1"], ("connect", "h:1", "x")),
            (["-ds", "x", "connect", "h:1"], ("connect", "h:1", "x")),
            (["-dsx", "connect", "h:1"], ("connect", "h:1", "x")),
            (["--serial=x", "pair", "h:1"], ("pair", "h:1", "x")),
            (["--unknown", "connect", "h:1"], ("connect", "h:1", "")),
            (["-ah", "connect", "h:1"], ("connect", "h:1", "")),
            # Attached value containing a newline: the shell glob
            # parser treats this as -s with value "\n" (next token
            # is the subcommand); Python must not diverge.
            (["-s\n", "connect", "h:1"], ("connect", "h:1", "\n")),
            (["-sX\nY", "connect", "h:1"],
             ("connect", "h:1", "X\nY")),
            (["-h", "connect", "h:1"], ("", "", "")),
            (["--", "connect", "h:1"], ("connect", "h:1", "")),
            (["-s"], ("", "", "")),
            (["reconnect", "offline"], ("reconnect", "offline", "")),
        ]
        for argv, expected in cases:
            self.assertEqual(send.parse_adb_argv(argv), expected, argv)
        # Port validation: ASCII, bounded length, no int() crash.
        self.assertFalse(send.valid_adb_target("host:" + "9" * 5000))
        self.assertFalse(send._valid_port("\u0665\u0665\u0665\u0665"))

    def test_shell_valid_target_fallback_matches_python(self):
        # Wrapper copied without send.py: the shell fallback
        # validator alone decides whether .connected is written.
        fake_adb = os.path.join(self.td, "fake-adb")
        with open(fake_adb, "w") as f:
            f.write(FAKE_ADB)
        os.chmod(fake_adb, 0o755)
        lone = os.path.join(self.td, "lone")
        os.makedirs(lone)
        wrapper = os.path.join(lone, "adb-agent-monitor.sh")
        shutil.copy(WRAPPER, wrapper)
        os.chmod(wrapper, 0o755)
        env = self.env(ADB_AGENT_MONITOR_ADB=fake_adb,
                       FAKE_ADB_CALLS=os.path.join(self.td, "calls.log"),
                       FAKE_ADB_READY=os.path.join(self.td, "ready"))
        connected = os.path.join(self.spool(), ".connected")
        for target, valid in (
                ("127.0.0.1:5555", True),
                ("[fe80::1%eth0]:5555", True),
                ("adb-abc._adb-tls-connect._tcp", True),
                ("999.1.1.1:5555", False),
                ("[not-ip:foo]", False),
                ("host:18446744073709551617", False),
                ("a.-b:5555", False),
                ("foo_bar!:5555", False)):
            if os.path.exists(connected):
                os.unlink(connected)
            result = subprocess.run(
                [wrapper, "-s", target, "shell", "echo"],
                env=env, timeout=30, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
            self.assertEqual(result.returncode, 0,
                             (target, result.stderr))
            self.assertEqual(os.path.exists(connected), valid, target)

    def test_log_rotation_and_quota(self):
        log_path = os.path.join(self.td, "ADB.log")
        send = load_send(self.env(ADB_AGENT_MONITOR_LOG=log_path))
        send.LOG_MAX_BYTES = 4096
        send.LOG_ROTATIONS = 2
        out_path = os.path.join(self.td, "cap.out")
        with open(out_path, "w") as f:
            f.write("x" * 1500 + "\n")
        for i in range(12):
            send.log_event("end", "command_end", 0, "cid-%d" % i,
                           ["shell", "echo", str(i)], out_path, "", "")
        family = [log_path, log_path + ".1", log_path + ".2"]
        for path in family:
            self.assertTrue(os.path.exists(path), path)
            self.assertLessEqual(os.path.getsize(path), 4096, path)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600, path)
        self.assertFalse(os.path.exists(log_path + ".3"))
        with open(log_path) as f:
            newest = f.read()
        self.assertIn("cid-11", newest)
        # A single huge entry (argv + output) is capped, marked.
        with open(out_path, "w") as f:
            f.write("y" * 100000 + "\n")
        send.log_event("end", "command_end", 0, "cid-big",
                       ["shell"] + ["z" * 5000] * 200, out_path, "", "")
        self.assertLessEqual(os.path.getsize(log_path), 4096)
        with open(log_path) as f:
            content = f.read()
        self.assertIn("cid-big", content)
        self.assertIn("argvTruncated", content)

    def test_gif_duration_sums_every_graphic_control(self):
        send = self.load()
        # 2 frames x 4 s = 8 s: valid. An extra graphic-control
        # block (4 s) before the first frame is summed by the
        # server, so the client must count it too: 12 s, invalid.
        data = gif_bytes(frames=2, delay_cs=400)
        send.validate_identity_media("idle", data)
        extra_gce = b"\x21\xf9\x04\x00\x90\x01\x00\x00"
        with self.assertRaises(ValueError):
            send.validate_identity_media(
                "idle", data[:13] + extra_gce + data[13:])


class DaemonTests(ClientTestCase):
    def setUp(self):
        super().setUp()
        self.fake_adb = os.path.join(self.td, "fake-adb")
        with open(self.fake_adb, "w") as f:
            f.write(FAKE_ADB)
        os.chmod(self.fake_adb, 0o755)
        self.calls = os.path.join(self.td, "calls.log")

    def daemon_env(self, **extra):
        env = self.env(ADB_AGENT_MONITOR_ADB=self.fake_adb,
                       FAKE_ADB_CALLS=self.calls,
                       FAKE_ADB_STATE="device",
                       FAKE_ADB_READY=os.path.join(self.td, "ready"))
        env.update(extra)
        return env

    def test_pid_identity_rejects_recycled_pid(self):
        send = self.load()
        send.ensure_state()
        # PID file naming this very test process with a bogus starttime
        # and script must not be trusted.
        info = {"pid": os.getpid(), "starttime": 1,
                "script": SEND, "started": int(time.time())}
        with open(send.daemon_pid_path(), "w") as f:
            json.dump(info, f)
        self.assertFalse(send.daemon_alive())
        # Legacy plain-PID file is not an identity either.
        with open(send.daemon_pid_path(), "w") as f:
            f.write(str(os.getpid()))
        self.assertFalse(send.daemon_alive())

    def test_daemon_singleton_presence_and_clean_exit(self):
        env = self.daemon_env(ADB_AGENT_MONITOR_AGENT_IP="100.64.0.2")
        send = load_send(env)
        send.ensure_state()
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        proc = subprocess.Popen(
            [sys.executable, SEND, "daemon"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(self.wait_for(
                lambda: "presence" in self.server.types(), timeout=15),
                self.server.requests)
            self.assertTrue(send.daemon_alive())
            # A second daemon exits immediately (flock singleton).
            second = subprocess.run(
                [sys.executable, SEND, "daemon"], env=env, timeout=15)
            self.assertEqual(second.returncode, 0)
            self.assertIsNone(proc.poll())
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=15)
        self.assertFalse(os.path.exists(send.daemon_pid_path()))

    def test_daemon_flush_only_while_blocked_presence_after_unblock(self):
        self.server.blocked = True
        env = self.daemon_env(ADB_AGENT_MONITOR_AGENT_IP="100.64.0.2",
                              ADB_AGENT_MONITOR_AGENT_NAME="Agent")
        send = load_send(env)
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        proc = subprocess.Popen(
            [sys.executable, SEND, "daemon"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # While blocked only the queued command flushes: no ADB
            # probe, no presence/identity (they would resurrect the
            # disconnected transport / Connected state).
            self.assertTrue(self.wait_for(
                lambda: "command_end" in self.server.types(),
                timeout=20), self.server.requests)
            time.sleep(2)
            self.assertNotIn("presence", self.server.types())
            self.assertNotIn("identity", self.server.types())
            self.assertTrue(
                os.path.exists(os.path.join(self.spool(), ".blocked")))
            self.assertTrue(
                os.path.exists(os.path.join(self.spool(), ".connected")))
            self.assertTrue(self.server.blocked)
            self.assertEqual(send.queued(), 0)
            # Unblock server-side: the /blocked poll clears the flag.
            self.server.blocked = False
            self.assertTrue(self.wait_for(
                lambda: not os.path.exists(
                    os.path.join(self.spool(), ".blocked")), timeout=25))
            self.assertTrue(self.wait_for(
                lambda: {"presence", "identity"}
                <= set(self.server.types()), timeout=25),
                self.server.requests)
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=15)

    def test_daemon_no_presence_when_adb_not_device(self):
        self.server.blocked = True
        env = self.daemon_env(ADB_AGENT_MONITOR_AGENT_IP="100.64.0.2",
                              ADB_AGENT_MONITOR_AGENT_NAME="Agent",
                              FAKE_ADB_STATE="offline")
        send = load_send(env)
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        proc = subprocess.Popen(
            [sys.executable, SEND, "daemon"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # Flush still delivers while blocked. The daemon must not
            # probe ADB while blocked (that could resurrect the
            # transport), so it cannot yet learn the target is
            # offline or remove .connected; presence and identity
            # are never claimed.
            self.assertTrue(self.wait_for(
                lambda: "command_end" in self.server.types(),
                timeout=30), self.server.requests)
            time.sleep(2)
            self.assertNotIn("presence", self.server.types())
            self.assertNotIn("identity", self.server.types())
            self.assertTrue(
                os.path.exists(os.path.join(self.spool(), ".blocked")))
            self.assertTrue(
                os.path.exists(os.path.join(self.spool(), ".connected")))
            # Once unblocked, verification resumes: the offline
            # target removes .connected and still sends no presence
            # or identity.
            self.server.blocked = False
            self.assertTrue(self.wait_for(
                lambda: not os.path.exists(
                    os.path.join(self.spool(), ".connected")),
                timeout=60))
            time.sleep(2)
            self.assertNotIn("presence", self.server.types())
            self.assertNotIn("identity", self.server.types())
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=15)


FAKE_ADB = r"""#!/bin/bash
printf '%s\n' "$*" >> "$FAKE_ADB_CALLS"
# Find subcommand roughly: last-resort scan for known verbs.
for a in "$@"; do
  case "$a" in
    get-state) echo "${FAKE_ADB_STATE:-device}"; exit 0 ;;
    devices)
      printf 'List of devices attached\n127.0.0.1:5555\t%s\n\n' \
        "${FAKE_ADB_STATE:-device}"
      exit 0 ;;
    connect) echo "connected to ${@: -1}"; exit 0 ;;
    disconnect) echo "disconnected everything"; exit 0 ;;
    pair) echo "Successfully paired to ${@: -1}"; exit 0 ;;
    tcpip) echo "restarting in TCP mode port: ${@: -1}"; exit 0 ;;
    reconnect) echo "reconnecting ${@: -1}"; exit 0 ;;
  esac
done
case "$1" in
  stream)
    echo "first-line"
    echo "err-line" >&2
    sleep 1
    echo "second-line"
    exit 3
    ;;
  binary)
    printf 'text\0\001\002\377binary'
    printf 'err\0bin' >&2
    exit 5
    ;;
  sleepy)
    echo "ready"
    touch "$FAKE_ADB_READY"
    sleep 30
    echo "slept"
    exit 0
    ;;
  *)
    echo "fake stdout: $*"
    echo "fake stderr" >&2
    exit "${FAKE_ADB_RC:-0}"
    ;;
esac
"""


class WrapperTests(ClientTestCase):
    def setUp(self):
        super().setUp()
        self.fake_adb = os.path.join(self.td, "fake-adb")
        with open(self.fake_adb, "w") as f:
            f.write(FAKE_ADB)
        os.chmod(self.fake_adb, 0o755)
        self.calls = os.path.join(self.td, "calls.log")
        self.ready = os.path.join(self.td, "ready")

    def run_wrapper(self, argv, wrapper=WRAPPER, timeout=30, **env_extra):
        env = self.env(ADB_AGENT_MONITOR_ADB=self.fake_adb,
                       FAKE_ADB_CALLS=self.calls,
                       FAKE_ADB_READY=self.ready)
        env.update(env_extra)
        return subprocess.run([wrapper] + argv, env=env, timeout=timeout,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)

    def adb_calls(self):
        try:
            with open(self.calls) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def set_blocked(self):
        os.makedirs(self.spool(), exist_ok=True)
        with open(os.path.join(self.spool(), ".blocked"), "w") as f:
            f.write("1\n")
        self.server.blocked = True

    def test_generic_command_events_argv_and_rc(self):
        result = self.run_wrapper(
            ["-s", "dev ice", "shell", "echo a\nADBLOG1 forged"],
            FAKE_ADB_RC="7",
            ADB_AGENT_MONITOR_LOG=os.path.join(self.td, "ADB.log"))
        self.assertEqual(result.returncode, 7)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertIn(b"fake stderr", result.stderr)
        self.assertTrue(self.wait_for(
            lambda: "command_end" in self.server.types()))
        end = [e for e in self.server.events
               if e["type"] == "command_end"][0]
        self.assertEqual(end["argv"],
                         ["-s", "dev ice", "shell", "echo a\nADBLOG1 forged"])
        self.assertIn("'dev ice'", end["command"])
        self.assertEqual(end["exit"], 7)
        self.assertIn("fake stdout", end["output"])
        self.assertIn("fake stderr", end["stderr"])
        self.assertEqual(end["commandId"],
                         [e for e in self.server.events
                          if e["type"] == "command_start"][0]["commandId"])
        # Log: argv is JSON-escaped on the header line; output prefixed,
        # so neither argv nor output can forge a header.
        with open(os.path.join(self.td, "ADB.log")) as f:
            log = f.read()
        headers = [l for l in log.splitlines() if l.startswith("ADBLOG1 ")]
        self.assertEqual(len(headers), 3)  # start, end, end-marker
        self.assertIn("\\nADBLOG1 forged", headers[0])
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(self.td, "ADB.log")).st_mode),
            0o600)

    def test_global_options_cannot_smuggle_connection_subcommands(self):
        self.set_blocked()
        variants = [
            ["connect", "127.0.0.1:5555"],
            ["-s", "127.0.0.1:5555", "connect", "127.0.0.1:5555"],
            ["-s127.0.0.1:5555", "connect", "127.0.0.1:5555"],
            ["-H", "127.0.0.1", "-P", "5037", "connect", "127.0.0.1:5555"],
            ["-H127.0.0.1", "-P5037", "connect", "127.0.0.1:5555"],
            ["--host", "127.0.0.1", "--port", "5037",
             "connect", "127.0.0.1:5555"],
            ["--host=127.0.0.1", "--port=5037", "connect", "127.0.0.1:5555"],
            ["-d", "connect", "127.0.0.1:5555"],
            ["-ad", "connect", "127.0.0.1:5555"],
            ["-ds", "127.0.0.1:5555", "connect", "127.0.0.1:5555"],
            ["-t", "3", "connect", "127.0.0.1:5555"],
            ["-L", "tcp:5037", "connect", "127.0.0.1:5555"],
            ["--one-device", "x", "connect", "127.0.0.1:5555"],
            ["--", "connect", "127.0.0.1:5555"],
            ["--unknown-option", "connect", "127.0.0.1:5555"],
            ["pair", "127.0.0.1:37000"],
            ["-s", "x", "pair", "127.0.0.1:37000"],
            ["tcpip", "5555"],
            ["-s", "x", "tcpip", "5555"],
            ["reconnect"],
            ["-s", "x", "reconnect", "offline"],
        ]
        for argv in variants:
            result = self.run_wrapper(argv)
            self.assertEqual(result.returncode, 1, argv)
            self.assertIn(b"Blocked", result.stderr, argv)
        self.assertEqual(self.adb_calls(), [])  # adb never ran
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_force_must_be_exactly_1(self):
        self.set_blocked()
        for value in ("0", "true", "01", " 1", "1 ", "yes", ""):
            result = self.run_wrapper(
                ["connect", "127.0.0.1:5555"],
                ADB_AGENT_MONITOR_FORCE=value)
            self.assertEqual(result.returncode, 1, repr(value))
        self.assertEqual(self.adb_calls(), [])
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))


    def test_gate_rejected_reconnect_still_generates_event(self):
        self.set_blocked()
        result = self.run_wrapper(["connect", "127.0.0.1:5555"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"Blocked", result.stderr)
        self.assertEqual(self.adb_calls(), [])  # adb never ran
        # ...but the attempt is on the record: command_start plus
        # connect_end with exit 1, delivered while blocked.
        self.assertTrue(self.wait_for(
            lambda: "connect_end" in self.server.types()))
        types = self.server.types()
        self.assertEqual(types, ["command_start", "connect_end"])
        end = self.server.events[-1]
        self.assertEqual(end["argv"], ["connect", "127.0.0.1:5555"])
        self.assertEqual(end["exit"], 1)
        self.assertEqual(
            end["commandId"], self.server.events[0]["commandId"])
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(self.server.blocked)

    def test_disconnect_always_allowed_while_blocked(self):
        self.set_blocked()
        result = self.run_wrapper(["-s", "x", "disconnect"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(self.adb_calls()), 1)
        self.assertIn(b"disconnected", result.stdout)

    def test_disconnect_without_port_clears_connected(self):
        # Normalized like connect (missing port -> :5555) on both
        # sides: each disconnect target names the stored target.
        connected = os.path.join(self.spool(), ".connected")
        os.makedirs(self.spool(), exist_ok=True)
        cases = [
            ("127.0.0.1:5555", "127.0.0.1"),
            ("127.0.0.1:5555", "127.0.0.1:5555"),
            ("[::1]:5555", "[::1]"),
            ("[::1]:5555", "::1"),
            ("phone.local:5555", "phone.local"),
            ("phone.local", "phone.local:5555"),
            ("adb-abc._adb-tls-connect._tcp",
             "adb-abc._adb-tls-connect._tcp"),
        ]
        for stored, target in cases:
            with open(connected, "w") as f:
                f.write("%s\n%d\n" % (stored, int(time.time())))
            result = self.run_wrapper(["disconnect", target])
            self.assertEqual(result.returncode, 0,
                             (stored, target, result.stderr))
            self.assertFalse(os.path.exists(connected),
                             (stored, target))
        # A different (or bogus) target keeps the stored flag.
        for target in ("127.0.0.2", "phone.local:5556", "[::2]",
                       "bogus!!!"):
            with open(connected, "w") as f:
                f.write("127.0.0.1:5555\n%d\n" % int(time.time()))
            result = self.run_wrapper(["disconnect", target])
            self.assertEqual(result.returncode, 0, (target, result.stderr))
            self.assertTrue(os.path.exists(connected), target)
        # No target disconnects everything and clears it.
        result = self.run_wrapper(["disconnect"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(os.path.exists(connected))
        # send.py normalization agrees, empty included.
        send = self.load()
        self.assertEqual(send.normalize_disconnect_target("127.0.0.1"),
                         "127.0.0.1:5555")
        self.assertEqual(send.normalize_disconnect_target("[::1]"),
                         "[::1]:5555")
        self.assertEqual(send.normalize_disconnect_target("phone.local"),
                         "phone.local:5555")
        self.assertEqual(send.normalize_disconnect_target(""), "")
        self.assertIsNone(send.normalize_disconnect_target("bogus!!!"))

    def test_disconnect_without_port_clears_connected_no_send_py(self):
        # Shell fallback normalization (wrapper copied alone).
        alone = os.path.join(self.td, "alone-disconnect")
        os.makedirs(alone)
        wrapper = os.path.join(alone, "adb-agent-monitor.sh")
        shutil.copy(WRAPPER, wrapper)
        os.chmod(wrapper, 0o755)
        connected = os.path.join(self.spool(), ".connected")
        os.makedirs(self.spool(), exist_ok=True)
        for stored, target in (("127.0.0.1:5555", "127.0.0.1"),
                               ("[::1]:5555", "[::1]"),
                               ("[::1]:5555", "::1"),
                               ("phone.local:5555", "phone.local")):
            with open(connected, "w") as f:
                f.write("%s\n%d\n" % (stored, int(time.time())))
            result = self.run_wrapper(["disconnect", target],
                                      wrapper=wrapper)
            self.assertEqual(result.returncode, 0,
                             (stored, target, result.stderr))
            self.assertFalse(os.path.exists(connected),
                             (stored, target))
        with open(connected, "w") as f:
            f.write("127.0.0.1:5555\n%d\n" % int(time.time()))
        result = self.run_wrapper(["disconnect", "127.0.0.2"],
                                  wrapper=wrapper)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.exists(connected))

    def test_ordinary_command_recreates_connected_while_blocked(self):
        self.set_blocked()
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        result = self.run_wrapper(
            ["-s", "127.0.0.1:5555", "shell", "echo", "hi"])
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.spool(), ".connected")) as f:
            self.assertEqual(f.read().splitlines()[0], "127.0.0.1:5555")
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(self.server.blocked)
        self.assertIn("-s 127.0.0.1:5555 get-state", self.adb_calls())
        self.assertTrue(self.wait_for(
            lambda: "command_end" in self.server.types()))
        # Attached -s form recreates it too.
        os.unlink(os.path.join(self.spool(), ".connected"))
        result = self.run_wrapper(
            ["-s127.0.0.1:5555", "shell", "echo", "hi"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))

    def test_ordinary_command_not_device_removes_connected(self):
        os.makedirs(self.spool(), exist_ok=True)
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        result = self.run_wrapper(
            ["-s", "127.0.0.1:5555", "shell", "echo", "hi"],
            FAKE_ADB_STATE="offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".connected")))

    def test_force_confirmed_by_server_clears_block_and_connects(self):
        self.set_blocked()
        result = self.run_wrapper(
            ["connect", "127.0.0.1:5555"], ADB_AGENT_MONITOR_FORCE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"connected to", result.stdout)
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        with open(os.path.join(self.spool(), ".connected")) as f:
            lines = f.read().splitlines()
        self.assertEqual(lines[0], "127.0.0.1:5555")
        self.assertTrue(lines[1].isdigit(), lines)
        self.assertTrue(self.wait_for(
            lambda: "connect_end" in self.server.types()))
        types = self.server.types()
        self.assertEqual(types[0], "allow_connect")
        self.assertLess(types.index("allow_connect"),
                        types.index("command_start"))
        self.assertFalse(self.server.blocked)

    def test_force_unconfirmed_keeps_block_and_does_not_run_adb(self):
        self.set_blocked()
        # Server unreachable: allow_connect cannot be confirmed.
        result = self.run_wrapper(
            ["connect", "127.0.0.1:5555"], ADB_AGENT_MONITOR_FORCE="1",
            ADB_AGENT_MONITOR_EVENT_URLS="http://127.0.0.1:9/event")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"not confirmed", result.stderr)
        self.assertEqual(self.adb_calls(), [])
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_force_but_server_still_423_keeps_block(self):
        self.set_blocked()
        self.server.allow_clears = False  # allow_connect 200, still blocked
        result = self.run_wrapper(
            ["connect", "127.0.0.1:5555"], ADB_AGENT_MONITOR_FORCE="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.adb_calls(), [])
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_symlinked_wrapper_finds_send_py(self):
        link_dir = os.path.join(self.td, "bin")
        os.makedirs(link_dir)
        link = os.path.join(link_dir, "adbwrap")
        os.symlink(WRAPPER, link)
        result = self.run_wrapper(["shell", "echo", "hi"], wrapper=link)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.wait_for(
            lambda: "command_end" in self.server.types()))

    def test_missing_send_py_warns_but_preserves_rc_and_output(self):
        alone = os.path.join(self.td, "alone")
        os.makedirs(alone)
        wrapper = os.path.join(alone, "adb-agent-monitor.sh")
        shutil.copy(WRAPPER, wrapper)
        os.chmod(wrapper, 0o755)
        result = self.run_wrapper(["shell", "echo"], wrapper=wrapper,
                                  FAKE_ADB_RC="7")
        self.assertEqual(result.returncode, 7)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertIn(b"fake stderr", result.stderr)
        self.assertIn(b"NOT monitored", result.stderr)
        # ...and a local block still blocks a reconnect without send.py.
        self.set_blocked()
        result = self.run_wrapper(["connect", "127.0.0.1:5555"],
                                  wrapper=wrapper,
                                  ADB_AGENT_MONITOR_FORCE="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(self.adb_calls()), 1)  # only the shell call

    def test_config_file_precedence_and_no_execution(self):
        pwn = os.path.join(self.td, "pwned")
        spaced_dir = os.path.join(self.td, "dir with spaces")
        os.makedirs(spaced_dir)
        spaced_adb = os.path.join(spaced_dir, "fake adb")
        shutil.copy(self.fake_adb, spaced_adb)
        os.chmod(spaced_adb, 0o755)
        config = os.path.join(self.state, "config.env")
        with open(config, "w") as f:
            f.write("ADB_AGENT_MONITOR_ADB=%s\n" % spaced_adb)
            f.write("ADB_AGENT_MONITOR_AGENT_NAME=$(touch %s)\n" % pwn)
            f.write("ADB_AGENT_MONITOR_FORCE=1\n")  # must be ignored
        os.chmod(config, 0o644)
        # Config supplies the adb path (spaces, unquoted); name is inert.
        env = self.env(FAKE_ADB_CALLS=self.calls, FAKE_ADB_READY=self.ready)
        result = subprocess.run([WRAPPER, "shell", "echo"], env=env,
                                timeout=30, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertFalse(os.path.exists(pwn))
        self.assertEqual(stat.S_IMODE(os.stat(config).st_mode), 0o600)
        # Environment wins over config for the adb path.
        other_calls = os.path.join(self.td, "other-calls")
        result = self.run_wrapper(["shell", "echo"],
                                  FAKE_ADB_CALLS=other_calls)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.exists(other_calls))
        # FORCE in config.env does not lift the block.
        self.set_blocked()
        env = self.env(FAKE_ADB_CALLS=self.calls, FAKE_ADB_READY=self.ready)
        result = subprocess.run([WRAPPER, "connect", "127.0.0.1:5555"],
                                env=env, timeout=30,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 1)

    def test_streaming_separate_stdout_stderr(self):
        env = self.env(ADB_AGENT_MONITOR_ADB=self.fake_adb,
                       FAKE_ADB_CALLS=self.calls, FAKE_ADB_READY=self.ready)
        proc = subprocess.Popen([WRAPPER, "stream"], env=env,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        try:
            first = proc.stdout.readline()
            self.assertEqual(first, b"first-line\n")
            self.assertIsNone(proc.poll())  # streamed before exit
            out, err = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
        self.assertEqual(proc.returncode, 3)
        self.assertIn(b"second-line", out)
        self.assertNotIn(b"err-line", out)
        self.assertIn(b"err-line", err)
        self.assertTrue(self.wait_for(
            lambda: "command_end" in self.server.types()))
        end = [e for e in self.server.events
               if e["type"] == "command_end"][0]
        self.assertIn("first-line", end["output"])
        self.assertIn("err-line", end["stderr"])

    def test_binary_output_recorded_by_size_not_text(self):
        result = self.run_wrapper(["binary"])
        self.assertEqual(result.returncode, 5)
        self.assertIn(b"\x00", result.stdout)  # streamed verbatim
        self.assertTrue(self.wait_for(
            lambda: "command_end" in self.server.types()))
        end = [e for e in self.server.events
               if e["type"] == "command_end"][0]
        self.assertTrue(end["stdoutBinary"])
        self.assertTrue(end["stderrBinary"])
        self.assertIn("binary output of", end["output"])
        self.assertIn("sha256=", end["output"])
        self.assertGreater(end["stdoutBytes"], 0)

    def test_ctrl_c_forwards_and_still_emits_end_event(self):
        env = self.env(ADB_AGENT_MONITOR_ADB=self.fake_adb,
                       FAKE_ADB_CALLS=self.calls, FAKE_ADB_READY=self.ready)
        proc = subprocess.Popen([WRAPPER, "sleepy"], env=env,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        try:
            self.assertTrue(self.wait_for(
                lambda: os.path.exists(self.ready), timeout=15))
            started = time.time()
            proc.send_signal(signal.SIGINT)
            out, _err = proc.communicate(timeout=20)
            self.assertLess(time.time() - started, 15)
        finally:
            if proc.poll() is None:
                proc.kill()
        self.assertEqual(proc.returncode, 130)
        self.assertIn(b"ready", out)
        self.assertTrue(self.wait_for(
            lambda: any(e["type"] == "command_end" and e["exit"] == 130
                        for e in self.server.events), timeout=15),
            self.server.events)

    def test_broken_send_py_warns_but_adb_still_runs(self):
        broken_dir = os.path.join(self.td, "broken")
        os.makedirs(broken_dir)
        wrapper = os.path.join(broken_dir, "adb-agent-monitor.sh")
        shutil.copy(WRAPPER, wrapper)
        os.chmod(wrapper, 0o755)
        with open(os.path.join(broken_dir, "send.py"), "w") as f:
            f.write("this is not python (\n")
        result = self.run_wrapper(["shell", "echo"], wrapper=wrapper,
                                  FAKE_ADB_RC="7")
        self.assertEqual(result.returncode, 7)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertIn(b"NOT monitored", result.stderr)
        # A local block still refuses reconnects when send.py is broken.
        self.set_blocked()
        result = self.run_wrapper(["connect", "127.0.0.1:5555"],
                                  wrapper=wrapper,
                                  ADB_AGENT_MONITOR_FORCE="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(self.adb_calls()), 1)

    def test_missing_token_degrades_but_preserves_rc_and_queues(self):
        os.unlink(self.token_path)
        result = self.run_wrapper(["shell", "echo"], FAKE_ADB_RC="7")
        self.assertEqual(result.returncode, 7)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertIn(b"warning", result.stderr)
        self.assertTrue(self.wait_for(lambda: len(self.queued_events()) >= 2))

    def test_run_capture_stdin_and_large_output(self):
        out = os.path.join(self.td, "cap.out")
        err = os.path.join(self.td, "cap.err")
        meta = os.path.join(self.td, "cap.json")
        result = subprocess.run(
            [sys.executable, SEND, "run-capture", "--out", out,
             "--err", err, "--meta", meta, "--", "cat"],
            env=self.env(), input=b"hello stdin\n", timeout=30,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"hello stdin\n")
        # Large output streams in full; capture is capped and marked.
        result = subprocess.run(
            [sys.executable, SEND, "run-capture", "--out", out,
             "--err", err, "--meta", meta, "--max-capture", "4096", "--",
             sys.executable, "-c",
             "import sys; sys.stdout.write('A'*200000 + 'TAIL')"],
            env=self.env(), timeout=30,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout), 200004)
        with open(meta) as f:
            info = json.load(f)
        self.assertEqual(info["stdoutBytes"], 200004)
        self.assertTrue(info["stdoutCaptureTruncated"])
        self.assertLess(os.path.getsize(out), 8192)
        with open(out, "rb") as f:
            captured = f.read()
        self.assertIn(b"capture truncated", captured)
        self.assertTrue(captured.endswith(b"TAIL"))

    def test_state_permissions_tightened(self):
        os.chmod(self.state, 0o755)
        os.chmod(self.token_path, 0o644)
        result = self.run_wrapper(["shell", "echo"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(self.state).st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.token_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.spool()).st_mode), 0o700)


class ProtocolAndHardeningTests(ClientTestCase):
    def test_environment_proxy_is_never_used(self):
        # A proxy in the environment must not see the bearer token or
        # reroute loopback traffic: delivery goes direct.
        for key in ("http_proxy", "https_proxy", "all_proxy",
                    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            os.environ[key] = "http://127.0.0.1:9"
            self.addCleanup(os.environ.pop, key, None)
        send = self.load()
        result = send.post_detailed(b'{"type":"command_end"}')
        self.assertEqual(result.status, 200)
        self.assertEqual(self.server.types(), ["command_end"])

    def test_bare_200_never_clears_blocked(self):
        send = self.load()
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        # Old-style server: bare 200 "ok" everywhere, no verdict body.
        self.server.explicit = False
        self.server.blocked = False
        self.assertIsNone(send.poll_blocked())
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        # allow_connect with a bare 200 is not a confirmation either.
        self.assertEqual(send.gate(True, ["connect", "127.0.0.1:5555"]), 11)
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        # Explicit verdicts clear it.
        self.server.explicit = True
        self.assertEqual(send.gate(True, ["connect", "127.0.0.1:5555"]), 0)
        self.assertFalse(os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_stale_allow_connect_rejected_keeps_block(self):
        send = self.load()
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        self.server.blocked = True
        self.server.allow_verdict = "rejected_stale"
        self.assertEqual(send.gate(True, ["connect", "127.0.0.1:5555"]), 10)
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(self.server.blocked)

    def test_identity_accepted_while_blocked_without_clearing(self):
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent"))
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        with open(os.path.join(self.spool(), ".connected"), "w") as f:
            f.write("127.0.0.1:5555\n")
        self.server.blocked = True
        self.assertEqual(send.send_identity(), "accepted")
        self.assertTrue(os.path.exists(
            os.path.join(self.spool(), ".identity-marker")))
        self.assertTrue(os.path.exists(os.path.join(self.spool(), ".blocked")))
        self.assertTrue(
            os.path.exists(os.path.join(self.spool(), ".connected")))
        self.assertTrue(self.server.blocked)

    def test_identity_bare_423_unconfirmed_no_blocked_no_marker(self):
        other = FakeServer()
        self.addCleanup(other.stop)
        send = load_send(self.env(
            ADB_AGENT_MONITOR_AGENT_NAME="Agent",
            ADB_AGENT_MONITOR_EVENT_URLS="%s,%s" % (self.server.url,
                                                    other.url)))
        send.ensure_state()
        # Bare 423 claim on the first route: identity is delivered
        # by the genuine endpoint, no .blocked is recorded.
        self.server.event_reply = (423, b"Locked")
        self.assertEqual(send.send_identity(), "accepted")
        self.assertEqual(other.types(), ["identity"])
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))
        # Alone, the claim is unconfirmed: no marker, no .blocked.
        send.reset_identity_marker()
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent"))
        self.assertEqual(send.send_identity(), "unconfirmed")
        self.assertFalse(os.path.exists(
            os.path.join(self.spool(), ".identity-marker")))
        self.assertFalse(
            os.path.exists(os.path.join(self.spool(), ".blocked")))

    def test_verify_connected_device_offline_and_inconclusive(self):
        fake_adb = os.path.join(self.td, "fake-adb")
        with open(fake_adb, "w") as f:
            f.write(FAKE_ADB)
        os.chmod(fake_adb, 0o755)
        calls = os.path.join(self.td, "calls.log")
        send = load_send(self.env(
            ADB_AGENT_MONITOR_ADB=fake_adb, FAKE_ADB_CALLS=calls,
            FAKE_ADB_READY=os.path.join(self.td, "ready")))
        send.ensure_state()
        connected = os.path.join(self.spool(), ".connected")
        # Absent flag is recreated for a verified device target.
        self.assertTrue(send.verify_connected("127.0.0.1:5555"))
        with open(connected) as f:
            self.assertEqual(f.read().splitlines()[0], "127.0.0.1:5555")
        # Definitive non-device removes it.
        os.environ["FAKE_ADB_STATE"] = "offline"
        self.addCleanup(os.environ.pop, "FAKE_ADB_STATE", None)
        # max_age=0 bypasses the verification cache (tested below).
        self.assertFalse(
            send.verify_connected("127.0.0.1:5555", max_age=0))
        self.assertFalse(os.path.exists(connected))
        # Inconclusive (adb missing) creates nothing and keeps an
        # existing flag.
        send.write_connected("127.0.0.1:5555")
        send.ADB_BIN = os.path.join(self.td, "no-such-adb")
        self.assertFalse(
            send.verify_connected("127.0.0.1:5555", max_age=0))
        self.assertTrue(os.path.exists(connected))
        os.unlink(connected)
        self.assertFalse(
            send.verify_connected("127.0.0.1:5555", max_age=0))
        self.assertFalse(os.path.exists(connected))

    def test_identity_ignored_opt_out_not_marked_delivered(self):
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent"))
        self.server.identity_verdict = "ignored_opt_out"
        self.assertEqual(send.send_identity(), "ignored_opt_out")
        marker = os.path.join(self.spool(), ".identity-marker")
        self.assertFalse(os.path.exists(marker))
        # User enables the opt-in: the very next send is accepted and
        # only then is the delivered marker written.
        self.server.identity_verdict = "accepted"
        self.assertEqual(send.send_identity(), "accepted")
        self.assertTrue(os.path.exists(marker))
        self.assertEqual(send.send_identity(), "already_current")
        # An in-app reset signalled on any response drops the marker.
        self.server.identity_reset = True
        self.assertFalse(send.poll_blocked())
        self.assertFalse(os.path.exists(marker))

    def test_spool_quota_moves_oldest_to_dead_letter(self):
        send = self.load()
        send.SPOOL_MAX_FILES = 3
        for i in range(5):
            send.enqueue_bytes(
                json.dumps({"type": "command_end", "output": str(i)}).encode(),
                spawn_flush=False)
        self.assertEqual(send.queued(), 3)
        outputs = [e["output"] for e in self.queued_events()]
        self.assertEqual(outputs, ["2", "3", "4"])  # newest stay queued
        dead = [n for n in os.listdir(os.path.join(self.spool(), "dead-letter"))
                if n.endswith(".json") and not n.endswith(".reason.json")]
        self.assertEqual(len(dead), 2)

    def test_fifo_and_symlink_spool_entries_quarantined_not_opened(self):
        send = self.load()
        send.ensure_state()
        target = os.path.join(self.td, "target.txt")
        with open(target, "w") as f:
            f.write("untouched")
        os.chmod(target, 0o644)
        os.mkfifo(os.path.join(self.spool(), "000-fifo.json"))
        os.symlink(target, os.path.join(self.spool(), "001-link.json"))
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])
        with open(target) as f:
            self.assertEqual(f.read(), "untouched")
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)
        self.assertEqual(send.queued(), 0)

    def test_state_dir_symlink_refused(self):
        elsewhere = os.path.join(self.td, "elsewhere")
        os.makedirs(elsewhere)
        link = os.path.join(self.td, "state-link")
        os.symlink(elsewhere, link)
        send = load_send(self.env(ADB_AGENT_MONITOR_HOME=link))
        with self.assertRaises(send.MonitorError):
            send.ensure_state()

    def test_repeated_server_500_quarantines_and_queue_moves_on(self):
        send = self.load()
        send.MAX_SERVER_ERROR_ATTEMPTS = 3
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.server.event_status = 500
        for _ in range(3):
            send.flush_once()
        self.assertEqual(send.queued(), 0)
        dead = [n for n in os.listdir(os.path.join(self.spool(), "dead-letter"))
                if n.endswith(".json") and not n.endswith(".reason.json")]
        self.assertEqual(len(dead), 1)
        self.server.event_status = None
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])

    def test_stale_connected_flag_expires(self):
        send = self.load()
        send.ensure_state()
        path = os.path.join(self.spool(), ".connected")
        with open(path, "w") as f:
            f.write("127.0.0.1:5555\n%d\n"
                    % (int(time.time()) - send.CONNECTED_TTL_SECONDS - 60))
        self.assertFalse(send.connected_fresh())
        self.assertFalse(os.path.exists(path))
        with open(path, "w") as f:
            f.write("127.0.0.1:5555\n%d\n" % int(time.time()))
        self.assertTrue(send.connected_fresh())

    def test_run_capture_grandchild_holding_pipes_does_not_hang(self):
        out = os.path.join(self.td, "cap.out")
        err = os.path.join(self.td, "cap.err")
        meta = os.path.join(self.td, "cap.json")
        code = ("import subprocess,sys;"
                "subprocess.Popen([sys.executable,'-c',"
                "'import time;time.sleep(30)']);"
                "print('done', flush=True)")
        started = time.time()
        result = subprocess.run(
            [sys.executable, SEND, "run-capture", "--out", out,
             "--err", err, "--meta", meta, "--",
             sys.executable, "-c", code],
            env=self.env(), timeout=20,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertLess(time.time() - started, 10)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"done", result.stdout)


class HardeningRound2Tests(ClientTestCase):
    """Regression tests: delivery verdicts, fail-closed gate,
    IPv6/bogus targets, non-UTF-8 argv, total HTTP/DNS deadlines,
    orphan captures, lock errors, spool races/sidecars, verify
    latency, config NUL, identity parsers, log bidi."""

    def fake_adb_path(self):
        path = os.path.join(self.td, "fake-adb")
        with open(path, "w") as f:
            f.write(FAKE_ADB)
        os.chmod(path, 0o755)
        return path

    def run_wrapper(self, argv, timeout=30, **env_extra):
        env = self.env(
            ADB_AGENT_MONITOR_ADB=self.fake_adb_path(),
            FAKE_ADB_CALLS=os.path.join(self.td, "calls.log"),
            FAKE_ADB_READY=os.path.join(self.td, "ready"))
        env.update(env_extra)
        return subprocess.run([WRAPPER] + argv, env=env,
                              timeout=timeout,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)

    def adb_calls(self):
        try:
            with open(os.path.join(self.td, "calls.log")) as f:
                return f.read().splitlines()
        except OSError:
            return []

    # -- CI / delivery verdicts -------------------------------------
    def test_unittest_main_runs_after_all_test_classes(self):
        with open(os.path.abspath(__file__)) as f:
            text = f.read()
        main_at = text.rindex("unittest.main")
        for cls in ("class ProtocolAndHardeningTests",
                    "class HardeningRound2Tests"):
            self.assertLess(text.index(cls), main_at, cls)

    def test_bare_or_wrong_verdict_200_is_not_delivery(self):
        send = self.load()
        bodies = [
            b"ok",                                            # bare 200
            b"<html>captive portal</html>",
            json.dumps({"ok": True, "blocked": False}).encode(),
            json.dumps({"ok": False, "blocked": False,
                        "status": "accepted"}).encode(),
            json.dumps({"ok": True, "blocked": False,
                        "status": "rejected"}).encode(),
            json.dumps({"ok": True, "blocked": "false",
                        "status": "accepted"}).encode(),
            json.dumps({"ok": True, "blocked": False,
                        "status": "accepted",
                        "duplicate": "no"}).encode(),
        ]
        for body in bodies:
            self.server.event_reply = (200, body)
            with self.assertRaises(send.InvalidResponseError,
                                   msg=body):
                send.post_detailed(b'{"type":"command_end"}')
        # And a queued event stays queued through a flush.
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        self.assertFalse(send.flush_once())
        self.assertEqual(send.queued(), 1)
        # A valid verdict on a second endpoint does deliver.
        other = FakeServer()
        self.addCleanup(other.stop)
        self.server.event_reply = (200, b"ok")
        result = send.post_detailed(
            b'{"type":"command_end"}',
            urls=[self.server.url, other.url])
        self.assertEqual(result.endpoint, other.url)
        self.server.event_reply = None
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)

    def test_bare_error_page_neither_quarantines_nor_counts_5xx(self):
        send = self.load()
        send.MAX_SERVER_ERROR_ATTEMPTS = 1
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        for code in (400, 500):
            self.server.event_reply = (code, b"<html>proxy error</html>")
            self.assertFalse(send.flush_once())
            self.assertEqual(send.queued(), 1, code)
        self.server.event_reply = None
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)

    def test_identity_wrong_verdict_unconfirmed_not_marked(self):
        send = load_send(self.env(ADB_AGENT_MONITOR_AGENT_NAME="Agent"))
        self.server.event_reply = (200, b"ok")
        self.assertEqual(send.send_identity(), "unconfirmed")
        self.assertFalse(os.path.exists(
            os.path.join(self.spool(), ".identity-marker")))
        self.server.event_reply = (422, json.dumps({
            "ok": False, "blocked": False, "identityReset": False,
            "identity": "rejected_invalid",
            "status": "rejected_invalid"}).encode())
        self.assertEqual(send.send_identity(), "rejected_invalid")
        self.assertFalse(os.path.exists(
            os.path.join(self.spool(), ".identity-marker")))

    # -- Gate fail-closed / bogus targets ---------------------------
    def test_gate_fail_closed_without_blocked_flag_or_confirmation(self):
        # Server unreachable, no local .blocked: still refuse.
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS="http://127.0.0.1:9/event"))
        send.ensure_state()
        self.assertFalse(os.path.exists(
            os.path.join(self.spool(), ".blocked")))
        self.assertEqual(send.gate(False, ["connect", "127.0.0.1:5555"]),
                         11)
        # Explicit not-blocked confirmation proceeds.
        send = self.load()
        self.assertEqual(send.gate(False, ["connect", "127.0.0.1:5555"]),
                         0)
        # Wrapper level: adb never runs when unconfirmed.
        result = self.run_wrapper(
            ["connect", "127.0.0.1:5555"],
            ADB_AGENT_MONITOR_EVENT_URLS="http://127.0.0.1:9/event")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"failing closed", result.stderr)
        self.assertEqual(self.adb_calls(), [])

    def test_bogus_reconnect_target_refused_before_allow_connect(self):
        send = self.load()
        send.ensure_state()
        send.write_flag(os.path.join(self.spool(), ".blocked"), "1\n")
        self.server.blocked = True
        bogus = [
            ["connect", "bogus!!!"],
            ["connect", "host:99999"],
            ["connect", "host:abc"],
            ["connect", "[::1"],
            ["connect", "999.1.1.1:5555"],
            ["pair", "127.0.0.1"],          # pairing needs a port
            ["tcpip", "99999"],
            ["tcpip", "abc"],
            ["reconnect", "127.0.0.1:5555"],  # not adb syntax
            ["-s", "x", "connect", "a b"],
        ]
        for argv in bogus:
            self.assertEqual(send.gate(True, argv), 11, argv)
            self.assertEqual(send.gate(False, argv), 11, argv)
        # allow_connect was never sent; the block is untouched.
        self.assertNotIn("allow_connect", self.server.types())
        self.assertTrue(os.path.exists(
            os.path.join(self.spool(), ".blocked")))
        self.assertTrue(self.server.blocked)
        # Wrapper level too.
        result = self.run_wrapper(["connect", "bogus!!!"],
                                  ADB_AGENT_MONITOR_FORCE="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.adb_calls(), [])

    def test_ipv6_target_end_to_end(self):
        send = self.load()
        for target in ("[::1]:5555", "[::1]", "[fe80:" + ":1%eth0]:5555",
                       "127.0.0.1:5555", "phone.local:5555",
                       "emulator-5554",
                       "adb-abc._adb-tls-connect._tcp"):
            self.assertTrue(send.valid_adb_target(target), target)
        for target in ("::1", ":" + ":1:5555", "[::1]:0", "[::1]:99999",
                       "[127.0.0.1]:5555", "-s", "a b", "host:",
                       "host:5555:1", "[::1]x"):
            self.assertFalse(send.valid_adb_target(target), target)
        self.assertEqual(send.normalize_connect_target("[::1]"),
                         "[::1]:5555")
        self.assertEqual(send.normalize_connect_target("::1"),
                         "[::1]:5555")
        self.assertEqual(send.normalize_connect_target("phone.local"),
                         "phone.local:5555")
        self.assertIsNone(send.normalize_connect_target("bogus!!!"))
        with self.assertRaises(send.MonitorError):
            send.write_connected("bogus!!!")
        send.write_connected("[::1]:5555")
        self.assertEqual(send.read_connected_target(), "[::1]:5555")
        # Wrapper connect to [::1]:5555 stores the IPv6 target.
        result = self.run_wrapper(["connect", "[::1]:5555"])
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.spool(), ".connected")) as f:
            self.assertEqual(f.read().splitlines()[0], "[::1]:5555")
        # And an ordinary -s [::1]:5555 command recreates it.
        os.unlink(os.path.join(self.spool(), ".connected"))
        result = self.run_wrapper(["-s", "[::1]:5555", "shell", "echo"])
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.spool(), ".connected")) as f:
            self.assertEqual(f.read().splitlines()[0], "[::1]:5555")
        # reconnect offline never stores "offline" as a target.
        result = self.run_wrapper(["reconnect", "offline"])
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.spool(), ".connected")) as f:
            self.assertEqual(f.read().splitlines()[0], "[::1]:5555")

    # -- Non-UTF-8 argv / log bidi ----------------------------------
    def test_non_utf8_argv_is_monitored_with_exact_bytes(self):
        send = self.load()
        argv = ["shell", "echo\udcff\udcfe", "plain"]
        event = send.build_event("command_end", 0, "cid", argv,
                                 "", "", "")
        self.assertTrue(event["argvNonUtf8"])
        self.assertEqual(event["argv"][1], "echo\ufffd\ufffd")
        import base64 as b64mod
        self.assertEqual(b64mod.b64decode(event["argvBytesB64"][1]),
                         b"echo\xff\xfe")
        _event, encoded = send.truncate_event(event)
        json.loads(encoded.decode("utf-8"))  # queueable JSON
        send.enqueue_bytes(encoded, spawn_flush=False)
        self.assertTrue(send.flush_once())
        self.assertEqual(self.server.types(), ["command_end"])
        # Wrapper level with real non-UTF-8 bytes in argv.
        env = self.env(
            ADB_AGENT_MONITOR_ADB=self.fake_adb_path(),
            FAKE_ADB_CALLS=os.path.join(self.td, "calls.log"),
            FAKE_ADB_READY=os.path.join(self.td, "ready"))
        result = subprocess.run(
            [os.fsencode(WRAPPER), b"shell", b"echo\xff"],
            env=env, timeout=30, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.wait_for(
            lambda: len(self.server.events) >= 3))
        end = [e for e in self.server.events
               if e["type"] == "command_end"][-1]
        self.assertTrue(end["argvNonUtf8"])

    def test_log_bidi_controls_are_escaped(self):
        send = self.load()
        bidi = "safe\u202eevil\u2066x\u200f\u2028next\x85end"
        line = send._sanitize_log_line(bidi)
        for raw in ("\u202e", "\u2066", "\u200f", "\u2028", "\x85"):
            self.assertNotIn(raw, line)
        self.assertIn("\\u202e", line)
        log_path = os.path.join(self.td, "ADB.log")
        os.environ["ADB_AGENT_MONITOR_LOG"] = log_path
        self.addCleanup(os.environ.pop, "ADB_AGENT_MONITOR_LOG", None)
        out_path = os.path.join(self.td, "cap.out")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(bidi + "\n")
        send.log_event("end", "command_end", 0, "cid",
                       ["shell", bidi], out_path, "", "")
        with open(log_path, "rb") as f:
            raw = f.read()
        self.assertNotIn("\u202e".encode("utf-8"), raw)
        self.assertNotIn("\u2066".encode("utf-8"), raw)
        self.assertIn(b"\\u202e", raw)
        header = [l for l in raw.decode("utf-8").splitlines()
                  if l.startswith("ADBLOG1 ")][0]
        parsed = json.loads(header[len("ADBLOG1 "):])
        self.assertEqual(parsed["argv"][1], bidi)  # exact in JSON

    # -- Total HTTP/DNS deadlines / flush deadline ------------------
    def test_slow_drip_response_hits_total_deadline(self):
        import socket as socket_mod
        listener = socket_mod.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def drip():
            try:
                conn, _ = listener.accept()
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\n"
                             b"Content-Type: application/json\r\n"
                             b"Content-Length: 100\r\n\r\n{")
                for _ in range(50):
                    time.sleep(0.2)
                    conn.sendall(b"x")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
                listener.close()

        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        send = load_send(self.env(
            ADB_AGENT_MONITOR_EVENT_URLS=
            "http://127.0.0.1:%d/event" % port,
            ADB_AGENT_MONITOR_TIMEOUT="0.5"))
        started = time.time()
        with self.assertRaises(TimeoutError):
            send.post_detailed(b'{"type":"command_end"}')
        self.assertLess(time.time() - started, 2.5)

    def test_dns_lookup_hits_total_deadline(self):
        send = self.load()
        real_getaddrinfo = send.socket.getaddrinfo

        def slow_getaddrinfo(*args, **kwargs):
            time.sleep(2)
            return real_getaddrinfo("127.0.0.1", 5556,
                                    type=send.socket.SOCK_STREAM)

        send.socket.getaddrinfo = slow_getaddrinfo
        try:
            started = time.time()
            with self.assertRaises(TimeoutError):
                send._resolve_host("phone.invalid", 5556,
                                   time.monotonic() + 0.3)
            self.assertLess(time.time() - started, 1.5)
        finally:
            send.socket.getaddrinfo = real_getaddrinfo

    def test_flush_pass_is_deadline_bounded(self):
        send = self.load()
        send.FLUSH_DEADLINE_SECONDS = 0.6
        for i in range(4):
            send.enqueue_bytes(
                json.dumps({"type": "command_end",
                            "output": str(i)}).encode(),
                spawn_flush=False)
        self.server.event_delay = 0.4
        started = time.time()
        self.assertFalse(send.flush_once())
        self.assertLess(time.time() - started, 3)
        self.assertGreater(send.queued(), 0)   # remainder stays
        self.assertLess(send.queued(), 4)      # but progress made
        self.server.event_delay = 0
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)

    # -- Orphan captures --------------------------------------------
    def make_capture(self, name, owner=None, age=0, size=10):
        path = os.path.join(self.spool(), name)
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "stdout"), "wb") as f:
            f.write(b"x" * size)
        if owner is not None:
            with open(os.path.join(path, ".owner"), "w") as f:
                f.write(owner)
        if age:
            old = time.time() - age
            os.utime(path, (old, old))
        return path

    def test_orphan_captures_quota_and_active_preserved(self):
        send = self.load()
        send.ensure_state()
        dead = self.make_capture(".capture.dead", owner="999999 1 1\n")
        ownerless_old = self.make_capture(
            ".capture.old", age=send.CAPTURE_ORPHAN_GRACE_SECONDS + 60)
        active = self.make_capture(
            ".capture.active",
            owner="%d %s %d\n" % (os.getpid(),
                                  send._proc_starttime(os.getpid()),
                                  int(time.time())))
        elsewhere = os.path.join(self.td, "elsewhere")
        os.makedirs(elsewhere)
        with open(os.path.join(elsewhere, "keep"), "w") as f:
            f.write("keep")
        link = os.path.join(self.spool(), ".capture.link")
        os.symlink(elsewhere, link)
        old = time.time() - send.CAPTURE_ORPHAN_GRACE_SECONDS - 60
        os.utime(link, (old, old), follow_symlinks=False)
        send.cleanup_captures()
        self.assertFalse(os.path.exists(dead))
        self.assertFalse(os.path.exists(ownerless_old))
        self.assertTrue(os.path.isdir(active))
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "keep")))
        # Quota: oldest non-active dirs go first, active stays.
        send.CAPTURE_MAX_DIRS = 2
        extra = [self.make_capture(".capture.q%d" % i,
                                   owner="999999 1 1\n")
                 for i in range(3)]
        # Dead-owner dirs are orphans regardless; use ownerless
        # fresh dirs to exercise the quota path itself.
        fresh = [self.make_capture(".capture.f%d" % i) for i in range(3)]
        send.cleanup_captures()
        remaining = [n for n in os.listdir(self.spool())
                     if n.startswith(".capture.")]
        self.assertLessEqual(len(remaining), 3)  # quota 2 + active
        self.assertTrue(os.path.isdir(active))
        for path in extra:
            self.assertFalse(os.path.exists(path))

    def test_wrapper_leaves_no_capture_dir(self):
        result = self.run_wrapper(["shell", "echo", "hi"])
        self.assertEqual(result.returncode, 0, result.stderr)
        leftovers = [n for n in os.listdir(self.spool())
                     if n.startswith(".capture.")]
        self.assertEqual(leftovers, [])

    # -- Locks -------------------------------------------------------
    def test_lock_symlink_fifo_clear_error_not_silent(self):
        send = self.load()
        send.ensure_state()
        target = os.path.join(self.td, "lock-target")
        with open(target, "w") as f:
            f.write("x")
        os.symlink(target, os.path.join(self.spool(), ".flush.lock"))
        with self.assertRaises(send.MonitorError) as ctx:
            send.flush_once()
        self.assertIn("symlink", str(ctx.exception))
        self.assertTrue(any("symlink" in p for p in send.check()))
        os.unlink(os.path.join(self.spool(), ".flush.lock"))
        os.mkfifo(os.path.join(self.spool(), ".daemon.lock"))
        with self.assertRaises(send.MonitorError) as ctx:
            send.daemon()
        self.assertIn("FIFO", str(ctx.exception))
        self.assertFalse(send.ensure_daemon())
        os.mkfifo(os.path.join(self.spool(), ".spool.lock"))
        started = time.time()
        with self.assertRaises(send.MonitorError) as ctx:
            send.enqueue_bytes(
                json.dumps({"type": "command_end"}).encode(),
                spawn_flush=False)
        self.assertIn("FIFO", str(ctx.exception))
        self.assertLess(time.time() - started, 5)  # never blocks

    def test_blocking_lock_timeout_is_clear_and_bounded(self):
        send = self.load()
        send.ensure_state()
        send.LOCK_TIMEOUT_SECONDS = 0.3
        lock_path = os.path.join(self.spool(), ".spool.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            started = time.time()
            with self.assertRaises(send.MonitorError) as ctx:
                send.enqueue_bytes(
                    json.dumps({"type": "command_end"}).encode(),
                    spawn_flush=False)
            self.assertIn("timed out", str(ctx.exception))
            self.assertLess(time.time() - started, 5)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # -- Spool races / sidecars -------------------------------------
    def test_orphan_reason_sidecar_and_directory_entry(self):
        send = self.load()
        send.ensure_state()
        dead_dir = os.path.join(self.spool(), "dead-letter")
        orphan = os.path.join(dead_dir, "gone.json.reason.json")
        with open(orphan, "w") as f:
            f.write("{}")
        # A non-empty directory named *.json must not hang or loop
        # flush/quota, and must not block the rest of the queue.
        poison = os.path.join(self.spool(), "000-poison.json")
        os.makedirs(poison)
        with open(os.path.join(poison, "inner"), "w") as f:
            f.write("x")
        send.enqueue_bytes(json.dumps({"type": "command_end"}).encode(),
                           spawn_flush=False)
        send.flush_once()
        self.assertEqual(self.server.types(), ["command_end"])
        self.assertTrue(os.path.isdir(poison))  # refused, not deleted
        self.assertFalse(os.path.exists(orphan))

    def test_attempts_sidecar_obstruction_quarantines_poison(self):
        send = self.load()
        path = send.enqueue_bytes(
            json.dumps({"type": "command_end"}).encode(),
            spawn_flush=False)
        sidecar = path + ".attempts"
        os.makedirs(sidecar)
        with open(os.path.join(sidecar, "inner"), "w") as f:
            f.write("x")
        self.server.event_status = 500
        send.flush_once()
        self.assertEqual(send.queued(), 0)  # quarantined, not looping
        dead = [n for n in os.listdir(
            os.path.join(self.spool(), "dead-letter"))
            if n.endswith(".json") and not n.endswith(".reason.json")]
        self.assertEqual(len(dead), 1)

    def test_cleanup_and_enqueue_quota_do_not_race_flush(self):
        send = self.load()
        send.ensure_state()
        send.SPOOL_MAX_FILES = 1
        first = send.enqueue_bytes(
            json.dumps({"type": "command_end", "output": "1"}).encode(),
            spawn_flush=False)
        # Hold the flush lock as a delivering flush would.
        lock_path = os.path.join(self.spool(), ".flush.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Cleanup skips instead of racing the flush.
            self.assertEqual(send.cleanup_spool(), (0, 0))
            # Enqueue writes without quota-quarantining the event
            # the flush may be delivering right now.
            send.enqueue_bytes(
                json.dumps({"type": "command_end",
                            "output": "2"}).encode(),
                spawn_flush=False)
            self.assertTrue(os.path.exists(first))
            self.assertEqual(send.queued(), 2)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        # Once the flush lock is free, quota is enforced again.
        send.cleanup_spool()
        self.assertEqual(send.queued(), 1)

    # -- Verify latency ---------------------------------------------
    def test_verify_cache_and_single_timeout(self):
        calls = os.path.join(self.td, "calls.log")
        send = load_send(self.env(
            ADB_AGENT_MONITOR_ADB=self.fake_adb_path(),
            FAKE_ADB_CALLS=calls,
            FAKE_ADB_READY=os.path.join(self.td, "ready")))
        send.ensure_state()
        self.assertTrue(send.verify_connected("127.0.0.1:5555"))
        with open(calls) as f:
            first_calls = f.read().splitlines()
        self.assertEqual(len(first_calls), 1)  # one get-state
        # Cache hit: no adb round-trip at all.
        self.assertTrue(send.verify_connected("127.0.0.1:5555"))
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(), first_calls)
        # A slow adb: one bounded timeout, no stacked devices call.
        slow_adb = os.path.join(self.td, "slow-adb")
        with open(slow_adb, "w") as f:
            f.write("#!/bin/bash\n"
                    "printf '%s\\n' \"$*\" >> \"$FAKE_ADB_CALLS\"\n"
                    "sleep 5\n")
        os.chmod(slow_adb, 0o755)
        send.ADB_BIN = slow_adb
        send.VERIFY_ADB_TIMEOUT_SECONDS = 0.3
        os.unlink(calls)
        started = time.time()
        self.assertFalse(
            send.verify_connected("127.0.0.1:5555", max_age=0))
        self.assertLess(time.time() - started, 2)
        with open(calls) as f:
            slow_calls = f.read().splitlines()
        self.assertEqual(len(slow_calls), 1)
        self.assertIn("get-state", slow_calls[0])

    # -- Config NUL ---------------------------------------------------
    def test_config_nul_rejected_and_cannot_smuggle_keys(self):
        send = self.load()
        values, warnings = send.parse_config_text(
            "ADB_AGENT_MONITOR_AGENT_NAME=x\x00"
            "ADB_AGENT_MONITOR_ADB\x00/evil\x00\n"
            "ADB_AGENT_MONITOR_AGENT_IP=100.64.0.2\n")
        self.assertNotIn("ADB_AGENT_MONITOR_AGENT_NAME", values)
        self.assertNotIn("ADB_AGENT_MONITOR_ADB", values)
        self.assertEqual(values["ADB_AGENT_MONITOR_AGENT_IP"],
                         "100.64.0.2")
        self.assertTrue(any("NUL" in w for w in warnings))
        # Wrapper level: the smuggled adb path must not win over
        # the legitimate config line that follows it.
        evil = os.path.join(self.td, "evil-adb")
        marker = os.path.join(self.td, "evil-ran")
        with open(evil, "w") as f:
            f.write("#!/bin/bash\ntouch %s\n" % marker)
        os.chmod(evil, 0o755)
        config = os.path.join(self.state, "config.env")
        with open(config, "wb") as f:
            f.write(b"ADB_AGENT_MONITOR_AGENT_NAME=x\x00"
                    b"ADB_AGENT_MONITOR_ADB\x00" + evil.encode()
                    + b"\x00\n")
            f.write(("ADB_AGENT_MONITOR_ADB=%s\n"
                     % self.fake_adb_path()).encode())
        env = self.env(
            FAKE_ADB_CALLS=os.path.join(self.td, "calls.log"),
            FAKE_ADB_READY=os.path.join(self.td, "ready"))
        result = subprocess.run([WRAPPER, "shell", "echo"], env=env,
                                timeout=30, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"fake stdout", result.stdout)
        self.assertFalse(os.path.exists(marker))

    # -- Identity parsers ---------------------------------------------
    def test_identity_parsers_reject_structural_fakes(self):
        send = self.load()
        good_png = png_bytes()
        bad_crc = bytearray(good_png)
        bad_crc[-1] ^= 0xFF
        ihdr_only = good_png[:33]
        # APNG (acTL) is not a still logo.
        def chunk(tag, data):
            return (struct.pack(">I", len(data)) + tag + data
                    + struct.pack(">I",
                                  zlib.crc32(tag + data) & 0xFFFFFFFF))
        apng = (good_png[:33] + chunk(b"acTL", struct.pack(">II", 2, 0))
                + good_png[33:])
        jpeg_header_only = jpeg_bytes().split(b"\xff\xda")[0] + b"\xff\xd9"
        jpeg_no_eoi = jpeg_bytes()[:-2]
        gif_no_trailer = gif_bytes()[:-1]
        gif_wide_image = bytearray(gif_bytes())
        # Image descriptor width (offset: header13 + GCE8 + marker1
        # + left/top4) -> claim 100px inside a 2px canvas.
        struct.pack_into("<H", gif_wide_image, 13 + 8 + 1 + 4, 100)
        invalid = [
            ("logo", bytes(bad_crc)),
            ("logo", ihdr_only),
            ("logo", apng),
            ("logo", good_png + b"trailing"),
            ("logo", jpeg_header_only),
            ("logo", jpeg_no_eoi),
            ("logo", webp_bytes(frames=2)),       # animated logo
            ("idle", gif_no_trailer),
            ("idle", bytes(gif_wide_image)),
            ("idle", gif_bytes() + b"trailing"),
        ]
        for kind, data in invalid:
            with self.assertRaises(ValueError,
                                   msg="%s %r" % (kind, data[:12])):
                send.validate_identity_media(kind, data)
        # WebP frame without an image subchunk / canvas mismatch.
        def wchunk(tag, data):
            return tag + struct.pack("<I", len(data)) + data \
                + (b"\0" if len(data) % 2 else b"")
        vp8x = bytes([0x02, 0, 0, 0]) + (1).to_bytes(3, "little") \
            + (1).to_bytes(3, "little")
        anmf_empty = wchunk(b"ANMF", b"\0" * 16)
        body = wchunk(b"VP8X", vp8x) + wchunk(b"ANIM", b"\0" * 6) \
            + anmf_empty + anmf_empty
        fake_webp = b"RIFF" + struct.pack("<I", 4 + len(body)) \
            + b"WEBP" + body
        with self.assertRaises(ValueError):
            send.validate_identity_media("idle", fake_webp)
        # Bidi/format controls are stripped exactly as the server
        # strips them (identical canonical name on both sides); a
        # name that is only such controls is rejected.
        self.assertEqual(send.validate_agent_name("Agent\u202e"), "Agent")
        self.assertEqual(send.validate_agent_name("Agent\u200b"), "Agent")
        with self.assertRaises(ValueError):
            send.validate_agent_name("\u202e\u200b")


if __name__ == "__main__":
    unittest.main(verbosity=2)
