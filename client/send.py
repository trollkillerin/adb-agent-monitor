#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
"""Send ADB command events to the ADB Agent Monitor app (event port 5556).

Usage:
    send.py enqueue <event.json>   # queue an event, deliver in background
    send.py flush                  # retry the spool, ensure the daemon runs
    send.py daemon                 # internal: spool retry + presence loop
    send.py identity [--force]     # send agent identity now; exit 0 only
                                   # when the server confirms
                                   # {"identity": "accepted"} (or it is
                                   # already current / nothing to send),
                                   # 2 when ignored because the user has
                                   # not opted in, 1 when not confirmed
                                   # (network/malformed/unexpected reply
                                   # or rejected as invalid)
    send.py identity-reset         # forget the local identity marker
    send.py setup [--event-urls U] [--agent-ip IP] [--yes] [--no-test]
                                   # assisted secure configuration
    send.py check                  # validate monitoring prerequisites
    send.py health                 # print ok (wrapper liveness probe)
    send.py gate [--force] -- <adb argv...>   # reconnection gate (wrapper)
    send.py verify-connected [--target T]     # verify ADB device state
    send.py emit ...               # build + queue one event (wrapper)
    send.py run-capture ...        # run adb, stream + capture (wrapper)
    send.py log-event ...          # append a forge-resistant log entry
    send.py config-nul             # NUL-separated config pairs (wrapper)
    send.py cleanup-captures       # remove orphan capture dirs (wrapper)
    send.py valid-target --kind K -- TARGET  # validate reconnect target

Configuration (environment variables, or ~/.adb-agent-monitor/config.env;
environment wins over the file, for both this script and the wrapper,
which reads the file through this same parser -- the file is never
sourced/evaluated by a shell):
    ADB_AGENT_MONITOR_EVENT_URLS  Comma-separated event endpoints, tried in
                                  order, e.g.
                                  "http://127.0.0.1:5556/event,http://100.x.y.z:5556/event"
                                  (replace the placeholder; the bearer
                                  token is sent over cleartext http only
                                  to loopback, CGNAT (100.64.0.0/10) or
                                  ULA (fc00::/7) IP literals -- the
                                  private VPN ranges the app listens
                                  on -- or localhost. Ordinary
                                  LAN/RFC1918/link-local/public http
                                  is refused, use https there and for
                                  any other host; redirects are never
                                  followed)
    ADB_AGENT_MONITOR_AGENT_IP    This machine's private-network IP, sent with
                                  the presence heartbeat so the app can
                                  identify (and disconnect) the agent's
                                  ADB client.
    ADB_AGENT_MONITOR_TOKEN_FILE  File containing the pairing token
                                  (default: ~/.adb-agent-monitor/token)
    ADB_AGENT_MONITOR_HOME        State directory (environment only;
                                  default: ~/.adb-agent-monitor)
    ADB_AGENT_MONITOR_AGENT_NAME  Optional display name sent as identity
    ADB_AGENT_MONITOR_LOGO        Optional local PNG/JPEG/WebP logo (<=256 KiB)
    ADB_AGENT_MONITOR_IDLE        Optional local GIF/animated WebP (<=1 MiB)
    ADB_AGENT_MONITOR_WORKING     Optional local GIF/animated WebP (<=1 MiB)
    ADB_AGENT_MONITOR_ADB         adb binary (used by the wrapper)
    ADB_AGENT_MONITOR_LOG         Optional local log file (used by wrapper;
                                  rotated at 16 MiB, 3 rotations kept)
    ADB_AGENT_MONITOR_TIMEOUT     Per-endpoint total HTTP deadline seconds
                                  (0.1-10; DNS+connect+TLS+send+response)

config.env grammar (identical for wrapper and Python): one KEY=VALUE per
line, allowlisted keys only, optional leading whitespace and optional
"export " prefix, whitespace around "=", blank lines and lines starting
with "#" ignored. Values may be unquoted (literal text, spaces allowed,
a trailing " # comment" is stripped, no shell expansion of any kind),
'single-quoted' (fully literal) or "double-quoted" (escapes \\\\, \\",
\\n, \\r, \\t, \\$). After a quoted value only whitespace and an optional
# comment may follow. Duplicate keys: the last one wins. Invalid or
non-allowlisted lines are ignored with a warning, never executed.
ADB_AGENT_MONITOR_FORCE is deliberately NOT a config key: it is read by
the wrapper from the environment only and must be exactly "1".

Assisted setup (`send.py setup`) writes config.env and the token file
for you: it prompts for the event endpoint(s) and this machine's
private-network IP, reads the app-generated pairing token with hidden
input (never from argv, where it would land in shell history and
process listings, and never through a QR code or short pairing code),
validates every value with the same rules the client enforces at
runtime, preserves other existing config keys, writes both files
atomically with mode 600 in a mode-700 directory, and then verifies
the result with an authenticated GET /blocked -- which sends no
presence and never lifts the reconnection block. There is no
unauthenticated pairing endpoint: the token stays the random 256-bit
value the app generated, copied by the user from Settings. After the
authenticated verification succeeds, setup also offers optional agent
identity (display name and logo path, both skippable with Enter, "-"
clears a previously configured value); entered values are validated
with the runtime rules and stored in config.env mode 600, but nothing
is sent during setup -- identity is only ever sent later, and the app
only accepts it while the user keeps the identity opt-in on.

State, spool and dead-letter directories are mode 700; event, marker,
lock, flag, config and token files are mode 600 (the client tightens
permissions it can and refuses a token/config it cannot secure).

No addresses or secrets are baked into this file. The sender never blocks
the caller beyond queueing (except the explicit reconnection gate, which
must confirm allow_connect with the server before a reconnect proceeds):
events are removed from the spool only after the app answers HTTP 200
with the explicit JSON verdict expected for that event type (a bare
HTTP 200, an HTML/captive-portal page, ok:false or a wrong/missing
status verdict is not delivery and the event stays queued),
the queue is strictly ordered, corrupt/poison events are quarantined to
a dead-letter directory instead of blocking the queue, and undeliverable
events are quarantined after a TTL (dead letters are purged after a
further TTL). The reconnection block ("Disconnect all clients") is a
gate on reconnecting, not a stop on monitoring: authenticated recent
command/presence/identity/heartbeat events are accepted and confirmed
with HTTP 200 and {"blocked": true} while the block stays on, and the
client keeps flushing its spool without clearing .blocked, but
sends no presence or identity and does not probe ADB while blocked
(presence/identity resume only after unblocking, while the stored
ADB target verifies as state "device" via adb get-state/devices). An HTTP 423 (the
GET /blocked answer while blocked, or an older server rejecting an
event) records the block locally only with the authenticated
protocol body the server sends after checking the token
({"ok": false, "blocked": true, ...}); a bare 423 or a bare
{"blocked": true} from a wrong/unauthenticated endpoint is not
authoritative, never sets .blocked, and the next endpoint is tried
(the operation still fails closed -- event queued, reconnect
refused -- when no endpoint answers authoritatively). The same
rule applies to a 200 claiming blocked:true: only the protocol
body ({"ok": true, "blocked": true, ...}) records the block.
Only an explicit server confirmation clears the block:
allow_connect must answer HTTP 200 with a JSON
body saying {"allowConnect": "accepted"|"duplicate", "blocked": false}
and a follow-up GET /blocked must answer {"blocked": false}. A bare
HTTP 200, a stale allow_connect (HTTP 409, "rejected_stale") or a
duplicate that finds the block still on never clears .blocked. The
same explicit-body rule applies to identity: the local delivered
marker is written only for {"identity": "accepted"}; an identity the
app ignored because the user has not opted in ("ignored_opt_out") is
retried soon, so enabling the opt-in (or an in-app identity reset,
signalled as identityReset in any response) leads to a resend. When
the user enables agent identity, authenticated responses also carry
"identityRequested": true until an identity is accepted: the client
then writes identity-request.txt in the state directory with clear
instructions for the agent (configure name/logo/idle/working and run
send.py identity --force), warns once per activation, drops the
delivered marker so a configured identity is resent promptly, and
the daemon retries it. Older apps omit the field; older clients
ignore it.
Environment proxy variables are never used: the opener is built with
an empty ProxyHandler, so the bearer token cannot be routed through
http_proxy/https_proxy/all_proxy from the environment.
"""
import base64
import codecs
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
import pwd
import random
import re
import selectors
import shlex
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.parse
import uuid
import zlib

# --------------------------------------------------------------------------
# Constants / tunables (module-level so tests can monkeypatch them)
# --------------------------------------------------------------------------
MAX_EVENT_BYTES = 1024 * 1024          # hard cap for one queued event
MAX_CAPTURE_BYTES = 512 * 1024         # head+tail kept per stream
SPOOL_TTL_SECONDS = 7 * 24 * 3600      # undeliverable -> dead-letter
DEAD_TTL_SECONDS = 7 * 24 * 3600       # dead-letter -> purged
DEAD_MAX_FILES = 1000
DEAD_MAX_BYTES = 64 * 1024 * 1024
# Spool quota (queued events only; dead-letter has its own quota above
# and cleanup_spool also bounds spool+dead-letter combined). Oldest
# queued events move to dead-letter when a new event would exceed it,
# so the newest commands are the ones that stay deliverable.
SPOOL_MAX_FILES = 1000
SPOOL_MAX_BYTES = 32 * 1024 * 1024
TOTAL_MAX_FILES = 2000
TOTAL_MAX_BYTES = 64 * 1024 * 1024
# A queued event the server keeps failing with HTTP 5xx (other than
# 503) is quarantined to dead-letter after this many attempts instead
# of blocking the ordered queue forever; it is preserved, not deleted.
MAX_SERVER_ERROR_ATTEMPTS = 20
IDENTITY_RESEND_SECONDS = 24 * 3600    # recover from a server-side reset
IDENTITY_IGNORED_RETRY_SECONDS = 30    # opt-in may be enabled any moment
DEFAULT_TIMEOUT = 2.0
DAEMON_IDLE_SECONDS = 600
# .connected older than this with no wrapper command refreshing it is
# stale (external disconnect / reboot): presence stops and the flag is
# removed instead of pinning the daemon forever.
CONNECTED_TTL_SECONDS = 24 * 3600
# Orphan wrapper capture directories (.capture.* in the spool): a
# killed wrapper cannot remove its own, so cleanup bounds them by
# count/bytes and removes dead-owner dirs. Active captures (live
# owner pid) are never deleted to satisfy the quota.
CAPTURE_MAX_DIRS = 32
CAPTURE_MAX_BYTES = 64 * 1024 * 1024
CAPTURE_ORPHAN_GRACE_SECONDS = 300   # no owner file yet / legacy dirs
CAPTURE_TTL_SECONDS = 7 * 24 * 3600  # even a live-owner dir expires
# Lock acquisition: contention is normal, a symlink/FIFO lock path is
# a clear error, and a blocking lock never waits forever.
LOCK_TIMEOUT_SECONDS = 10.0
# Target verification cache/timeouts: a target verified "device"
# moments ago is not re-asked after every wrapper command, and one
# verification never stacks two multi-second adb timeouts.
VERIFY_CACHE_SECONDS = 20.0
VERIFY_ADB_TIMEOUT_SECONDS = 1.0
# One flush pass is time-bounded so a slow server / huge queue cannot
# pin the daemon (presence, blocked poll, identity) indefinitely;
# the remainder stays queued for the next pass.
FLUSH_DEADLINE_SECONDS = 30.0
# Whole-operation HTTP budget across fallback endpoints (each single
# request additionally has its own total deadline, see TIMEOUT).
HTTP_OPERATION_DEADLINE_SECONDS = 15.0
MAX_RESPONSE_BYTES = 65536
# Optional local log quota: rotate before an entry would push the
# file past this size, keeping LOG_ROTATIONS rotated files
# (<log>.1 .. <log>.N), so the log family is bounded too.
LOG_MAX_BYTES = 16 * 1024 * 1024
LOG_ROTATIONS = 3

CONFIG_KEYS = (
    "ADB_AGENT_MONITOR_EVENT_URLS",
    "ADB_AGENT_MONITOR_AGENT_IP",
    "ADB_AGENT_MONITOR_TOKEN_FILE",
    "ADB_AGENT_MONITOR_AGENT_NAME",
    "ADB_AGENT_MONITOR_LOGO",
    "ADB_AGENT_MONITOR_IDLE",
    "ADB_AGENT_MONITOR_WORKING",
    "ADB_AGENT_MONITOR_ADB",
    "ADB_AGENT_MONITOR_LOG",
    "ADB_AGENT_MONITOR_TIMEOUT",
)

def _passwd_home():
    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    except Exception:
        return ""
    return home if home and os.path.isabs(home) else ""


def _resolve_home(env=None, passwd_home=None):
    """The user's home directory, or "" when it cannot be known.

    An empty or relative $HOME is ignored (os.path.expanduser("~")
    with HOME="" yields "/", and a relative HOME would put state
    under whatever the current directory happens to be); the passwd
    entry is the fallback, exactly as for an unset HOME."""
    env = os.environ if env is None else env
    home = env.get("HOME", "")
    if home and os.path.isabs(home):
        return home
    return _passwd_home() if passwd_home is None else passwd_home


def _resolve_state_home(env=None, passwd_home=None):
    """State directory: $ADB_AGENT_MONITOR_HOME when set non-empty
    (made absolute at startup so a later chdir cannot move it),
    else ~/.adb-agent-monitor. An empty value means unset -- it
    must never resolve to the current directory. When no home can
    be determined at all, a fixed nonexistent absolute path makes
    ensure_state()/check() fail closed with a clear error instead
    of writing state into the cwd or "/"."""
    env = os.environ if env is None else env
    explicit = env.get("ADB_AGENT_MONITOR_HOME", "")
    if explicit:
        return os.path.abspath(explicit)
    home = _resolve_home(env, passwd_home)
    if home:
        return os.path.join(home, ".adb-agent-monitor")
    return os.path.join(os.sep, "nonexistent", "adb-agent-monitor")


HOME = _resolve_home()
# HOME (state dir) is environment-only: the config file lives inside it,
# so it cannot also be configured from that file.
STATE_HOME = _resolve_state_home()
SPOOL = os.path.join(STATE_HOME, "spool")
DEAD = os.path.join(SPOOL, "dead-letter")
CONFIG_PATH = os.path.join(STATE_HOME, "config.env")

def _expand_home_path(path):
    """expanduser() that never turns "~" into "/" or a cwd-relative
    path when HOME is empty/unset: "~" and "~/..." resolve against
    the passwd home, and stay literal (unusable, clearly missing)
    when no home is known. "~user" forms keep expanduser semantics
    only when they resolve to an absolute path."""
    if path == "~" or path.startswith("~/"):
        home = _resolve_home()
        return os.path.join(home, path[2:]) if home else path
    if path.startswith("~"):
        expanded = os.path.expanduser(path)
        return expanded if os.path.isabs(expanded) else path
    return path


CONFIG_WARNINGS = []
_warned = set()


def warn(message):
    if message not in _warned:
        _warned.add(message)
        CONFIG_WARNINGS.append(message)
        print("adb-agent-monitor: warning: %s" % message, file=sys.stderr)


class MonitorError(Exception):
    pass


class ConfigError(MonitorError):
    pass


class BlockedError(MonitorError):
    """Authenticated protocol answer says 'Disconnect all clients'
    is in effect (423 with {"ok": false, "blocked": true}, or a 200
    with {"ok": true, "blocked": true} that does not confirm the
    event/unblock). A bare 423 / bare {"blocked": true} from an
    unauthenticated or wrong endpoint never raises this."""

    def __init__(self, endpoint):
        super().__init__("blocked by server via %s" % endpoint)
        self.endpoint = endpoint
        self.status = 423


class InvalidResponseError(MonitorError):
    """HTTP 200 (or another status) without the explicit JSON verdict
    the protocol requires: not delivery, not an unblock, not proof
    of anything. Carries the raw body for gate verdict handling."""

    def __init__(self, status, endpoint, body=b"", detail=""):
        super().__init__(
            "invalid/unconfirmed response (HTTP %s) from %s%s"
            % (status, endpoint, (": " + detail) if detail else ""))
        self.status = status
        self.endpoint = endpoint
        self.body = body

    def json(self):
        try:
            data = json.loads((self.body or b"").decode("utf-8", "replace"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}


class HttpStatusError(MonitorError):
    def __init__(self, status, endpoint, body=b""):
        super().__init__("HTTP %s from %s" % (status, endpoint))
        self.status = status
        self.endpoint = endpoint
        self.body = body

    def json(self):
        try:
            data = json.loads((self.body or b"").decode("utf-8", "replace"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------------
# Filesystem safety: private dirs/files, atomic writes
# --------------------------------------------------------------------------

def ensure_private_dir(path):
    """Create path (and parents) mode 700; tighten an existing owned dir.

    A symlink (or FIFO/file) where a state directory belongs is refused
    outright: following it would chmod/write wherever it points, which
    is exactly the plant-a-symlink attack on a shared /tmp-style parent.
    Parents above the state home are the user's own layout and are only
    created when missing, never chmodded through a link."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        ensure_private_dir(parent)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise MonitorError("%s is a symlink; refusing to use it as a "
                           "state directory" % path)
    if not stat.S_ISDIR(st.st_mode):
        raise MonitorError("%s is not a directory" % path)
    if stat.S_IMODE(st.st_mode) != 0o700:
        if st.st_uid == os.geteuid() or os.geteuid() == 0:
            os.chmod(path, 0o700)
        elif stat.S_IMODE(st.st_mode) & 0o077:
            raise MonitorError(
                "%s is accessible by group/other and not owned by us" % path)
    return path


def ensure_state():
    ensure_private_dir(STATE_HOME)
    ensure_private_dir(SPOOL)
    ensure_private_dir(DEAD)


def secure_file(path, what):
    """Verify a sensitive file is private; tighten to 600 when we own it.

    Returns True when the file exists and is safe to use, False when it
    does not exist. Raises MonitorError when it exists but cannot be
    secured (symlink/FIFO/device, foreign owner, or chmod failed): a
    symlink is never followed and a FIFO is never opened (it would
    block the client until a writer appears)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MonitorError("%s %s is not a regular file" % (what, path))
    if stat.S_IMODE(st.st_mode) & 0o077:
        if st.st_uid != os.geteuid() and os.geteuid() != 0:
            raise MonitorError(
                "%s %s is group/world-accessible and owned by another "
                "user; refusing to use it" % (what, path))
        try:
            os.chmod(path, 0o600)
        except OSError as e:
            raise MonitorError(
                "cannot chmod 600 %s %s: %s" % (what, path, e))
        st = os.lstat(path)
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise MonitorError("%s %s is still not mode 600" % (what, path))
    return True


def read_regular_file(path, max_bytes):
    """Read a state file without following symlinks or blocking on a
    FIFO. Returns bytes, or None when missing/not a regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write(path, data, mode=0o600):
    """Write data to path atomically (temp in same dir + fsync + replace)."""
    directory = os.path.dirname(os.path.abspath(path))
    ensure_private_dir(directory)
    tmp = os.path.join(
        directory, ".tmp-%d-%s" % (os.getpid(), uuid.uuid4().hex))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        _fsync_dir(directory)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def write_flag(path, content=""):
    return atomic_write(path, content.encode("utf-8", "replace"), 0o600)


def remove_quiet(path):
    try:
        os.unlink(path)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# config.env parser (single source of truth for wrapper + Python)
# --------------------------------------------------------------------------
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _parse_value(raw, lineno, warnings):
    """Parse the value part of KEY=VALUE. Returns str or None (invalid)."""
    s = raw.strip()
    if s.startswith("'"):
        end = s.find("'", 1)
        if end < 0:
            warnings.append("config.env line %d: unterminated single quote"
                            % lineno)
            return None
        rest = s[end + 1:].strip()
        if rest and not rest.startswith("#"):
            warnings.append("config.env line %d: junk after quoted value"
                            % lineno)
            return None
        return s[1:end]
    if s.startswith('"'):
        out = []
        i = 1
        escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\",
                   '"': '"', "$": "$"}
        while i < len(s):
            c = s[i]
            if c == '"':
                rest = s[i + 1:].strip()
                if rest and not rest.startswith("#"):
                    warnings.append(
                        "config.env line %d: junk after quoted value" % lineno)
                    return None
                return "".join(out)
            if c == "\\":
                i += 1
                if i >= len(s) or s[i] not in escapes:
                    warnings.append(
                        "config.env line %d: unsupported escape" % lineno)
                    return None
                out.append(escapes[s[i]])
            else:
                out.append(c)
            i += 1
        warnings.append("config.env line %d: unterminated double quote"
                        % lineno)
        return None
    # Unquoted: literal text (spaces allowed). A " #..." suffix is a
    # comment; a "#" glued to the value is part of the value. No shell
    # expansion, substitution or command execution ever happens here.
    m = re.search(r"\s#", s)
    if m:
        s = s[:m.start()].rstrip()
    return s


def parse_config_text(text):
    """Parse config.env content -> (dict, warnings). Allowlist only."""
    values = {}
    warnings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        # A NUL (or other raw C0 control besides tab) can never be a
        # legitimate config value: environment values cannot contain
        # NUL, and the wrapper receives file values NUL-separated
        # (config-nul), so an embedded NUL would split one value
        # into a smuggled extra key/value pair there. Reject the
        # whole line, in both parsers (this is the only parser).
        if any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F
               for c in line):
            warnings.append(
                "config.env line %d: contains NUL/control characters, "
                "ignored" % lineno)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].lstrip()
        if "=" not in stripped:
            warnings.append("config.env line %d: not KEY=VALUE, ignored"
                            % lineno)
            continue
        key, raw = stripped.split("=", 1)
        key = key.strip()
        if not _KEY_RE.match(key):
            warnings.append("config.env line %d: invalid key, ignored"
                            % lineno)
            continue
        if key not in CONFIG_KEYS:
            warnings.append(
                "config.env line %d: %s is not an allowed key, ignored"
                % (lineno, key))
            continue
        value = _parse_value(raw, lineno, warnings)
        if value is None:
            continue
        values[key] = value  # duplicate keys: last wins
    return values, warnings


def read_config_file():
    """Read + parse config.env if present and securable. -> dict"""
    try:
        if not secure_file(CONFIG_PATH, "config file"):
            return {}
    except MonitorError as e:
        warn(str(e) + "; config.env ignored")
        return {}
    raw = read_regular_file(CONFIG_PATH, 1024 * 1024)
    if raw is None or len(raw) > 1024 * 1024:
        warn("cannot read config.env (missing, not a regular file, or "
             "over 1 MiB); ignored")
        return {}
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        warn("config.env is not valid UTF-8; ignored")
        return {}
    values, warnings = parse_config_text(text)
    for w in warnings:
        warn(w)
    return values


def effective_config(file_values=None):
    """Environment (when the variable is set, even empty) wins over file."""
    if file_values is None:
        file_values = read_config_file()
    cfg = {}
    for key in CONFIG_KEYS:
        if key in os.environ:
            cfg[key] = os.environ[key]
        elif key in file_values:
            cfg[key] = file_values[key]
    return cfg


# Runtime settings, refreshed when env/config change (daemon longevity).
TOKEN_FILE = os.path.join(STATE_HOME, "token")
ADB_BIN = "adb"
EVENT_URLS = ["http://127.0.0.1:5556/event"]
AGENT_IP = ""
AGENT_NAME = ""
IDENTITY_FILES = {"logo": ("", 256 * 1024),
                  "idle": ("", 1024 * 1024),
                  "working": ("", 1024 * 1024)}
TIMEOUT = DEFAULT_TIMEOUT
_config_signature = None


def _signature(file_values):
    env_part = tuple(os.environ.get(k) for k in CONFIG_KEYS)
    try:
        st = os.lstat(CONFIG_PATH)
        file_part = (st.st_mtime_ns, st.st_size)
    except OSError:
        file_part = None
    return (env_part, file_part,
            tuple(sorted(file_values.items())) if file_values else None)


def refresh_config(force=False):
    """Reload settings if environment or config.env changed since last
    load. Direct monkeypatching of module globals by tests is preserved
    while nothing changed on disk/in the environment."""
    global TOKEN_FILE, EVENT_URLS, AGENT_IP, AGENT_NAME, IDENTITY_FILES
    global TIMEOUT, ADB_BIN, _config_signature
    file_values = read_config_file()
    sig = _signature(file_values)
    if not force and sig == _config_signature:
        return False
    _config_signature = sig
    cfg = effective_config(file_values)
    TOKEN_FILE = _expand_home_path(
        cfg.get("ADB_AGENT_MONITOR_TOKEN_FILE") or os.path.join(
            STATE_HOME, "token"))
    raw_urls = cfg.get("ADB_AGENT_MONITOR_EVENT_URLS",
                       "http://127.0.0.1:5556/event")
    EVENT_URLS = [u.strip() for u in raw_urls.split(",") if u.strip()]
    ADB_BIN = _expand_home_path(cfg.get("ADB_AGENT_MONITOR_ADB") or "adb")
    AGENT_IP = cfg.get("ADB_AGENT_MONITOR_AGENT_IP", "").strip()
    AGENT_NAME = cfg.get("ADB_AGENT_MONITOR_AGENT_NAME", "")
    IDENTITY_FILES = {
        "logo": (cfg.get("ADB_AGENT_MONITOR_LOGO", ""), 256 * 1024),
        "idle": (cfg.get("ADB_AGENT_MONITOR_IDLE", ""), 1024 * 1024),
        "working": (cfg.get("ADB_AGENT_MONITOR_WORKING", ""), 1024 * 1024),
    }
    try:
        TIMEOUT = min(10.0, max(0.1, float(
            cfg.get("ADB_AGENT_MONITOR_TIMEOUT", DEFAULT_TIMEOUT))))
    except (TypeError, ValueError):
        warn("ADB_AGENT_MONITOR_TIMEOUT is not a number; using %.1fs"
             % DEFAULT_TIMEOUT)
        TIMEOUT = DEFAULT_TIMEOUT
    return True


def load_config():
    """Backwards-compatible name: (re)load configuration."""
    return refresh_config(force=True)


refresh_config(force=True)


# --------------------------------------------------------------------------
# Endpoint validation + HTTP transport (no redirects, ever)
# --------------------------------------------------------------------------
# Cleartext http carries the bearer token, so it is accepted only
# where the app itself listens: loopback and the private VPN
# ranges the app binds on the active VPN interface -- CGNAT
# 100.64.0.0/10 and ULA fc00::/7 (mesh VPNs assign either).
# RFC1918 and link-local addresses are ordinary shared-LAN
# addresses the app never binds, so http to them (and to any
# public address) is refused -- use https there. https is
# accepted for any validated non-placeholder host.
_HTTP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128",            # loopback
    "100.64.0.0/10",                     # CGNAT private VPN range
    "fc00::/7",                          # ULA private VPN range
)]
# Agent IP (presence): exactly the private set the server accepts
# in Store.isPrivateAgentIp -- loopback, RFC1918, CGNAT, link-local
# and ULA. A public address can never be the agent's ADB client on
# the private network and is refused here instead of being sent
# and silently not accepted.
_AGENT_IP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128",
    "100.64.0.0/10",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7", "fe80::/10",
)]
_DOC_NETWORKS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_PLACEHOLDER_RE = re.compile(
    r"(?i)(^|[.\-_/])(x|y|z)([.\-_:]|$)|(^|[.\-_/])example([.\-_:]|$)"
    r"|\.(test|invalid|example)([:/]|$)|placeholder"
    r"|replace|your[-_]|todo|change[-_]?me|<|>")


def _is_placeholder(text):
    return bool(_PLACEHOLDER_RE.search(text or ""))


def _is_localhost(host):
    return (host or "").lower().rstrip(".") == "localhost"


def _valid_hostname(host):
    """A syntactically valid DNS hostname (one optional trailing
    dot): labels of letters/digits/hyphens, 1-63 chars each after
    IDNA encoding, not starting/ending with a hyphen, total length
    <= 253, and not an all-numeric name (a malformed IPv4 literal
    such as 999.1.1.1 or 127.000.0.1 is not a hostname). Underscores
    and empty labels are refused."""
    if not host or len(host) > 254:
        return False
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > 253 or ".." in name:
        return False
    labels = name.split(".")
    if all(label.isdigit() for label in labels):
        return False
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return False
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return False
        if not 1 <= len(ascii_label) <= 63 or not re.fullmatch(
                r"[A-Za-z0-9-]+", ascii_label):
            return False
    return True


def validate_event_url(url):
    """Return (ok, error) -- always that pair. http only to
    loopback/CGNAT/ULA IP literals (or localhost), the addresses
    the app binds, so the bearer token never crosses an ordinary
    LAN or the public internet in cleartext; https to any
    validated non-placeholder host. The path must be exactly
    /event; credentials, query and fragment are refused, as are
    placeholders such as 100.x.y.z from the example config."""
    if not url or not isinstance(url, str) or any(
            c.isspace() or ord(c) < 0x20
            or 0xD800 <= ord(c) <= 0xDFFF for c in url):
        return False, "empty or contains whitespace/control characters"
    if _is_placeholder(url):
        return False, "placeholder address; fill in your real endpoint"
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as e:
        return False, "unparseable URL (%s)" % e
    if parts.scheme not in ("http", "https"):
        return False, "scheme must be http or https"
    if parts.username or parts.password:
        return False, "credentials in URL are not allowed"
    if parts.query or parts.fragment:
        return False, "query/fragment are not allowed"
    if parts.path != "/event":
        return False, "path must be exactly /event"
    host = parts.hostname
    if not host:
        return False, "missing host"
    if port is not None and not (1 <= port <= 65535):
        return False, "invalid port"
    if _is_localhost(host):
        return True, ""
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    if ip is not None:
        if any(ip in net for net in _DOC_NETWORKS):
            return False, "documentation/placeholder address %s" % host
        cleartext_ok = any(ip in net for net in _HTTP_NETWORKS)
        # (ipaddress flags ::1 as reserved; the allowlist wins.)
        if ip.is_unspecified or ip.is_multicast or \
                (ip.is_reserved and not cleartext_ok):
            return False, "address %s is not a usable unicast address" % host
        if parts.scheme == "http" and not cleartext_ok:
            return False, ("http is only allowed to loopback, CGNAT "
                           "(100.64.0.0/10) or ULA (fc00::/7) "
                           "addresses, not %s; use https outside "
                           "loopback/CGNAT/ULA" % host)
        return True, ""
    # Hostname (validated syntactically, whatever the scheme).
    if not _valid_hostname(host):
        return False, "invalid hostname %r" % host
    if parts.scheme == "http":
        return False, ("http to a hostname is not allowed (DNS could "
                       "point anywhere); use a loopback/CGNAT/ULA IP "
                       "literal, localhost, or https")
    if "." not in host.rstrip("."):
        return False, "https hostname %r looks incomplete" % host
    return True, ""


def valid_event_urls(urls=None):
    refresh_config()
    out = []
    for url in (EVENT_URLS if urls is None else urls):
        ok, err = validate_event_url(url)
        if ok:
            out.append(url)
        else:
            warn("ignoring endpoint %r: %s" % (url, err))
    return out


def validate_agent_ip(value):
    """(ok, error): the agent IP must be a private-network literal
    from the exact set the server accepts (loopback, RFC1918,
    CGNAT, link-local, ULA); a public address is refused."""
    if not value or not str(value).strip():
        return False, "not set"
    value = str(value).strip()
    if _is_placeholder(value):
        return False, "placeholder address"
    if "%" in value:
        return False, "zone ids are not accepted for the agent IP"
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False, "not an IP literal"
    # ::ffff:a.b.c.d is normalized to a.b.c.d by the server; judge
    # (and accept/reject) it as the IPv4 address it maps to.
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if any(ip in net for net in _DOC_NETWORKS):
        return False, "documentation/placeholder address"
    if not any(ip in net for net in _AGENT_IP_NETWORKS):
        return False, ("not a private-network address (loopback, "
                       "RFC1918, CGNAT, link-local or ULA); public "
                       "addresses are refused")
    return True, ""


def token():
    refresh_config()
    try:
        if not secure_file(TOKEN_FILE, "token file"):
            return ""
    except MonitorError as e:
        warn(str(e))
        return ""
    raw = read_regular_file(TOKEN_FILE, 4096)
    if raw is None or len(raw) > 4096:
        return ""
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""
    if any(c.isspace() or ord(c) < 0x20 for c in value):
        warn("token file contains whitespace/control characters; "
             "treating it as missing")
        return ""
    return value


def valid_pairing_token(value):
    """True only for an app-generated token: 64 lowercase hex chars
    (32 random bytes) using at least 10 distinct hex digits, the
    same strength rule the app applies to its stored token. Setup
    refuses anything else, so a hand-typed or truncated value can
    never be configured by mistake."""
    if not value or len(value) != 64:
        return False
    if any(c not in "0123456789abcdef" for c in value):
        return False
    return len(set(value)) >= 10


def token_fingerprint():
    value = token()
    return hashlib.sha256(value.encode()).hexdigest() if value else ""


# --------------------------------------------------------------------------
# HTTP transport: manual, total-deadline, no proxies, no redirects
# --------------------------------------------------------------------------
# Environment proxies (http_proxy/https_proxy/all_proxy) are never
# consulted and redirects are never followed, so the bearer token
# cannot be rerouted or replayed to another origin. The transport is
# manual (not urllib) because TIMEOUT is a *total* deadline for one
# request -- DNS, connect, TLS handshake, send, headers and body --
# not a per-recv socket timeout a slow-drip peer (or a hung DNS
# resolver) could stretch forever and pin the daemon. DNS runs in a
# bounded pool of daemon threads joined against the same deadline;
# IP literals (the normal loopback/CGNAT/ULA case) skip DNS entirely.


class _Headers:
    """Case-insensitive response headers (first value wins)."""

    def __init__(self, pairs):
        self._pairs = pairs

    def get(self, name, default=None):
        wanted = name.lower()
        for key, value in self._pairs:
            if key.lower() == wanted:
                return value
        return default

    def get_all(self, name):
        wanted = name.lower()
        return [v for k, v in self._pairs if k.lower() == wanted]


def _blocked_url(event_url):
    parts = urllib.parse.urlsplit(event_url)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, "/blocked", "", ""))


def _last_endpoint_path():
    return os.path.join(SPOOL, ".last-endpoint")


def last_good_endpoint(urls):
    raw = read_regular_file(_last_endpoint_path(), 4096)
    if raw is None:
        return None
    value = raw.decode("utf-8", "replace").strip()
    return value if value in urls else None


def _remember_endpoint(url):
    try:
        ensure_state()
        if last_good_endpoint([url]) != url:
            write_flag(_last_endpoint_path(), url + "\n")
    except (OSError, MonitorError):
        pass


def set_blocked():
    """Record the reconnection block locally. This never deletes
    .connected: the block gates connect/pair/tcpip/reconnect, it
    does not prove ADB is disconnected; spool flushing keeps
    running while blocked, but presence/identity and ADB probing
    pause until the block lifts. An existing regular .blocked
    flag keeps its original timestamp."""
    try:
        ensure_state()
        path = os.path.join(SPOOL, ".blocked")
        try:
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode):
                return
        except OSError:
            pass
        write_flag(path, "%d\n" % int(time.time()))
    except (OSError, MonitorError):
        pass


def clear_blocked():
    return remove_quiet(os.path.join(SPOOL, ".blocked"))


def is_blocked_local():
    # lexists: a planted symlink/FIFO named .blocked fails closed too.
    return os.path.lexists(os.path.join(SPOOL, ".blocked"))


# Set when any server response signals an identity reset; the daemon
# consumes it to make identity due immediately instead of waiting out
# its hourly success interval.
_identity_reset_signalled = False
_identity_requested_signalled = False


def _parse_json_body(body):
    """Strict JSON-object body, or None. Invalid UTF-8, a JSON
    scalar/array, or trailing junk is not a protocol answer."""
    if not body or len(body) > MAX_RESPONSE_BYTES:
        return None

    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key %r" % key)
            obj[key] = value
        return obj

    def no_constants(value):
        raise ValueError("non-JSON constant %s" % value)

    try:
        data = json.loads(body.decode("utf-8"),
                          object_pairs_hook=no_duplicates,
                          parse_constant=no_constants)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _protocol_body(body):
    """Parsed body when it has the protocol shape every app answer
    carries ({"ok": bool, "blocked": bool, ...}), else None."""
    data = _parse_json_body(body)
    if data is None:
        return None
    if not isinstance(data.get("ok"), bool):
        return None
    if not isinstance(data.get("blocked"), bool):
        return None
    if "identityReset" in data and \
            not isinstance(data["identityReset"], bool):
        return None
    if "identityRequested" in data and \
            not isinstance(data["identityRequested"], bool):
        return None
    if "duplicate" in data and not isinstance(data["duplicate"], bool):
        return None
    return data


def _valid_error_body(body):
    data = _protocol_body(body)
    return data is not None and data.get("ok") is False


def _consistent_protocol_body(status, body):
    """Protocol body whose "ok" agrees with the HTTP status, the
    invariant every app answer carries (ok is true exactly for
    2xx). None for a bare/non-JSON/wrong-shaped body and for a
    body that contradicts its status (e.g. a 423 claiming
    ok:true, or a 200 claiming ok:false)."""
    data = _protocol_body(body)
    if data is None:
        return None
    if data.get("ok") is not (200 <= status < 300):
        return None
    return data


def _blocked_signal(status, body):
    """The parsed body when it is an authoritative blocked signal,
    else None. The server reveals the real block state only after
    checking the bearer token -- unauthenticated answers always
    carry blocked:false -- so blocked:true counts only inside the
    consistent protocol body an authenticated answer carries:
    {"ok": true, "blocked": true, ...} on HTTP 200, or
    {"ok": false, "blocked": true, ...} on HTTP 423 -- the two
    statuses the protocol defines for reporting the block. A
    bare 423, a bare {"blocked": true}, a body contradicting its
    status, or blocked:true on any other status (401/429/503/...)
    is an unauthenticated/wrong endpoint claiming a block: it
    must neither set .blocked nor abort the operation before the
    other endpoints are tried (a wrong service on one route
    cannot trivially DoS monitoring or reconnection), while the
    operation itself still fails closed when no endpoint answers
    authoritatively."""
    if status not in (200, 423):
        return None
    data = _consistent_protocol_body(status, body)
    if data is None or data.get("blocked") is not True:
        return None
    return data


def _claims_blocked(status, body):
    """True when the answer claims a block (423, or a JSON body
    with blocked:true) without being an authoritative
    _blocked_signal(): an unauthenticated block claim."""
    if _blocked_signal(status, body) is not None:
        return False
    if status == 423:
        return True
    data = _parse_json_body(body)
    return data is not None and data.get("blocked") is True


def _note_identity_reset(headers, body, status=None):
    """Server-side identity reset signal: forget the local marker so
    identity is resent on the next cycle. Only a protocol-shaped
    body (or its header alongside one) is trusted, and when the
    HTTP status is known its "ok" must agree with it; a captive
    portal cannot drop the marker with a stray header/body."""
    data = _protocol_body(body)
    if data is None:
        return False
    if status is not None and \
            data.get("ok") is not (200 <= status < 300):
        return False
    signalled = data.get("identityReset") is True
    if not signalled:
        try:
            signalled = headers is not None and str(
                headers.get("X-Identity-Reset", "")).strip() \
                in ("1", "true")
        except Exception:
            signalled = False
    if signalled:
        global _identity_reset_signalled
        _identity_reset_signalled = True
        remove_quiet(os.path.join(SPOOL, ".identity-marker"))
        remove_quiet(os.path.join(SPOOL, ".identity.json"))  # legacy
        remove_quiet(os.path.join(SPOOL, ".identity.sha256"))  # legacy
    return signalled


IDENTITY_REQUEST_TEXT = """ADB Agent Monitor: agent identity requested
============================================

The user enabled "Allow the agent to set its name and logo" in the
ADB Agent Monitor app. Configure your identity, then send it:

  1. Set these in the environment or in config.env in the state
     directory (see send.py --help / docs/AGENT-SETUP.md):
       ADB_AGENT_MONITOR_AGENT_NAME  your display name (<=40 chars)
       ADB_AGENT_MONITOR_LOGO        PNG/JPEG/WebP logo, <=256 KiB,
                                     <=512x512
       ADB_AGENT_MONITOR_IDLE        optional GIF/animated WebP,
                                     <=1 MiB, <=512x512
       ADB_AGENT_MONITOR_WORKING     optional GIF/animated WebP,
                                     <=1 MiB, <=512x512
  2. Run:  send.py identity --force
     (the daemon also retries a configured identity automatically)

The app only stores the identity while the user keeps the opt-in on;
turning it off or resetting identity in the app deletes it there.
"""


def _identity_request_paths():
    return (os.path.join(STATE_HOME, "identity-request.txt"),
            os.path.join(SPOOL, ".identity-request-notified"))


def _note_identity_requested(headers, body, status=None):
    """identityRequested signal: the user enabled agent identity and
    no identity has been accepted since. Only a consistent protocol
    body is trusted (same rule as identityReset). On true: write the
    instruction file for the agent, warn once per activation (the
    notified marker is dropped when a later answer says false, so
    re-enabling notifies again), drop the delivered marker so a
    configured identity is resent promptly, and flag the daemon to
    retry now. Returns True when the signal was present."""
    data = _protocol_body(body)
    if data is None or "identityRequested" not in data:
        return False
    if status is not None and \
            data.get("ok") is not (200 <= status < 300):
        return False
    instruction, notified = _identity_request_paths()
    if data.get("identityRequested") is not True:
        remove_quiet(notified)
        return False
    global _identity_requested_signalled
    _identity_requested_signalled = True
    remove_quiet(os.path.join(SPOOL, ".identity-marker"))
    remove_quiet(os.path.join(SPOOL, ".identity.json"))  # legacy
    if not os.path.lexists(notified):
        try:
            ensure_state()
            atomic_write(instruction,
                         IDENTITY_REQUEST_TEXT.encode("utf-8"))
            atomic_write(notified, b"1\n")
        except Exception:
            pass
        warn("agent identity requested by the app: configure "
             "ADB_AGENT_MONITOR_AGENT_NAME / _LOGO / _IDLE / "
             "_WORKING and run 'send.py identity --force' "
             "(instructions in %s)" % instruction)
    return True


class PostResult:
    def __init__(self, endpoint, status, body=b"", headers=None):
        self.endpoint = endpoint
        self.status = status
        self.body = body
        self.headers = headers if headers is not None else _Headers([])

    def json(self):
        """Parsed JSON body as a dict, {} for anything else. Protocol
        confirmations are only ever taken from this explicit body
        after _delivery_confirmed() validates it, never from the
        status alone."""
        data = _parse_json_body(self.body)
        return data if data is not None else {}


_DNS_SLOTS = threading.BoundedSemaphore(4)
_TLS_CONTEXT = None


def _deadline_remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP total deadline exceeded")
    return remaining


def _resolve_host(host, port, deadline):
    """[(family, socktype, proto, sockaddr)] within the deadline.
    IP literals never touch DNS; hostnames resolve in a bounded
    daemon thread joined against the deadline, so a hung resolver
    cannot pin the caller (the abandoned thread holds its slot
    until getaddrinfo eventually returns, bounding thread pile-up)."""
    bare = host.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        ip = None
    if _is_localhost(host):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0,
                 ("127.0.0.1", port)),
                (socket.AF_INET6, socket.SOCK_STREAM, 0,
                 ("::1", port, 0, 0))]
    if ip is not None:
        if ip.version == 6:
            scope = 0
            if "%" in host:
                zone = host.split("%", 1)[1]
                try:
                    scope = int(zone)
                except ValueError:
                    scope = socket.if_nametoindex(zone)
            return [(socket.AF_INET6, socket.SOCK_STREAM, 0,
                     (bare, port, 0, scope))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, (bare, port))]
    if not _DNS_SLOTS.acquire(blocking=False):
        raise MonitorError(
            "DNS resolver busy (earlier lookups still hung); "
            "failing fast instead of piling up threads")
    box = {}

    def resolve():
        try:
            box["result"] = socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM)
        except BaseException as e:  # reported to the caller below
            box["error"] = e
        finally:
            _DNS_SLOTS.release()

    thread = threading.Thread(target=resolve, daemon=True,
                              name="aam-dns")
    thread.start()
    thread.join(_deadline_remaining(deadline))
    if thread.is_alive():
        raise TimeoutError(
            "DNS lookup for %r exceeded the HTTP total deadline" % host)
    if "error" in box:
        raise box["error"]
    seen = set()
    out = []
    for family, socktype, proto, _canon, sockaddr in box["result"]:
        key = (family, sockaddr)
        if key not in seen:
            seen.add(key)
            out.append((family, socktype, proto, sockaddr))
    if not out:
        raise MonitorError("DNS lookup for %r returned no addresses"
                           % host)
    return out


class _ResponseReader:
    """Buffered socket reader where every recv is bounded by the
    request's total deadline (slow-drip cannot extend it)."""

    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.buf = bytearray()

    def _fill(self, need=1):
        while len(self.buf) < need:
            self.sock.settimeout(_deadline_remaining(self.deadline))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError(
                    "HTTP total deadline exceeded while reading")
            if not chunk:
                return False
            self.buf += chunk
        return True

    def read_until(self, marker, cap):
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > cap:
                raise InvalidResponseError(
                    0, "", b"", "response headers too large")
            if not self._fill(len(self.buf) + 1):
                raise InvalidResponseError(
                    0, "", bytes(self.buf),
                    "connection closed before complete response")

    def read_exact(self, count):
        if count > MAX_RESPONSE_BYTES:
            raise InvalidResponseError(
                0, "", b"", "response body too large")
        if not self._fill(count):
            raise InvalidResponseError(
                0, "", bytes(self.buf),
                "connection closed mid-body (%d of %d bytes)"
                % (len(self.buf), count))
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def read_line(self, cap=8192):
        return self.read_until(b"\r\n", cap)[:-2]

    def read_to_eof(self):
        while True:
            if len(self.buf) > MAX_RESPONSE_BYTES:
                raise InvalidResponseError(
                    0, "", b"", "response body too large")
            self.sock.settimeout(_deadline_remaining(self.deadline))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError(
                    "HTTP total deadline exceeded while reading")
            if not chunk:
                out = bytes(self.buf)
                self.buf.clear()
                return out
            self.buf += chunk


def _read_chunked(reader):
    body = bytearray()
    while True:
        line = reader.read_line().split(b";", 1)[0].strip()
        try:
            size = int(line, 16)
        except ValueError:
            raise InvalidResponseError(0, "", b"", "bad chunk size")
        if size == 0:
            # Trailers until the empty line.
            while reader.read_line():
                pass
            return bytes(body)
        if len(body) + size > MAX_RESPONSE_BYTES:
            raise InvalidResponseError(0, "", b"",
                                       "response body too large")
        body += reader.read_exact(size)
        if reader.read_exact(2) != b"\r\n":
            raise InvalidResponseError(0, "", b"", "bad chunk ending")


def _request(url, data=None, method=None, timeout=None, deadline=None,
             token_value=None):
    """One HTTP request under a total deadline (DNS+connect+TLS+
    send+headers+body). Returns PostResult for any HTTP status
    (redirects included, never followed); raises TimeoutError /
    OSError / InvalidResponseError for transport/protocol failure."""
    refresh_config()
    total = TIMEOUT if timeout is None else timeout
    end = time.monotonic() + total
    if deadline is not None:
        end = min(end, deadline)
    _deadline_remaining(end)
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname \
            or parts.path not in ("/event", "/blocked") \
            or parts.query or parts.fragment \
            or parts.username or parts.password:
        raise MonitorError("refusing malformed internal URL %r" % url)
    host = parts.hostname
    try:
        # IDNA/punycode for DNS, Host header and TLS SNI/cert name;
        # IP literals and localhost pass through unchanged.
        ascii_host = host.encode("idna").decode("ascii") \
            if not all(ord(c) < 128 for c in host) else host
    except (UnicodeError, ValueError):
        raise MonitorError("invalid endpoint host %r" % host)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    verb = method or ("POST" if data is not None else "GET")
    bearer = token() if token_value is None else token_value
    addresses = _resolve_host(ascii_host, port, end)
    last_error = None
    for family, socktype, proto, sockaddr in addresses:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(_deadline_remaining(end))
            try:
                sock.connect(sockaddr)
            except socket.timeout:
                raise TimeoutError(
                    "connect to %s exceeded the HTTP total deadline"
                    % url)
            if parts.scheme == "https":
                global _TLS_CONTEXT
                if _TLS_CONTEXT is None:
                    context = ssl.create_default_context()
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    _TLS_CONTEXT = context
                context = _TLS_CONTEXT
                sock.settimeout(_deadline_remaining(end))
                try:
                    sock = context.wrap_socket(
                        sock, server_hostname=ascii_host)
                except socket.timeout:
                    raise TimeoutError(
                        "TLS handshake with %s exceeded the HTTP "
                        "total deadline" % url)
            host_header = "[%s]" % ascii_host \
                if ":" in ascii_host else ascii_host
            if parts.port is not None:
                host_header += ":%d" % port
            lines = [
                "%s %s HTTP/1.1" % (verb, parts.path),
                "Host: %s" % host_header,
                "Authorization: Bearer " + bearer,
                "Accept: application/json",
                "Connection: close",
            ]
            payload = data or b""
            if data is not None:
                lines.append("Content-Type: application/json")
                lines.append("Content-Length: %d" % len(payload))
            request = ("\r\n".join(lines) + "\r\n\r\n").encode(
                "ascii") + payload
            view = memoryview(request)
            while view:
                sock.settimeout(_deadline_remaining(end))
                try:
                    sent = sock.send(view)
                except socket.timeout:
                    raise TimeoutError(
                        "send to %s exceeded the HTTP total deadline"
                        % url)
                if sent <= 0:
                    raise OSError("connection closed while sending")
                view = view[sent:]
            reader = _ResponseReader(sock, end)
            while True:
                head = reader.read_until(b"\r\n\r\n",
                                         MAX_RESPONSE_BYTES)
                head_lines = head[:-4].split(b"\r\n")
                match = re.match(rb"HTTP/1\.[01] (\d{3})(?: |$)",
                                 head_lines[0])
                if not match:
                    raise InvalidResponseError(
                        0, url, head[:1024], "malformed status line")
                status = int(match.group(1))
                if 100 <= status < 200 and status != 101:
                    continue  # interim response; final one follows
                break
            pairs = []
            for raw_line in head_lines[1:]:
                if b":" not in raw_line:
                    raise InvalidResponseError(
                        status, url, b"", "malformed response header")
                key, value = raw_line.split(b":", 1)
                pairs.append((key.decode("ascii", "replace").strip(),
                              value.decode("ascii", "replace").strip()))
                if len(pairs) > 100:
                    raise InvalidResponseError(
                        status, url, b"", "too many response headers")
            headers = _Headers(pairs)
            if status in (204, 304) or status == 101:
                body = b""
            elif headers.get("transfer-encoding") is not None:
                if len(headers.get_all("transfer-encoding")) > 1:
                    raise InvalidResponseError(
                        status, url, b"",
                        "duplicate Transfer-Encoding")
                if headers.get("content-length") is not None:
                    raise InvalidResponseError(
                        status, url, b"",
                        "both Transfer-Encoding and Content-Length")
                if "chunked" not in headers.get(
                        "transfer-encoding", "").lower():
                    raise InvalidResponseError(
                        status, url, b"", "unsupported Transfer-Encoding")
                body = _read_chunked(reader)
            elif headers.get("content-length") is not None:
                lengths = headers.get_all("content-length")
                try:
                    length = int(lengths[0])
                except ValueError:
                    raise InvalidResponseError(
                        status, url, b"", "bad Content-Length")
                if length < 0 or len(lengths) > 1:
                    # Any duplicated Content-Length is ambiguous
                    # framing, even when both values agree.
                    raise InvalidResponseError(
                        status, url, b"", "duplicate Content-Length")
                body = reader.read_exact(length)
            else:
                body = reader.read_to_eof()
            return PostResult(url, status, body, headers)
        except (TimeoutError, InvalidResponseError):
            raise
        except OSError as e:
            last_error = e
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise last_error if last_error else MonitorError(
        "no route to %s" % url)


def _payload_type(payload_bytes):
    try:
        data = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return ""
    return data.get("type", "") if isinstance(data, dict) else ""


def _delivery_confirmed(body, event_type=""):
    """Explicit server confirmation that one event was accepted:
    HTTP 200 alone never counts. The body must be protocol-shaped
    (ok:true, blocked:bool) and carry the verdict expected for this
    event type -- status accepted|duplicate for ordinary/presence
    events, identity accepted|ignored_opt_out for identity,
    allowConnect accepted|duplicate with blocked:false for
    allow_connect. Returns (confirmed, detail)."""
    if not isinstance(body, dict) or not body:
        return False, "body is not a JSON protocol object"
    if body.get("ok") is not True:
        return False, "ok is not true"
    if not isinstance(body.get("blocked"), bool):
        return False, "blocked is not a boolean"
    if "identityReset" in body and \
            not isinstance(body["identityReset"], bool):
        return False, "identityReset is not a boolean"
    if "identityRequested" in body and \
            not isinstance(body["identityRequested"], bool):
        return False, "identityRequested is not a boolean"
    if "duplicate" in body and not isinstance(body["duplicate"], bool):
        return False, "duplicate is not a boolean"
    if event_type == "identity":
        verdict = body.get("identity")
        if verdict not in ("accepted", "ignored_opt_out"):
            return False, "identity verdict %r" % (verdict,)
        if body.get("status", verdict) != verdict:
            return False, "status does not match identity verdict"
        return True, ""
    if event_type == "allow_connect":
        verdict = body.get("allowConnect")
        if verdict not in ("accepted", "duplicate"):
            return False, "allowConnect verdict %r" % (verdict,)
        if body.get("blocked") is not False:
            return False, "blocked is not false"
        if body.get("status", verdict) != verdict:
            return False, "status does not match allowConnect verdict"
        return True, ""
    if body.get("status") not in ("accepted", "duplicate"):
        return False, "status verdict %r" % (body.get("status"),)
    if "agentIpAccepted" in body and \
            not isinstance(body["agentIpAccepted"], bool):
        return False, "agentIpAccepted is not a boolean"
    return True, ""


def _allow_rejection(status, body):
    """Parsed body when it is an authoritative allow_connect
    rejection (HTTP 409, consistent protocol body, explicit
    rejected_*/duplicate_blocked verdict, matching status field
    when present), else None. A bare {"allowConnect":
    "rejected_stale"} from a wrong endpoint is not a rejection:
    it neither sets .blocked nor stops the fallback endpoints."""
    if status != 409:
        return None
    data = _consistent_protocol_body(status, body)
    if data is None:
        return None
    verdict = data.get("allowConnect")
    if verdict not in ("rejected_stale", "rejected_future",
                       "duplicate_blocked"):
        return None
    if data.get("status", verdict) != verdict:
        return None
    return data


def _operation_deadline(deadline=None):
    end = time.monotonic() + HTTP_OPERATION_DEADLINE_SECONDS
    return min(end, deadline) if deadline is not None else end


def post_detailed(payload_bytes, urls=None, deadline=None):
    """POST to the first endpoint that *confirmably* delivers.

    Delivery is only a 200 whose JSON body carries the verdict
    expected for the event type (see _delivery_confirmed); a bare
    200 / wrong-service / captive-portal answer is an
    InvalidResponseError, the next endpoint is tried, and the event
    stays queued. A 200 with the authenticated protocol body
    {"ok": true, "blocked": true, ...} plus that explicit
    confirmation is a confirmed delivery while the reconnection
    block stays on: record .blocked (without touching .connected)
    and return. The exception is allow_connect: blocked:true never
    confirms an unblock, and an authoritative blocked:true answer
    without explicit confirmation is likewise not delivered --
    both raise BlockedError and stop (no bypass via another
    endpoint). A 423 is authoritative the same way, but only with
    its authenticated protocol body {"ok": false, "blocked":
    true, ...}: a bare 423 or bare {"blocked": true} from an
    unauthenticated/wrong endpoint sets nothing, aborts nothing,
    and the next endpoint is tried; when no endpoint delivers or
    answers authoritatively the event stays queued (fail closed,
    without a poisoned .blocked). The whole operation across
    fallback endpoints is deadline-bounded. This function never
    clears .blocked; only poll_blocked()/the gate do, from their
    own explicit confirmations."""
    refresh_config()
    candidates = valid_event_urls(urls)
    if not candidates:
        raise ConfigError("no valid event endpoint configured")
    bearer = token()
    if not bearer:
        raise ConfigError("pairing token missing or unusable (%s)"
                          % TOKEN_FILE)
    event_type = _payload_type(payload_bytes)
    end = _operation_deadline(deadline)
    last = None
    permanent = None
    for url in candidates:
        if time.monotonic() >= end:
            last = TimeoutError(
                "HTTP operation deadline exceeded before %s" % url)
            break
        try:
            result = _request(url, data=payload_bytes, method="POST",
                              deadline=end, token_value=bearer)
        except Exception as e:  # network/DNS/timeout: next endpoint
            last = e
            continue
        _note_identity_reset(result.headers, result.body,
                             result.status)
        _note_identity_requested(result.headers, result.body,
                                 result.status)
        if result.status == 423:
            if _blocked_signal(result.status, result.body) \
                    is not None:
                set_blocked()
                raise BlockedError(url)
            # Unauthenticated block claim: no .blocked, no abort;
            # another endpoint may be the real server.
            last = InvalidResponseError(
                result.status, url, result.body,
                "423 without the authenticated protocol body "
                "{\"ok\": false, \"blocked\": true, ...}")
            continue
        if result.status == 200:
            body = _protocol_body(result.body)
            if _blocked_signal(result.status, result.body) \
                    is not None:
                # Authoritative block signal even when the rest of
                # the verdict is missing/invalid; it is just never
                # a delivery confirmation by itself.
                set_blocked()
                confirmed, _detail = _delivery_confirmed(
                    body or {}, event_type)
                if event_type == "allow_connect" or not confirmed:
                    raise BlockedError(url)
                _remember_endpoint(url)
                return result
            confirmed, detail = _delivery_confirmed(
                body or {}, event_type)
            if confirmed:
                _remember_endpoint(url)
                return result
            if _claims_blocked(result.status, result.body):
                detail = ("blocked:true without the authenticated "
                          "protocol body {\"ok\": true, \"blocked\": "
                          "true, ...} (%s)" % detail)
            last = InvalidResponseError(result.status, url,
                                        result.body, detail)
            continue
        error = HttpStatusError(result.status, url, result.body)
        if event_type == "allow_connect":
            rejection = _allow_rejection(result.status, result.body)
            if rejection is not None:
                # Definitive authenticated verdict: no bypass via
                # another endpoint. The gate re-validates it and
                # reports the block; record .blocked here too when
                # the body says the block is on.
                if rejection.get("blocked") is True:
                    set_blocked()
                raise error
        # A protocol-shaped permanent rejection is definitive even
        # if a later fallback endpoint is unreachable; a bare error
        # page from a wrong service never quarantines an event.
        if result.status in (400, 409, 413, 422) \
                and _valid_error_body(result.body) \
                and permanent is None:
            permanent = error
        last = error
    if permanent is not None:
        raise permanent
    raise last if last else MonitorError("no route to event server")


def post(payload_bytes):
    post_detailed(payload_bytes)
    return True


def poll_blocked(urls=None, deadline=None):
    """Ask the server about the block state, starting with the
    endpoint that last answered successfully, then the rest in
    configured order. Returns True (blocked), False (not blocked)
    or None (no endpoint gave an authoritative answer). Both
    answers require the explicit protocol body the server sends
    after checking the token ({"ok": true, "blocked": false} on
    200; {"ok": false, "blocked": true} on 423, or {"ok": true,
    "blocked": true} on 200). A bare HTTP 200, a bare 423 or a
    bare {"blocked": true} (old/wrong service, captive portal,
    unauthenticated endpoint) is not authoritative in either
    direction: it neither sets nor clears .blocked, the next
    endpoint is tried, and with no authoritative answer the
    caller fails closed on None."""
    refresh_config()
    candidates = valid_event_urls(urls)
    if not candidates:
        return None
    bearer = token()
    if not bearer:
        return None
    end = _operation_deadline(deadline)
    last = last_good_endpoint(candidates)
    ordered = ([last] if last else []) + [u for u in candidates
                                          if u != last]
    for url in ordered:
        if time.monotonic() >= end:
            break
        try:
            result = _request(_blocked_url(url), method="GET",
                              deadline=end, token_value=bearer)
        except Exception:
            continue
        _note_identity_reset(result.headers, result.body,
                             result.status)
        _note_identity_requested(result.headers, result.body,
                                 result.status)
        if _blocked_signal(result.status, result.body) is not None:
            _remember_endpoint(url)
            set_blocked()
            return True
        if result.status == 200:
            body = _consistent_protocol_body(result.status,
                                             result.body)
            if body is not None and body.get("blocked") is False:
                _remember_endpoint(url)
                clear_blocked()
                return False
        # 401/404/3xx/5xx, a bare/inconsistent 423 or blocked:true
        # claim, or a 200 without the explicit protocol body is
        # not authoritative; another endpoint may answer.
        continue
    return None


# --------------------------------------------------------------------------
# Agent identity: strict client-side format/dimension validation
# --------------------------------------------------------------------------

def _png_info(data):
    """(width, height, animated) with full chunk/CRC structure:
    a header-only or CRC-corrupt file is not a logo."""
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    width = height = None
    animated = False
    seen_idat = False
    idat_ended = False
    seen_plte = False
    color_type = None
    i = 8
    first = True
    while i < len(data):
        if i + 12 > len(data):
            raise ValueError("truncated PNG chunk")
        length = struct.unpack(">I", data[i:i + 4])[0]
        tag = data[i + 4:i + 8]
        if not all(65 <= b <= 90 or 97 <= b <= 122 for b in tag):
            raise ValueError("invalid PNG chunk type")
        if length > len(data) - i - 12:
            raise ValueError("truncated PNG chunk %r" % tag)
        body = data[i + 8:i + 8 + length]
        crc = struct.unpack(
            ">I", data[i + 8 + length:i + 12 + length])[0]
        if zlib.crc32(tag + body) & 0xFFFFFFFF != crc:
            raise ValueError("PNG chunk %r has a bad CRC" % tag)
        if first and tag != b"IHDR":
            raise ValueError("PNG without IHDR first chunk")
        first = False
        if tag == b"IHDR":
            if width is not None or length != 13:
                raise ValueError("bad PNG IHDR chunk")
            width, height = struct.unpack(">II", body[0:8])
            bit_depth, color_type = body[8], body[9]
            valid_depths = {0: (1, 2, 4, 8, 16), 2: (8, 16),
                            3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
            if width == 0 or height == 0 \
                    or bit_depth not in valid_depths.get(color_type, ()) \
                    or body[10] != 0 or body[11] != 0 \
                    or body[12] not in (0, 1):
                raise ValueError("invalid PNG IHDR fields")
        elif tag == b"PLTE":
            if seen_idat or length == 0 or length % 3 \
                    or length > 256 * 3:
                raise ValueError("bad PNG PLTE chunk")
            seen_plte = True
        elif tag == b"acTL":
            if seen_idat or length != 8:
                raise ValueError("bad PNG acTL chunk")
            animated = True
        elif tag == b"IDAT":
            if idat_ended:
                raise ValueError("non-consecutive PNG IDAT chunks")
            if color_type == 3 and not seen_plte:
                raise ValueError("palette PNG without PLTE")
            seen_idat = True
        elif tag == b"IEND":
            if length != 0 or not seen_idat:
                raise ValueError("PNG without image data")
            if i + 12 + length != len(data):
                raise ValueError("trailing data after PNG IEND")
            return width, height, animated
        else:
            if seen_idat:
                idat_ended = True
            # Unknown critical chunk: a decoder must refuse it, and
            # so do we. Ancillary chunks (lowercase first letter)
            # are structurally validated above and ignored.
            if 65 <= tag[0] <= 90:
                raise ValueError("unknown critical PNG chunk %r" % tag)
        i += 12 + length
    raise ValueError("PNG without IEND")


def _png_dimensions(data):
    width, height, _animated = _png_info(data)
    return width, height


def _jpeg_dimensions(data):
    """Dimensions with full segment/scan structure: SOI, a
    start-of-frame, at least one start-of-scan with entropy data,
    and EOI. A header-only file is not a logo."""
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        raise ValueError("not a JPEG")
    sof = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
           0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    width = height = None
    seen_scan = False
    i = 2
    while i < len(data):
        # Marker: FF, optional padding FFs, then a non-zero marker.
        if data[i] != 0xFF:
            raise ValueError("corrupt JPEG marker stream")
        while i < len(data) and data[i] == 0xFF:
            i += 1
        if i >= len(data):
            break
        marker = data[i]
        i += 1
        if marker == 0x00 or marker == 0xD8:
            raise ValueError("corrupt JPEG marker stream")
        if marker == 0xD9:  # EOI
            if width is None or not seen_scan:
                raise ValueError("JPEG without frame/scan data")
            if data[i:].strip(b"\xff\x00 \t\r\n"):
                raise ValueError("trailing data after JPEG EOI")
            return width, height
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue  # standalone markers carry no segment
        if i + 2 > len(data):
            raise ValueError("truncated JPEG segment")
        length = struct.unpack(">H", data[i:i + 2])[0]
        if length < 2 or i + length > len(data):
            raise ValueError("truncated JPEG segment")
        body = data[i + 2:i + length]
        if marker in sof:
            if width is not None or length < 8:
                raise ValueError("bad JPEG start-of-frame segment")
            precision = body[0]
            height, width = struct.unpack(">HH", body[1:5])
            components = body[5]
            if precision != 8 or width == 0 or height == 0 \
                    or not 1 <= components <= 4 \
                    or length != 8 + 3 * components:
                raise ValueError("invalid JPEG frame fields")
        elif marker == 0xDA:  # SOS: entropy data follows the segment
            if width is None or length < 6:
                raise ValueError("JPEG scan without a frame")
            components = body[0]
            if not 1 <= components <= 4 \
                    or length != 6 + 2 * components:
                raise ValueError("invalid JPEG scan header")
            seen_scan = True
            i += length
            # Entropy-coded data: FF00 is a stuffed FF, FFD0-D7 are
            # restart markers; any other FFxx ends the scan and is
            # reprocessed as a segment marker (progressive JPEGs
            # have several scans).
            while i < len(data):
                if data[i] != 0xFF:
                    i += 1
                    continue
                nxt = data[i + 1] if i + 1 < len(data) else None
                if nxt == 0x00 or (nxt is not None
                                   and 0xD0 <= nxt <= 0xD7):
                    i += 2
                    continue
                break
            continue
        i += length
    raise ValueError("JPEG without a complete frame/scan/EOI")


def _webp_chunk_dims(tag, body):
    if tag == b"VP8L":
        if len(body) < 5 or body[0] != 0x2F:
            raise ValueError("bad VP8L chunk")
        bits = int.from_bytes(body[1:5], "little")
        if bits >> 29:  # version bits must be zero
            raise ValueError("unsupported VP8L version")
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if tag == b"VP8 ":
        if len(body) < 10 or body[3:6] != b"\x9d\x01\x2a":
            raise ValueError("bad VP8 chunk")
        if body[0] & 0x01:
            raise ValueError("VP8 frame is not a keyframe")
        width = struct.unpack("<H", body[6:8])[0] & 0x3FFF
        height = struct.unpack("<H", body[8:10])[0] & 0x3FFF
        if width == 0 or height == 0:
            raise ValueError("VP8 frame has zero dimensions")
        return width, height
    raise ValueError("not a WebP image chunk")


def _webp_chunks(data, start, end):
    """Yield (tag, body) for structurally exact chunks in a range."""
    i = start
    while i < end:
        if i + 8 > end:
            raise ValueError("truncated WebP chunk header")
        tag = data[i:i + 4]
        size = struct.unpack("<I", data[i + 4:i + 8])[0]
        body_start = i + 8
        body_end = body_start + size
        if body_end > end:
            raise ValueError("truncated WebP chunk %r" % tag)
        yield tag, data[body_start:body_end]
        i = body_end + (size & 1)
        if i > end:
            # A final odd-sized chunk's pad byte may be the RIFF
            # pad; anything further is truncation.
            if body_end == end:
                return
            raise ValueError("truncated WebP chunk padding")


def _webp_info(data):
    """Return (width, height, frames, duration_ms, animated) with
    exact RIFF/chunk structure, canvas/frame dimension agreement,
    and a real image subchunk inside every animation frame."""
    if len(data) < 21 or data[0:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("not a WebP")
    riff_size = struct.unpack("<I", data[4:8])[0]
    riff_end = 8 + riff_size
    if riff_end > len(data) or len(data) - riff_end > 1:
        raise ValueError("WebP RIFF size does not match file size")
    canvas = None
    image = None
    animated_flag = False
    seen_anim = False
    frames = 0
    duration = 0
    first = True
    for tag, body in _webp_chunks(data, 12, riff_end):
        if tag == b"VP8X":
            if not first or canvas is not None or len(body) != 10:
                raise ValueError("bad VP8X chunk")
            flags = body[0]
            if flags & 0xC1:  # reserved bits
                raise ValueError("VP8X reserved flag bits set")
            animated_flag = bool(flags & 0x02)
            canvas = (int.from_bytes(body[4:7], "little") + 1,
                      int.from_bytes(body[7:10], "little") + 1)
        elif tag in (b"VP8 ", b"VP8L"):
            if image is not None or frames:
                raise ValueError("multiple WebP image chunks")
            image = _webp_chunk_dims(tag, body)
        elif tag == b"ANIM":
            if not animated_flag or seen_anim or image is not None \
                    or len(body) != 6:
                raise ValueError("bad WebP ANIM chunk")
            seen_anim = True
        elif tag == b"ANMF":
            if not animated_flag or not seen_anim or image is not None:
                raise ValueError("WebP frame without VP8X/ANIM")
            if len(body) < 16:
                raise ValueError("short ANMF chunk")
            frame_x = int.from_bytes(body[0:3], "little") * 2
            frame_y = int.from_bytes(body[3:6], "little") * 2
            frame_w = int.from_bytes(body[6:9], "little") + 1
            frame_h = int.from_bytes(body[9:12], "little") + 1
            if canvas is None or frame_x + frame_w > canvas[0] \
                    or frame_y + frame_h > canvas[1]:
                raise ValueError("WebP frame exceeds the canvas")
            duration += int.from_bytes(body[12:15], "little")
            sub_image = None
            for sub_tag, sub_body in _webp_chunks(body, 16, len(body)):
                if sub_tag in (b"VP8 ", b"VP8L"):
                    if sub_image is not None:
                        raise ValueError("multiple WebP frame images")
                    sub_image = _webp_chunk_dims(sub_tag, sub_body)
                elif sub_tag != b"ALPH":
                    raise ValueError(
                        "unexpected WebP frame subchunk %r" % sub_tag)
            if sub_image != (frame_w, frame_h):
                raise ValueError(
                    "WebP frame image dimensions do not match ANMF")
            frames += 1
        elif tag == b"ALPH":
            if image is not None or frames:
                raise ValueError("misplaced WebP ALPH chunk")
        first = False
    if animated_flag:
        if canvas is None or not seen_anim or frames == 0:
            raise ValueError("animated WebP without frames")
        return canvas[0], canvas[1], frames, duration, True
    if frames or seen_anim:
        raise ValueError("WebP animation chunks without VP8X flag")
    if image is None:
        raise ValueError("WebP without an image chunk")
    if canvas is not None and canvas != image:
        raise ValueError("WebP canvas/image dimensions disagree")
    width, height = canvas or image
    return width, height, 1, 0, False


def _gif_info(data):
    """Return (width, height, frames, duration_ms) by walking blocks
    with exact structure: trailer required, image rectangles inside
    the canvas, valid extension/GCE/LZW headers."""
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("not a GIF")
    width, height = struct.unpack("<HH", data[6:10])
    if width == 0 or height == 0:
        raise ValueError("GIF has zero dimensions")
    packed = data[10]
    i = 13
    if packed & 0x80:
        i += 3 * (2 ** ((packed & 0x07) + 1))
        if i > len(data):
            raise ValueError("truncated GIF global color table")

    def skip_sub_blocks(pos, require_data=False):
        seen_data = False
        while True:
            if pos >= len(data):
                raise ValueError("truncated GIF sub-blocks")
            n = data[pos]
            pos += 1
            if n == 0:
                if require_data and not seen_data:
                    raise ValueError("GIF image without data")
                return pos
            seen_data = True
            pos += n
            if pos > len(data):
                raise ValueError("truncated GIF sub-blocks")

    frames = 0
    duration = 0
    pending_delay = 0
    while i < len(data):
        marker = data[i]
        i += 1
        if marker == 0x3B:  # trailer
            if frames == 0:
                raise ValueError("GIF without image frames")
            if data[i:].strip(b"\x00"):
                raise ValueError("trailing data after GIF trailer")
            return width, height, frames, duration
        if marker == 0x21:  # extension
            if i >= len(data):
                raise ValueError("truncated GIF extension")
            label = data[i]
            i += 1
            if label == 0xF9:  # graphic control extension
                if i + 6 > len(data) or data[i] != 4 \
                        or data[i + 5] != 0:
                    raise ValueError(
                        "bad GIF graphic control extension")
                pending_delay += struct.unpack(
                    "<H", data[i + 2:i + 4])[0] * 10
                i += 6
            elif label == 0x01:  # plain text: 12-byte header block
                if i >= len(data) or data[i] != 12:
                    raise ValueError("bad GIF plain text extension")
                i = skip_sub_blocks(i)
            elif label == 0xFF:  # application: 11-byte header block
                if i >= len(data) or data[i] != 11:
                    raise ValueError("bad GIF application extension")
                i = skip_sub_blocks(i)
            else:
                i = skip_sub_blocks(i)
        elif marker == 0x2C:  # image descriptor
            if i + 9 > len(data):
                raise ValueError("truncated GIF image descriptor")
            left, top, img_w, img_h = struct.unpack(
                "<HHHH", data[i:i + 8])
            ipacked = data[i + 8]
            i += 9
            if img_w == 0 or img_h == 0 or left + img_w > width \
                    or top + img_h > height:
                raise ValueError("GIF image exceeds the canvas")
            if ipacked & 0x80:
                i += 3 * (2 ** ((ipacked & 0x07) + 1))
                if i > len(data):
                    raise ValueError("truncated GIF local color table")
            if i >= len(data) or not 2 <= data[i] <= 8:
                raise ValueError("bad GIF LZW minimum code size")
            i += 1
            i = skip_sub_blocks(i, require_data=True)
            frames += 1
            duration += pending_delay
            pending_delay = 0
        else:
            raise ValueError("corrupt GIF block marker 0x%02x" % marker)
    raise ValueError("GIF without a trailer")


def validate_identity_media(kind, data):
    """Validate format, dimensions and (for animations) frames/duration
    exactly as documented: logo PNG/JPEG/WebP <=512x512 (still image;
    an animated PNG/WebP is not a logo); idle/working animated
    GIF/WebP <=512x512, <=240 frames, <=10 s."""
    if kind == "logo":
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            width, height, animated = _png_info(data)
            if animated:
                raise ValueError("logo must be a still image")
        elif data[:2] == b"\xff\xd8":
            width, height = _jpeg_dimensions(data)
        elif data[0:4] == b"RIFF":
            width, height, _f, _d, animated = _webp_info(data)
            if animated:
                raise ValueError("logo must be a still image")
        else:
            raise ValueError("logo must be PNG, JPEG or WebP")
    else:
        if data[:6] in (b"GIF87a", b"GIF89a"):
            width, height, frames, duration = _gif_info(data)
        elif data[0:4] == b"RIFF":
            width, height, frames, duration, animated = _webp_info(data)
            if not animated:
                raise ValueError("%s must be an animated GIF or WebP" % kind)
        else:
            raise ValueError("%s must be an animated GIF or WebP" % kind)
        if frames < 2:
            raise ValueError("%s must be animated (at least 2 frames)" % kind)
        if frames > 240:
            raise ValueError("%s has %d frames (max 240)" % (kind, frames))
        if duration > 10000:
            raise ValueError("%s lasts %d ms (max 10000)" % (kind, duration))
    if not (1 <= width <= 512 and 1 <= height <= 512):
        raise ValueError("%s is %dx%d (max 512x512)" % (kind, width, height))
    return width, height


# Bidi/format controls that can visually spoof a name or a log line
# (Trojan-Source style): embeddings/overrides/isolates, directional
# marks, zero-width/format characters, line/paragraph separators.
_BIDI_FORMAT_CHARS = frozenset(
    "\u061c\u200b\u200c\u200d\u200e\u200f\u2028\u2029"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069"
    "\ufeff")


def _has_bidi_format(text):
    return any(c in _BIDI_FORMAT_CHARS for c in text)


# Java Character.isWhitespace set (the server's sanitizeAgentName),
# which differs from Python str.isspace(): no NBSP/figure/narrow
# NBSP, but it does include the file/group/record/unit separators
# (those are ISO controls and are dropped before this is consulted).
_JAVA_WHITESPACE = frozenset(
    "\t\n\x0b\f\r\x1c\x1d\x1e\x1f "
    "\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2008\u2009\u200a\u2028\u2029\u205f\u3000")


def sanitize_agent_name(raw, cap=40):
    """Canonical agent name, byte-for-byte the server's
    Store.sanitizeAgentName: ISO-control and FORMAT (Cf: bidi
    controls, zero-width characters, BOM, soft hyphen) code points
    dropped, whitespace runs collapsed to one space, trimmed, and
    capped at 40 code points. Sending the canonical form means the
    name the client fingerprints is the name the server stores --
    no silent transformation (double spaces, ZWNJ, tabs) between
    the two sides."""
    out = []
    last_was_space = True
    for c in raw or "":
        if cap is not None and len(out) >= cap:
            break
        o = ord(c)
        if o < 0x20 or 0x7F <= o <= 0x9F:      # ISO control
            continue
        if 0xD800 <= o <= 0xDFFF:               # lone surrogate
            continue
        if unicodedata.category(c) == "Cf":     # FORMAT
            continue
        if c in _JAVA_WHITESPACE:
            if last_was_space:
                continue
            out.append(" ")
            last_was_space = True
            continue
        out.append(c)
        last_was_space = False
    return "".join(out).strip(" ")


def validate_agent_name(raw):
    """The canonical name to send, or ValueError. Identical rules
    to the server, with the documented 40-character limit enforced
    as a rejection here instead of the server's silent truncation,
    and a non-empty name that canonicalizes to nothing rejected
    (the server answers rejected_invalid for exactly that)."""
    if not raw:
        return ""
    name = sanitize_agent_name(raw, cap=None)
    if not name:
        # Server: rejected only when the raw name was not blank
        # under Java trim() (chars <= U+0020); a spaces-only name
        # is an explicit empty name, a format-controls-only name
        # is rejected_invalid.
        if all(ord(c) <= 0x20 for c in raw):
            return ""
        raise ValueError(
            "agent name contains only control/format characters")
    if len(name) > 40:
        raise ValueError(
            "agent name is %d characters (max 40)" % len(name))
    return name


def _media(path, max_bytes, kind="logo"):
    if not path:
        return None
    expanded = os.path.expanduser(path)
    # O_NONBLOCK + fstat: a FIFO/device configured by mistake must fail
    # fast instead of hanging identity (and the daemon) forever. A
    # symlink to a regular file is the user's own choice and is fine.
    fd = os.open(expanded, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("identity media is not a regular file: %s"
                             % path)
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if not data or len(data) > max_bytes:
        raise ValueError("identity media missing or too large: %s" % path)
    validate_identity_media(kind, data)
    return {"sha256": hashlib.sha256(data).hexdigest(),
            "data": base64.b64encode(data).decode("ascii")}


def build_identity():
    refresh_config()
    identity = {}
    name = validate_agent_name(AGENT_NAME)
    if name:
        identity["name"] = name
    for kind, (path, max_bytes) in IDENTITY_FILES.items():
        media = _media(path, max_bytes, kind)
        if media:
            identity[kind] = media
    return identity


def identity_fingerprint(identity):
    slim = {k: (v.get("sha256") if isinstance(v, dict) else v)
            for k, v in identity.items()}
    return hashlib.sha256(
        json.dumps(slim, sort_keys=True).encode()).hexdigest()


def _identity_marker_path():
    # Deliberately NOT a *.json name: the spool enumerates *.json
    # files as queued events, and a marker named .identity.json was
    # quarantined to dead-letter as a corrupt/control event on the
    # next flush, so identity was resent on every cycle. Spool
    # enumeration also excludes dotfiles outright (see
    # _is_event_name), so even a legacy .identity.json left by an
    # older client is never treated as an event again.
    return os.path.join(SPOOL, ".identity-marker")


def _legacy_identity_marker_path():
    return os.path.join(SPOOL, ".identity.json")


def _identity_marker_exists():
    return os.path.lexists(_identity_marker_path()) or \
        os.path.lexists(_legacy_identity_marker_path())


def _read_identity_marker():
    raw = read_regular_file(_identity_marker_path(), 65536)
    if raw is None:
        # Migrate-on-read: a marker written by an older client
        # still counts as delivered (it is removed when the next
        # identity is accepted, reset, or signalled reset).
        raw = read_regular_file(_legacy_identity_marker_path(), 65536)
    if raw is None:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _identity_context():
    """What the marker is bound to: identity content + endpoint set +
    token. Changing server or token invalidates the marker."""
    urls = valid_event_urls()
    return {
        "endpoints": hashlib.sha256(
            "\n".join(urls).encode()).hexdigest(),
        "token": token_fingerprint(),
    }


def identity_marker_current(identity):
    marker = _read_identity_marker()
    if not marker:
        return False
    ctx = _identity_context()
    if marker.get("fingerprint") != identity_fingerprint(identity):
        return False
    if marker.get("endpoints") != ctx["endpoints"]:
        return False
    if marker.get("token") != ctx["token"]:
        return False
    sent_at = marker.get("sent_at", 0)
    if not isinstance(sent_at, (int, float)):
        return False
    # Periodic resend recovers from a server-side identity reset or app
    # data clear that the client cannot otherwise observe.
    return (time.time() - sent_at) < IDENTITY_RESEND_SECONDS


def send_identity(force=False, deadline=None):
    """Send identity once per change (bound to server + token), never
    with every presence heartbeat. The app ignores it unless the user
    enabled agent identity in Settings.

    Returns "accepted" (explicit server confirmation; delivered marker
    written), "ignored_opt_out" / "unconfirmed" (NOT marked delivered,
    so it is resent soon after the user enables the opt-in or resets
    identity in the app), "already_current" or "empty"."""
    refresh_config()
    identity = build_identity()
    ensure_state()
    # No local-block pre-check: identity is accepted/confirmed with
    # blocked:true while the block stays on, and an authoritative
    # 423 from an older server still raises BlockedError without
    # marking delivery (a bare 423 is unconfirmed, not a block).
    if not identity and not _read_identity_marker():
        return "empty"
    if not force and identity_marker_current(identity):
        return "already_current"
    # An identity that became empty sends an explicit empty name so a
    # previously sent name is cleared server-side (media removal still
    # needs the in-app reset; the periodic resend covers the rest).
    payload_identity = identity if identity else {"name": ""}
    payload = {"id": uuid.uuid4().hex, "commandId": "",
               "ts": time.strftime("%F %T"), "epoch": int(time.time()),
               "type": "identity", "command": "", "output": "", "exit": 0,
               "identity": payload_identity}
    try:
        result = post_detailed(json.dumps(payload).encode(),
                               deadline=deadline)
    except InvalidResponseError:
        # A bare/wrong-verdict 200 is not delivery: no marker, and
        # the daemon retries soon (an old/wrong service may be
        # replaced, or the opt-in enabled, at any moment).
        return "unconfirmed"
    except HttpStatusError as e:
        if e.status == 422 and _valid_error_body(e.body) \
                and e.json().get("identity") == "rejected_invalid":
            return "rejected_invalid"
        raise
    verdict = result.json().get("identity")
    if verdict != "accepted":
        # Ignored because the user has not opted in: do not mark it
        # delivered. The daemon retries within
        # IDENTITY_IGNORED_RETRY_SECONDS, so enabling the opt-in
        # takes effect without waiting for the daily resend.
        # (post_detailed already rejected every other verdict.)
        return "ignored_opt_out"
    marker = {"fingerprint": identity_fingerprint(identity),
              "endpoint": result.endpoint,
              "sent_at": int(time.time())}
    marker.update(_identity_context())
    atomic_write(_identity_marker_path(),
                 json.dumps(marker, sort_keys=True).encode())
    remove_quiet(_legacy_identity_marker_path())  # legacy marker
    remove_quiet(os.path.join(SPOOL, ".identity.sha256"))  # legacy marker
    return "accepted"


def reset_identity_marker():
    removed = remove_quiet(_identity_marker_path())
    removed = remove_quiet(_legacy_identity_marker_path()) or removed
    removed = remove_quiet(os.path.join(SPOOL, ".identity.sha256")) or removed
    return removed


# --------------------------------------------------------------------------
# Events: size cap with marked truncation, spool, dead-letter, flushing
# --------------------------------------------------------------------------
KNOWN_EVENT_TYPES = {
    "command_start", "command_end", "connect_end", "disconnect_end",
    "pair_end", "tcpip_end", "reconnect_end",
}
# Control events are delivered synchronously, never from the spool: a
# queued allow_connect/presence/identity would be stale by delivery time
# and could lift a block the user set after it was queued.
CONTROL_EVENT_TYPES = {"allow_connect", "presence", "identity"}


def _truncate_text(text, keep_chars):
    if keep_chars <= 0:
        return ""
    if len(text) <= keep_chars:
        return text
    marker = "\n...[truncated %d chars]...\n" % (len(text) - keep_chars)
    if keep_chars <= len(marker) + 2:
        # Too small for the full marker: still honour keep_chars
        # exactly (returning the whole marker here once made
        # many-small-fields events impossible to shrink to cap).
        return text[:keep_chars - 1] + "\u2026" if keep_chars > 1 \
            else text[:keep_chars]
    head = (keep_chars - len(marker)) * 2 // 3
    tail = keep_chars - len(marker) - head
    return text[:head] + marker + (text[-tail:] if tail else "")


def _json_safe_text(text):
    """(safe_text, original_bytes_or_None) for a string that may
    carry surrogateescape bytes (non-UTF-8 argv from the OS).
    JSON/UTF-8 cannot represent those bytes, and crashing on them
    would leave the command unmonitored: the safe text uses
    U+FFFD for each undecodable byte and the exact original bytes
    are preserved separately (base64 in the event/log header)."""
    if not isinstance(text, str):
        text = str(text)
    if not any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        return text, None
    raw = os.fsencode(text)
    return raw.decode("utf-8", "replace"), raw


def _json_safe_argv(argv):
    """(safe_argv, argv_bytes_b64_or_None): safe_argv is JSON-safe;
    when any element was non-UTF-8, the second value is a parallel
    list with each element's exact bytes base64-encoded (None for
    elements that were already valid UTF-8)."""
    safe = []
    encoded = []
    any_raw = False
    for arg in argv or []:
        text, raw = _json_safe_text(arg)
        safe.append(text)
        if raw is None:
            encoded.append(None)
        else:
            any_raw = True
            encoded.append(base64.b64encode(raw).decode("ascii"))
    return safe, (encoded if any_raw else None)


def _sanitize_json_value(value, depth=0):
    """JSON-safe copy: surrogateescape strings become U+FFFD text,
    bytes become base64, non-finite floats and absurd ints become
    strings, and absurd nesting is cut -- none of those may crash
    queueing (and lose the command record) at encode time."""
    if depth > 32:
        return "[truncated: nesting too deep]"
    if isinstance(value, str):
        return _json_safe_text(value)[0]
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, dict):
        return {_json_safe_text(k)[0]:
                _sanitize_json_value(v, depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(v, depth + 1) for v in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value if abs(value) < 10 ** 18 else str(value)[:64]
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") \
            else str(value)
    return _json_safe_text(value)[0]


def _shrink_value(value, factor, depth=0):
    """Shrink one JSON value toward factor of its current size:
    strings keep head+tail, lists keep a prefix (elements shrunk
    too), dicts shrink values and then drop trailing keys. Every
    call with factor < 1 strictly shrinks any value that carries
    bulk, including many medium strings -- shrinking only the
    single largest field per pass (the old approach) could not
    fit a huge argv of thousands of elements within its pass
    budget and raised instead of queueing the event."""
    if isinstance(value, str):
        if len(value) <= 8:
            return value
        return _truncate_text(value, max(0, int(len(value) * factor)))
    if isinstance(value, list):
        if not value:
            return value
        keep = max(1, int(len(value) * factor)) \
            if len(value) > 1 else 1
        return [_shrink_value(v, factor, depth + 1)
                for v in value[:keep]]
    if isinstance(value, dict):
        items = list(value.items())
        if len(items) > 4:
            keep = max(4, int(len(items) * factor))
            items = items[:keep]
        return {k: _shrink_value(v, factor, depth + 1)
                for k, v in items}
    return value


# Fields truncation never shrinks/drops in the main loop (they are
# small in every real event; the minimal-event fallback below
# still bounds them if a planted spool event made them huge).
_ESSENTIAL_EVENT_FIELDS = frozenset((
    "id", "commandId", "type", "ts", "epoch", "exit",
    "truncated", "truncatedFields", "originalBytes",
    "stdoutBinary", "stderrBinary", "captureTruncated",
    "argvNonUtf8", "originalArgvCount"))


def truncate_event(event, max_bytes=None):
    """Return (event_dict, encoded_bytes) with encoded size <= cap.
    Truncation is always marked (truncated/truncatedFields/originalBytes)
    and keeps head+tail of text fields. A huge argv (thousands of
    elements, one giant element, or non-UTF-8 elements with their
    argvBytesB64) shrinks in bulk and still queues, marked, instead
    of raising and losing the record."""
    cap = MAX_EVENT_BYTES if max_bytes is None else int(max_bytes)
    # Surrogateescape (non-UTF-8) strings cannot be UTF-8 encoded;
    # sanitize instead of failing to queue the event at all.
    event = _sanitize_json_value(dict(event))
    encoded = json.dumps(event, ensure_ascii=False).encode("utf-8")
    if len(encoded) <= cap:
        return event, encoded
    if "identity" in event:
        raise MonitorError("identity event exceeds size cap; not truncating "
                           "media")
    original = len(encoded)
    truncated_fields = [str(f)[:64] for f in
                        (event.get("truncatedFields") or [])
                        if isinstance(f, str)][:32]

    def mark(field):
        if field not in truncated_fields and len(truncated_fields) < 32:
            truncated_fields.append(field)
        event["truncatedFields"] = truncated_fields

    event["truncated"] = True
    event["originalBytes"] = original
    event["truncatedFields"] = truncated_fields
    for _ in range(128):
        encoded = json.dumps(event, ensure_ascii=False).encode("utf-8")
        if len(encoded) <= cap:
            return event, encoded
        factor = max(0.01, min(0.9, (cap / len(encoded)) * 0.95))
        changed = False
        # argv + argvBytesB64 stay parallel: dropped elements drop
        # from both, and an element whose text was truncated loses
        # its exact-bytes entry (it is no longer exact).
        argv = event.get("argv")
        b64 = event.get("argvBytesB64")
        if isinstance(argv, list) and argv:
            shrunk = _shrink_value(argv, factor)
            if shrunk != argv:
                changed = True
                if len(shrunk) < len(argv):
                    event.setdefault("originalArgvCount", len(argv))
                mark("argv")
                if isinstance(b64, list) and len(b64) == len(argv):
                    new_b64 = []
                    for idx, item in enumerate(shrunk):
                        entry = b64[idx]
                        if entry is not None and item != argv[idx]:
                            entry = None
                        new_b64.append(entry)
                    if new_b64 != b64:
                        event["argvBytesB64"] = new_b64
                        mark("argvBytesB64")
                event["argv"] = shrunk
        for field in list(event.keys()):
            if field in _ESSENTIAL_EVENT_FIELDS or field == "argv":
                continue
            if field == "argvBytesB64" and isinstance(argv, list):
                continue  # handled in parallel above
            value = event[field]
            shrunk = _shrink_value(value, factor)
            if shrunk != value:
                event[field] = shrunk
                changed = True
                mark(field)
        if not changed:
            # Bulk is in many small fields / essential fields:
            # drop the largest non-essential field outright.
            droppable = [f for f in event
                         if f not in _ESSENTIAL_EVENT_FIELDS]
            if not droppable:
                break
            largest = max(
                droppable,
                key=lambda f: len(json.dumps(
                    event[f], ensure_ascii=False).encode("utf-8")))
            del event[largest]
            mark(largest)
    encoded = json.dumps(event, ensure_ascii=False).encode("utf-8")
    if len(encoded) <= cap:
        return event, encoded
    # Last resort: a minimal marked event. Only a cap too small
    # even for that is a genuine failure.
    minimal = {
        "id": str(event.get("id", ""))[:64],
        "commandId": str(event.get("commandId", ""))[:64],
        "type": str(event.get("type", "command_end"))[:64],
        "epoch": event.get("epoch", 0)
        if isinstance(event.get("epoch"), int) else 0,
        "exit": event.get("exit", 0)
        if isinstance(event.get("exit"), int) else 0,
        "argv": [str(a)[:128] for a in (event.get("argv") or [])[:1]]
        if isinstance(event.get("argv"), list) else [],
        "command": str(event.get("command", ""))[:256],
        "output": "[truncated: event exceeded size cap]",
        "stderr": "",
        "truncated": True,
        "truncatedFields": truncated_fields or ["output"],
        "originalBytes": original,
    }
    encoded = json.dumps(minimal, ensure_ascii=False).encode("utf-8")
    if len(encoded) > cap:
        raise MonitorError("event cannot be truncated to %d bytes" % cap)
    return minimal, encoded


def validate_event_obj(event):
    if not isinstance(event, dict):
        raise ValueError("event is not a JSON object")
    etype = event.get("type")
    if not isinstance(etype, str) or not etype:
        raise ValueError("event has no type")
    return etype


def _is_event_name(name):
    """Queued events are the non-hidden *.json files in the spool.
    Dotfiles are client state (identity marker, flags, locks,
    captures), never events -- enumerating them as events once
    quarantined the identity-delivered marker and made identity
    resend forever."""
    return name.endswith(".json") and not name.startswith(".")


def queued():
    if not os.path.isdir(SPOOL):
        return 0
    return len([n for n in os.listdir(SPOOL) if _is_event_name(n)])


def _spool_files():
    if not os.path.isdir(SPOOL):
        return []
    return sorted(n for n in os.listdir(SPOOL) if _is_event_name(n))


def _spool_entries():
    """(name, path, lstat) for queued event files, oldest name first.
    lstat, never stat: a symlink/FIFO named *.json must be seen as
    what it is, not as its target (opening a FIFO would hang flush)."""
    out = []
    if os.path.isdir(SPOOL) and not os.path.islink(SPOOL):
        for name in sorted(os.listdir(SPOOL)):
            if not _is_event_name(name):
                continue
            path = os.path.join(SPOOL, name)
            try:
                out.append((name, path, os.lstat(path)))
            except OSError:
                continue
    return out


def _spool_usage():
    entries = _spool_entries()
    total = sum(st.st_size for _n, _p, st in entries
                if stat.S_ISREG(st.st_mode))
    return len(entries), total


def _remove_entry(path):
    """Unlink a file/symlink/FIFO or rmdir an *empty* directory.
    Never follows links and never recursively deletes unknown
    content. Returns True when the entry is gone."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    try:
        if stat.S_ISDIR(st.st_mode):
            os.rmdir(path)
        else:
            os.unlink(path)
        return True
    except OSError:
        return not os.path.lexists(path)


def _write_sidecar(path, data):
    """Atomically write a sidecar, clearing a planted non-regular
    obstruction (symlink/FIFO/empty dir) at its path first. If the
    path is blocked by a non-empty directory, fall back to a unique
    sibling name instead of losing the sidecar (or crashing the
    quarantine/flush that needed it)."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            _remove_entry(path)
    except OSError:
        pass
    try:
        return atomic_write(path, data)
    except (OSError, MonitorError):
        fallback = "%s.%s" % (path, uuid.uuid4().hex[:8])
        return atomic_write(fallback, data)


def _claim_dead_dest(name):
    """Claim a unique dead-letter destination with O_EXCL so two
    concurrent quarantines cannot overwrite each other's event."""
    stem = name[:-5] if name.endswith(".json") else name
    for attempt in range(16):
        dest_name = name if attempt == 0 else "%s-%s.json" % (
            stem, uuid.uuid4().hex[:8])
        dest = os.path.join(DEAD, dest_name)
        try:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            continue
        os.close(fd)
        return dest
    raise MonitorError("cannot claim a dead-letter name for %s" % name)


def quarantine(path, reason):
    """Move a spool file to dead-letter with a reason sidecar.

    Non-regular entries (symlink/FIFO/device) are never moved or
    chmodded through: they are unlinked and replaced in dead-letter
    by a small placeholder recording what was there, so quarantine
    cannot be turned into chmod/utime on an arbitrary target. A
    non-empty directory named *.json is refused with a clear error
    (callers continue with the rest of the queue) instead of being
    recursively deleted or looping quota enforcement forever."""
    ensure_state()
    name = os.path.basename(path)
    try:
        st = os.lstat(path)
    except OSError:
        st = None
    if st is not None and stat.S_ISDIR(st.st_mode):
        if not _remove_entry(path):
            raise MonitorError(
                "spool entry %s is a non-empty directory; refusing "
                "to quarantine it recursively" % path)
        st = None
        kind = "empty-directory"
    else:
        kind = None
    dest = _claim_dead_dest(name)
    try:
        if st is not None and stat.S_ISREG(st.st_mode):
            os.replace(path, dest)
            fd = os.open(dest, os.O_RDONLY
                         | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd, 0o600)
                # Dead-letter retention runs from quarantine time,
                # not from the (possibly ancient) spool mtime.
                now = time.time()
                os.utime(dest, (now, now), follow_symlinks=False)
            finally:
                os.close(fd)
        else:
            if kind is None:
                kind = "missing" if st is None else (
                    "symlink" if stat.S_ISLNK(st.st_mode) else
                    "fifo" if stat.S_ISFIFO(st.st_mode)
                    else "non-regular")
            if st is not None and not _remove_entry(path):
                raise MonitorError(
                    "cannot remove non-regular spool entry %s" % path)
            atomic_write(dest, json.dumps(
                {"quarantinedNonRegular": kind,
                 "original": name}).encode())
    except BaseException:
        # Do not leave the empty claimed placeholder behind on
        # failure unless the event actually landed there.
        try:
            if os.path.getsize(dest) == 0:
                remove_quiet(dest)
        except OSError:
            pass
        raise
    _remove_entry(path + ".attempts")
    meta = {"reason": reason, "quarantined_at": int(time.time()),
            "original": name}
    _write_sidecar(dest + ".reason.json",
                   json.dumps(meta, sort_keys=True).encode())
    return dest


def _quarantine_or_warn(path, reason):
    """Quarantine, warning instead of crashing the caller (flush /
    cleanup / quota) when one poison entry cannot be moved. The
    rest of the queue still progresses."""
    try:
        quarantine(path, reason)
        return True
    except (OSError, MonitorError) as e:
        warn("cannot quarantine %s: %s" % (path, e))
        return False


def enforce_spool_quota(incoming_bytes=0):
    """Bound queued files/bytes: oldest events move to dead-letter
    (preserved, with a quota reason) until the incoming event fits.
    Stops instead of looping when the oldest entry cannot be moved."""
    moved = 0
    attempted = set()
    while True:
        files, total = _spool_usage()
        if files + (1 if incoming_bytes else 0) <= SPOOL_MAX_FILES and \
                total + incoming_bytes <= SPOOL_MAX_BYTES:
            return moved
        entries = _spool_entries()
        if not entries:
            return moved
        oldest = entries[0][1]
        if oldest in attempted:
            return moved  # no progress possible; do not spin
        attempted.add(oldest)
        if not _quarantine_or_warn(
                oldest, "spool quota exceeded (%d files, %d bytes)"
                % (files, total)):
            return moved
        if os.path.lexists(oldest):
            return moved
        moved += 1


# --------------------------------------------------------------------------
# Orphan capture directories (.capture.*): quota + cleanup
# --------------------------------------------------------------------------

def _capture_owner_active(path, now):
    """True/False/None: live owner / dead owner / unknown (no or
    unreadable owner file). The wrapper writes ".owner" with
    "<pid> <proc-starttime> <epoch>" right after mktemp."""
    raw = read_regular_file(os.path.join(path, ".owner"), 4096)
    if raw is None:
        return None
    try:
        fields = raw.decode("utf-8", "replace").split()
        pid = int(fields[0])
        starttime = int(fields[1]) if len(fields) > 1 else None
    except (ValueError, IndexError):
        return None
    if pid <= 0:
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    if starttime:
        actual = _proc_starttime(pid)
        if actual is not None and actual != starttime:
            return False  # pid was recycled; owner is gone
    return True


def _capture_dir_size(path):
    total = 0
    try:
        names = os.listdir(path)
    except OSError:
        return 0
    for name in names:
        try:
            st = os.lstat(os.path.join(path, name))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            total += st.st_size
    return total


def _remove_capture_dir(path):
    """Remove one capture dir without following links or recursing
    into unknown subdirectories."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if not stat.S_ISDIR(st.st_mode):
        return _remove_entry(path)
    try:
        names = os.listdir(path)
    except OSError:
        return False
    for name in names:
        if not _remove_entry(os.path.join(path, name)):
            return False
    return _remove_entry(path)


def cleanup_captures(now=None):
    """Remove orphan .capture.* dirs and bound their count/bytes.

    A dir whose owner wrapper is still alive is an active capture
    and is never deleted for quota (a long command keeps its
    record); dead-owner dirs, ownerless dirs past a grace period,
    and dirs past the TTL are orphans. Quota pressure then removes
    the oldest remaining non-active dirs. Symlink/FIFO/file entries
    named .capture.* are unlinked, never followed."""
    now = time.time() if now is None else now
    ensure_state()
    removed = 0
    dirs = []
    for name in sorted(os.listdir(SPOOL)):
        if not name.startswith(".capture."):
            continue
        path = os.path.join(SPOOL, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            if now - st.st_mtime > CAPTURE_ORPHAN_GRACE_SECONDS \
                    and _remove_entry(path):
                removed += 1
            continue
        active = _capture_owner_active(path, now)
        age = now - st.st_mtime
        orphan = active is False \
            or (active is None and age > CAPTURE_ORPHAN_GRACE_SECONDS) \
            or age > CAPTURE_TTL_SECONDS
        if orphan:
            if _remove_capture_dir(path):
                removed += 1
                continue
        dirs.append((st.st_mtime, _capture_dir_size(path), path,
                     active is True))
    dirs.sort()
    total = sum(size for _m, size, _p, _a in dirs)
    count = len(dirs)
    for _mtime, size, path, active in dirs:
        if count <= CAPTURE_MAX_DIRS and total <= CAPTURE_MAX_BYTES:
            break
        if active:
            continue
        if _remove_capture_dir(path):
            removed += 1
            count -= 1
            total -= size
    return removed


def _cleanup_spool_locked(now):
    moved = purged = 0
    for name, path, st in _spool_entries():
        age = now - st.st_mtime
        if age > SPOOL_TTL_SECONDS or not stat.S_ISREG(st.st_mode):
            if _quarantine_or_warn(
                    path, "spool TTL exceeded (%ds)" % int(age)
                    if stat.S_ISREG(st.st_mode)
                    else "non-regular spool entry"):
                moved += 1
    moved += enforce_spool_quota()
    try:
        cleanup_captures(now)
    except (OSError, MonitorError) as e:
        warn("capture cleanup failed: %s" % e)
    # Orphans: attempt counters whose event is gone, stale atomic-
    # write temp files, stale wrapper config temp files.
    for name in os.listdir(SPOOL):
        path = os.path.join(SPOOL, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if name.endswith(".json.attempts") and not os.path.lexists(
                path[:-len(".attempts")]):
            _remove_entry(path)
        elif ".json.attempts." in name and now - st.st_mtime > \
                CAPTURE_ORPHAN_GRACE_SECONDS:
            _remove_entry(path)  # fallback sidecar from obstruction
        elif (name.startswith(".tmp-") or name.startswith(".config.")) \
                and now - st.st_mtime > (
                    3600 if name.startswith(".tmp-")
                    else CAPTURE_ORPHAN_GRACE_SECONDS):
            _remove_entry(path)
    # Dead-letter: orphan reason sidecars (their event is gone) are
    # removed, not counted forever against the quota; sidecars do
    # count toward the combined file/byte totals.
    dead_names = set()
    sidecars = []
    for name in os.listdir(DEAD):
        if name.endswith(".reason.json"):
            sidecars.append(name)
        elif not name.startswith(".tmp-"):
            dead_names.add(name)
    dead = []
    dead_sidecar_bytes = 0
    dead_sidecar_files = 0
    for name in sidecars:
        path = os.path.join(DEAD, name)
        base = name[:-len(".reason.json")]
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if base not in dead_names:
            _remove_entry(path)
            continue
        dead_sidecar_files += 1
        if stat.S_ISREG(st.st_mode):
            dead_sidecar_bytes += st.st_size
    for name in os.listdir(DEAD):
        if name.endswith(".reason.json"):
            continue
        path = os.path.join(DEAD, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if name.startswith(".tmp-"):
            if now - st.st_mtime > 3600:
                _remove_entry(path)
            continue
        if stat.S_ISREG(st.st_mode):
            dead.append((st.st_mtime, st.st_size, path))
        else:
            _remove_entry(path)  # planted symlink/FIFO/empty dir
    dead.sort()
    dead_total = sum(size for _m, size, _p in dead) \
        + dead_sidecar_bytes
    spool_files, spool_bytes = _spool_usage()
    for mtime, size, path in dead:
        sidecar = path + ".reason.json"
        try:
            sidecar_st = os.lstat(sidecar)
            sidecar_size = sidecar_st.st_size \
                if stat.S_ISREG(sidecar_st.st_mode) else 0
            sidecar_files = 1
        except OSError:
            sidecar_size = 0
            sidecar_files = 0
        remaining_dead = len(dead) - purged
        if (now - mtime > DEAD_TTL_SECONDS
                or remaining_dead > DEAD_MAX_FILES
                or dead_total > DEAD_MAX_BYTES
                or spool_files + remaining_dead
                + max(0, dead_sidecar_files - purged)
                > TOTAL_MAX_FILES
                or spool_bytes + dead_total > TOTAL_MAX_BYTES):
            if _remove_entry(path):
                _remove_entry(sidecar)
                purged += 1
                dead_total -= size + sidecar_size
                dead_sidecar_files -= sidecar_files
    return moved, purged


def cleanup_spool(now=None, _locked=False):
    """TTL + quotas: stale queued events -> dead-letter; spool file/
    byte quota enforced oldest-first; dead-letter TTL/count/bytes
    and the combined spool+dead-letter total bounded by purging
    the oldest dead letters (with their reason sidecars); orphan
    attempt/reason sidecars, stale temp/config files and orphan
    capture dirs removed.

    Runs under the flush lock so it cannot race a flush delivering
    (or an enqueue quota-quarantining) the same event; when a flush
    already owns the lock, cleanup is skipped -- that flush runs
    cleanup itself. _locked is for flush_once, which already holds
    the lock."""
    now = time.time() if now is None else now
    ensure_state()
    if _locked:
        return _cleanup_spool_locked(now)
    lock = _FileLock(".flush.lock")
    if not lock.acquire():
        return 0, 0
    try:
        return _cleanup_spool_locked(now)
    finally:
        lock.release()


def enqueue_bytes(data, spawn_flush=True):
    """Validate, cap and atomically queue one event. Returns its path."""
    ensure_state()
    try:
        event = json.loads(data.decode("utf-8"))
    except Exception as e:
        raise MonitorError("refusing to queue invalid JSON event: %s" % e)
    etype = validate_event_obj(event)
    if etype in CONTROL_EVENT_TYPES:
        raise MonitorError(
            "%s events are sent synchronously, never queued" % etype)
    _event, encoded = truncate_event(event)
    if len(encoded) > SPOOL_MAX_BYTES:
        raise MonitorError("event exceeds spool byte quota")
    name = "%020d-%d-%s.json" % (time.time_ns(), os.getpid(),
                                 uuid.uuid4().hex[:8])
    # Quota enforcement quarantines the oldest events, so it must
    # not race a flush delivering one of them: take the flush lock
    # first (lock order flush -> spool everywhere). If a flush is
    # already running, skip quota this time -- that flush's cleanup
    # enforces it -- rather than delaying the caller or racing it.
    # The write itself is under the spool lock (bounded wait, clear
    # error on a symlink/FIFO lock path or a stuck holder).
    flush_lock = _FileLock(".flush.lock")
    have_flush = flush_lock.acquire()
    lock = _FileLock(".spool.lock", blocking=True)
    try:
        lock.acquire()
        try:
            if have_flush:
                enforce_spool_quota(len(encoded))
            path = atomic_write(os.path.join(SPOOL, name), encoded)
        finally:
            lock.release()
    finally:
        if have_flush:
            flush_lock.release()
    if spawn_flush:
        spawn_flush_process()
    return path


def spawn_flush_process():
    problem = _lock_path_problem(".flush.lock")
    if problem:
        warn(problem + "; event stays queued")
        return False
    try:
        # Detached, no inherited fds/pipes: the child must not hold
        # the caller's stdout/stderr, capture files or locks open.
        subprocess.Popen(
            [sys.executable, os.path.realpath(__file__), "flush"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
            close_fds=True)
        return True
    except OSError:
        return False


def _lock_path_problem(name):
    """Clear description when a lock path exists but is not a
    regular file (symlink/FIFO/directory/device), else None."""
    path = os.path.join(SPOOL, name)
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        return None
    kind = "symlink" if stat.S_ISLNK(st.st_mode) else \
        "FIFO" if stat.S_ISFIFO(st.st_mode) else \
        "directory" if stat.S_ISDIR(st.st_mode) else "non-regular file"
    return ("lock path %s is a %s, not a regular file; refusing to "
            "use it (remove it to restore monitoring)" % (path, kind))


class _FileLock:
    """flock held until release().

    Contention (another holder) is the only quiet False. A symlink/
    FIFO/directory lock path, a permission failure, or a blocking
    wait past LOCK_TIMEOUT_SECONDS raises MonitorError with a clear
    message: silently treating those as "another flush/daemon is
    on it" would stop delivery forever with no visible cause. The
    lock file is opened O_NOFOLLOW/O_NONBLOCK and fchmodded via
    its fd, so a planted link/FIFO cannot redirect or hang it."""

    def __init__(self, name, blocking=False, timeout=None):
        self.name = name
        self.path = os.path.join(SPOOL, name)
        self.blocking = blocking
        self.timeout = LOCK_TIMEOUT_SECONDS if timeout is None \
            else timeout
        self.fd = None

    def acquire(self):
        ensure_state()
        problem = _lock_path_problem(self.name)
        if problem:
            raise MonitorError(problem)
        deadline = time.monotonic() + self.timeout
        for _attempt in range(4):
            flags = os.O_RDWR | os.O_CREAT \
                | getattr(os, "O_NOFOLLOW", 0) \
                | getattr(os, "O_NONBLOCK", 0)
            try:
                fd = os.open(self.path, flags, 0o600)
            except OSError as e:
                problem = _lock_path_problem(self.name)
                raise MonitorError(problem or
                                   "cannot open lock %s: %s"
                                   % (self.path, e))
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise MonitorError(
                        _lock_path_problem(self.name)
                        or "lock path %s is not a regular file"
                        % self.path)
                try:
                    os.fchmod(fd, 0o600)
                except OSError as e:
                    raise MonitorError(
                        "cannot chmod 600 lock %s: %s"
                        % (self.path, e))
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX
                                    | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if not self.blocking:
                            os.close(fd)
                            return False  # genuine contention
                        if time.monotonic() >= deadline:
                            os.close(fd)
                            raise MonitorError(
                                "timed out after %.1fs waiting for "
                                "lock %s (another process holds it)"
                                % (self.timeout, self.path))
                        time.sleep(0.02)
                    except OSError as e:
                        raise MonitorError(
                            "cannot flock %s: %s" % (self.path, e))
                # The path must still name the inode we locked; a
                # replaced lock file would not exclude anyone.
                try:
                    path_st = os.lstat(self.path)
                except OSError:
                    path_st = None
                if path_st is None or \
                        (path_st.st_dev, path_st.st_ino) != \
                        (st.st_dev, st.st_ino):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)
                    continue
                self.fd = fd
                return True
            except BaseException:
                if self.fd is None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise
        raise MonitorError(
            "lock %s kept being replaced; refusing to proceed"
            % self.path)

    def release(self):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()
        return False


def _record_server_error_attempt(path):
    """Increment the HTTP-5xx attempt counter sidecar for one queued
    event; returns the new count. The sidecar is not a .json file, so
    it is never mistaken for a queued event."""
    sidecar = path + ".attempts"
    raw = read_regular_file(sidecar, 64)
    try:
        count = int((raw or b"0").decode("ascii", "replace").strip() or 0)
    except ValueError:
        count = 0
    count += 1
    try:
        written = _write_sidecar(sidecar, ("%d\n" % count).encode())
        if written != sidecar:
            # Persisted only under a fallback name: the next flush
            # would read the blocked canonical path and reset the
            # counter, looping forever. Quarantine instead.
            return MAX_SERVER_ERROR_ATTEMPTS
    except (OSError, MonitorError):
        # The counter cannot be persisted (e.g. a non-empty
        # directory blocks every sidecar name): report the cap so
        # the poison event is quarantined instead of retrying --
        # and resetting its counter -- forever.
        return MAX_SERVER_ERROR_ATTEMPTS
    return count


def flush_once(deadline=None):
    """Deliver queued events in order. Corrupt/poison events are
    quarantined and do not block the queue; permanent server
    rejections (400/409/413/422) quarantine that one event and the
    queue moves on; network/auth/block/429/503 failures stop the pass
    and keep the remainder queued; other HTTP 5xx failures are retried
    with daemon backoff but quarantined to dead-letter after
    MAX_SERVER_ERROR_ATTEMPTS so one poison event cannot hang the
    ordered queue forever. Delivery continues while the local
    reconnection block is recorded. Only one flush runs at a time
    (flock).
    Returns True when the queue drained (or another flush is already
    handling it). One pass is bounded by FLUSH_DEADLINE_SECONDS so
    a slow server cannot pin the daemon; the remainder stays
    queued. An invalid (symlink/FIFO) flush lock raises a clear
    MonitorError instead of silently pretending another flush is
    handling the queue forever."""
    ensure_state()
    lock = _FileLock(".flush.lock")
    if not lock.acquire():
        return True  # another flush is on it (genuine contention)
    pass_deadline = time.monotonic() + FLUSH_DEADLINE_SECONDS
    if deadline is not None:
        pass_deadline = min(pass_deadline, deadline)
    deadline = pass_deadline
    try:
        cleanup_spool(_locked=True)
        # Flushing continues while blocked: the server accepts and
        # confirms events with blocked:true, and .blocked is left
        # untouched. Only an authoritative blocked signal (older
        # server 423 with protocol body) stops the pass and keeps
        # the remainder queued; a bare 423 claim tries the next
        # endpoint and likewise leaves events queued on failure.
        for _pass in range(16):
            names = _spool_files()
            if not names:
                return True
            progressed = False
            for name in names:
                if time.monotonic() >= deadline:
                    return False  # remainder stays queued
                path = os.path.join(SPOOL, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    # Symlink/FIFO/device: never open it (a FIFO would
                    # hang flush; a symlink could point anywhere).
                    progressed = _quarantine_or_warn(
                        path, "non-regular spool entry") or progressed
                    continue
                if st.st_size > 16 * 1024 * 1024:
                    progressed = _quarantine_or_warn(
                        path, "event exceeds 16 MiB hard limit") \
                        or progressed
                    continue
                data = read_regular_file(path, 16 * 1024 * 1024)
                if data is None:
                    continue
                try:
                    event = json.loads(data.decode("utf-8"))
                    etype = validate_event_obj(event)
                except Exception as e:
                    progressed = _quarantine_or_warn(
                        path, "corrupt event: %s" % e) or progressed
                    continue
                if etype in CONTROL_EVENT_TYPES:
                    progressed = _quarantine_or_warn(
                        path, "stale control event %s" % etype) \
                        or progressed
                    continue
                if etype not in KNOWN_EVENT_TYPES:
                    progressed = _quarantine_or_warn(
                        path, "unknown event type %r" % etype) \
                        or progressed
                    continue
                try:
                    _event, encoded = truncate_event(event)
                except MonitorError as e:
                    progressed = _quarantine_or_warn(
                        path, str(e)) or progressed
                    continue
                if encoded != data:
                    # Rewrite only the exact inode we read; if it
                    # was replaced meanwhile, leave the new file
                    # for the next pass instead of clobbering it.
                    try:
                        now_st = os.lstat(path)
                    except OSError:
                        continue
                    if (now_st.st_dev, now_st.st_ino) != \
                            (st.st_dev, st.st_ino):
                        continue
                    atomic_write(path, encoded)
                    st = os.lstat(path)
                try:
                    post_detailed(encoded, deadline=deadline)
                except BlockedError:
                    return False  # authoritative block; keep queued
                except HttpStatusError as e:
                    # Only a protocol-shaped error body is a server
                    # verdict: a bare 400/500 page from a wrong
                    # service or captive portal neither quarantines
                    # the event nor counts toward the 5xx cap.
                    if e.status in (400, 409, 413, 422) \
                            and _valid_error_body(e.body):
                        progressed = _quarantine_or_warn(
                            path, "server rejected event: %s" % e) \
                            or progressed
                        continue
                    if 500 <= e.status <= 599 and e.status != 503 \
                            and _valid_error_body(e.body):
                        attempts = _record_server_error_attempt(path)
                        if attempts >= MAX_SERVER_ERROR_ATTEMPTS:
                            progressed = _quarantine_or_warn(
                                path,
                                "server kept answering HTTP %d after "
                                "%d attempts" % (e.status, attempts)) \
                                or progressed
                            continue
                    return False  # auth/404/429/503/5xx: retry later
                except Exception:
                    return False  # network/config: retry later
                # Remove only the inode we delivered; a same-name
                # replacement is a different event.
                try:
                    now_st = os.lstat(path)
                    same = (now_st.st_dev, now_st.st_ino) == \
                        (st.st_dev, st.st_ino)
                except OSError:
                    same = False
                if same:
                    remove_quiet(path)
                    _remove_entry(path + ".attempts")
                progressed = True
            if not progressed:
                return queued() == 0
            # Loop again: events may have arrived during this pass.
        return queued() == 0
    finally:
        lock.release()


# --------------------------------------------------------------------------
# Daemon: flock singleton, PID identity, per-subsystem backoff
# --------------------------------------------------------------------------

def _proc_starttime(pid):
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            # comm may contain spaces/parens; fields after the last ")".
            rest = f.read().rsplit(b")", 1)[1].split()
        return int(rest[19])  # field 22 overall (starttime)
    except Exception:
        return None


def _proc_cmdline(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return [p.decode("utf-8", "replace")
                    for p in f.read().split(b"\0") if p]
    except OSError:
        return []


def daemon_pid_path():
    return os.path.join(SPOOL, ".daemon.pid")


def write_daemon_pid():
    info = {"pid": os.getpid(),
            "starttime": _proc_starttime(os.getpid()),
            "script": os.path.realpath(__file__),
            "started": int(time.time())}
    atomic_write(daemon_pid_path(), json.dumps(info).encode())
    return info


def daemon_alive():
    """True only if the PID file names a live process that really is
    this script's daemon (same starttime + cmdline), so a recycled PID
    belonging to an unrelated process is never trusted."""
    raw = read_regular_file(daemon_pid_path(), 65536)
    if raw is None:
        return False
    try:
        info = json.loads(raw.decode("utf-8", "replace").strip())
        pid = int(info["pid"])
        starttime = info.get("starttime")
        script = info.get("script", "")
    except Exception:
        return False  # legacy/garbage PID file: not an identity
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    if starttime is not None and _proc_starttime(pid) != starttime:
        return False
    cmdline = _proc_cmdline(pid)
    if cmdline:
        joined = " ".join(cmdline)
        if "daemon" not in cmdline:
            return False
        if script and script not in joined and \
                os.path.basename(script) not in joined:
            return False
    return True


def ensure_daemon():
    if daemon_alive():
        return True
    problem = _lock_path_problem(".daemon.lock") or \
        _lock_path_problem(".flush.lock")
    if problem:
        warn(problem + "; daemon not started")
        return False
    try:
        subprocess.Popen(
            [sys.executable, os.path.realpath(__file__), "daemon"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
            close_fds=True)
        return True
    except OSError:
        return False


def connected_fresh(now=None):
    """True when .connected is a regular file refreshed within
    CONNECTED_TTL_SECONDS. The wrapper rewrites it on connect, the
    daemon/wrapper refresh it only after verifying the stored target
    is still ADB state "device", and recording the reconnection
    block never deletes it; a stale flag (external
    disconnect, reboot, daemon restart days later) is removed so
    presence does not claim a connection nobody has verified, and a
    symlink/FIFO flag is removed rather than followed."""
    path = os.path.join(SPOOL, ".connected")
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        remove_quiet(path)
        return False
    now = time.time() if now is None else now
    stamp = st.st_mtime
    raw = read_regular_file(path, 4096)
    if raw:
        lines = raw.decode("utf-8", "replace").splitlines()
        if len(lines) > 1:
            try:
                stamp = float(lines[1].strip())
            except ValueError:
                pass
    if now - stamp > CONNECTED_TTL_SECONDS or stamp > now + 3600:
        remove_quiet(path)
        return False
    return True


def connected_path():
    return os.path.join(SPOOL, ".connected")


def _valid_host_or_serial(host):
    """Hostname or adb serial/mDNS name: dot-separated labels of
    letters/digits/underscore/hyphens, no label starting or ending
    with a hyphen or empty; an all-numeric dotted name must be a
    real IPv4 literal. Mirrored by valid_target_shell() in the
    wrapper (the fallback when send.py is unavailable)."""
    if not host or len(host) > 253:
        return False
    if all(c in "0123456789." for c in host):
        try:
            ipaddress.IPv4Address(host)
            return True
        except ValueError:
            return False
    for label in host.split("."):
        if not label or label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[A-Za-z0-9_-]+", label):
            return False
    return True


def _valid_port(text):
    # ASCII digits only, at most 5: str.isdigit()/int() would
    # accept Unicode digits the shell parser rejects, and int()
    # on a thousands-of-digits port raises instead of rejecting.
    return bool(text) and len(text) <= 5 \
        and all(c in "0123456789" for c in text) \
        and 1 <= int(text) <= 65535


def valid_adb_target(target):
    """A stored/-s ADB target safe to pass as one argv value to
    adb -s: serial, hostname, host:port, [IPv6] or [IPv6]:port
    (zone id allowed), or mDNS service name. No whitespace/control/
    bidi characters, no leading dash, no bogus port, no unbracketed
    IPv6 (ambiguous with host:port; adb serials bracket it)."""
    if not target or not isinstance(target, str) \
            or len(target) > 255 or target.startswith("-"):
        return False
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F
           or 0xD800 <= ord(c) <= 0xDFFF for c in target) \
            or _has_bidi_format(target):
        return False
    if target.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]{1,5}))?", target)
        if not match:
            return False
        addr, port = match.groups()
        try:
            ip = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            return False
        if ip.version != 6:
            return False
        if "%" in addr and not re.match(
                r"^[A-Za-z0-9_.-]+$", addr.split("%", 1)[1]):
            return False
        return port is None or _valid_port(port)
    if "[" in target or "]" in target:
        return False
    if target.count(":") == 1:
        host, port = target.rsplit(":", 1)
        return _valid_host_or_serial(host) and _valid_port(port)
    if ":" in target:
        return False  # bare IPv6 is not an adb serial target
    return _valid_host_or_serial(target)


def normalize_connect_target(target, default_port=5555):
    """Canonical host:port / [IPv6]:port for `adb connect`, or None
    for a bogus target. A bare IPv6 address is bracketed and a
    missing port defaults to 5555, matching adb connect itself, so
    the stored .connected target is the serial adb actually uses."""
    if not target or not isinstance(target, str):
        return None
    target = target.strip()
    if target.startswith("["):
        if not valid_adb_target(target):
            return None
        return target if re.search(r"\]:[0-9]+$", target) \
            else "%s:%d" % (target, default_port)
    if target.count(":") >= 2:
        # Bare IPv6 literal (optionally with a zone id).
        try:
            ip = ipaddress.ip_address(target.split("%", 1)[0])
        except ValueError:
            return None
        if ip.version != 6:
            return None
        return "[%s]:%d" % (target, default_port)
    if not valid_adb_target(target):
        return None
    if ":" in target or target.endswith("._tcp"):
        # host:port already, or an mDNS service name whose serial
        # is the name itself (no port to append).
        return target
    return "%s:%d" % (target, default_port)


def normalize_disconnect_target(target, default_port=5555):
    """Canonical target for `adb disconnect`, normalized exactly
    like connect: a missing port defaults to 5555 (127.0.0.1 ->
    127.0.0.1:5555, [::1] -> [::1]:5555, phone.local ->
    phone.local:5555, bare IPv6 bracketed), so it compares equal
    to the .connected target stored at connect time and the flag
    is cleared. An empty target is adb's disconnect-everything:
    it normalizes to "" (clear .connected). None for a bogus
    target (never clears a stored target it cannot name)."""
    if target is None or (isinstance(target, str)
                           and not target.strip()):
        return ""
    return normalize_connect_target(target, default_port)


def valid_reconnect_target(subcommand, target):
    """Syntax check for a reconnection subcommand's target, applied
    before the gate so a bogus target cannot consume an
    allow_connect (lifting the block) and then simply fail in adb,
    and cannot be written to .connected."""
    target = target or ""
    if subcommand == "connect":
        return normalize_connect_target(target) is not None
    if subcommand == "pair":
        # Pairing needs the explicit host:port from the phone (or
        # an mDNS pairing service name).
        return valid_adb_target(target) and (
            target.endswith("._tcp")
            or bool(re.search(r"\]:[0-9]+$", target))
            or (target.count(":") == 1 and not target.startswith("[")))
    if subcommand == "tcpip":
        return _valid_port(target)
    if subcommand == "reconnect":
        # adb reconnect [offline|device]: no host target at all.
        return target in ("", "offline", "device")
    return True


def parse_adb_argv(argv):
    """Find the real adb subcommand past global options (mirrors the
    wrapper parser exactly, including attached/separate/=value
    forms and unknown options never consuming the next token):
    returns (subcommand, sub_target, serial)."""
    args = list(argv or [])
    subcommand = ""
    serial = ""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            i += 1
            if i < len(args):
                subcommand = args[i]
            break
        if arg in ("-h", "--help", "--version"):
            break
        if arg in ("-a", "-d", "-e", "--exit-on-write-error",
                   "--no-reconnect"):
            i += 1
            continue
        if arg in ("-s", "-t", "-H", "-P", "-L", "--one-device",
                   "--host", "--port", "--serial", "--transport-id",
                   "--socket"):
            if arg in ("-s", "--serial", "--one-device") \
                    and i + 1 < len(args):
                serial = args[i + 1]
            i += 2
            continue
        if re.match(r"--(one-device|host|port|serial|transport-id"
                    r"|socket)=", arg):
            if arg.startswith(("--serial=", "--one-device=")):
                serial = arg.split("=", 1)[1]
            i += 1
            continue
        if re.fullmatch(r"-[ade]*[stHPL]", arg):
            if arg.endswith("s") and i + 1 < len(args):
                serial = args[i + 1]
            i += 2
            continue
        if re.match(r"-[stHPL]", arg) or \
                re.match(r"-[ade]*[stHPL]", arg):
            match = re.fullmatch(r"-[ade]*s(.+)", arg, re.DOTALL)
            if match:
                serial = match.group(1)
            i += 1
            continue
        if re.fullmatch(r"-[ade]+", arg):
            i += 1
            continue
        if arg.startswith("-"):
            i += 1  # unknown option: never consume the next token
            continue
        subcommand = arg
        break
    sub_target = ""
    if subcommand and i + 1 < len(args) \
            and not args[i + 1].startswith("-"):
        sub_target = args[i + 1]
    return subcommand, sub_target, serial


def read_connected_target(now=None):
    """Stored .connected target when the flag is fresh and the
    target is well-formed; "" otherwise (a malformed flag is
    removed rather than trusted)."""
    if not connected_fresh(now):
        return ""
    raw = read_regular_file(connected_path(), 4096)
    lines = (raw or b"").decode("utf-8", "replace").splitlines()
    target = lines[0].strip() if lines else ""
    if not valid_adb_target(target):
        remove_quiet(connected_path())
        return ""
    return target


def _connected_stamp():
    """(target, verified_epoch) from .connected, ("", 0) if absent
    or malformed. Does not delete anything."""
    raw = read_regular_file(connected_path(), 4096)
    if not raw:
        return "", 0.0
    lines = raw.decode("utf-8", "replace").splitlines()
    target = lines[0].strip() if lines else ""
    if not valid_adb_target(target):
        return "", 0.0
    stamp = 0.0
    if len(lines) > 1:
        try:
            stamp = float(lines[1].strip())
        except ValueError:
            stamp = 0.0
    # No stamp line = never verified by this client (legacy/manual
    # flag): not a cache hit, however fresh the file mtime is.
    return target, stamp


def write_connected(target):
    if not valid_adb_target(target or ""):
        raise MonitorError("refusing to store bogus ADB target %r"
                           % (target,))
    ensure_state()
    write_flag(connected_path(),
               "%s\n%d\n" % (target, int(time.time())))


def remove_connected():
    return remove_quiet(connected_path())


def _run_adb(args, timeout=None):
    """Run the configured adb binary directly (never through the
    wrapper, so verification is not itself a monitored command).
    Returns (rc, stdout, stderr) or None when adb cannot be run or
    times out -- inconclusive, not proof of disconnection. The
    default timeout is short: verification runs after a wrapper
    command (adb server already up) and must not add seconds of
    latency to every command."""
    refresh_config()
    try:
        proc = subprocess.run(
            [ADB_BIN] + list(args), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=VERIFY_ADB_TIMEOUT_SECONDS if timeout is None
            else timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (proc.returncode,
            proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"))


def adb_device_state(target):
    """True when adb reports target in state "device", False when
    adb definitively reports another state or no such device, None
    when verification itself is inconclusive (adb missing, timeout,
    unparseable answer). Uses adb get-state first; the adb devices
    list is only a fallback when get-state actually ran but gave no
    definitive answer -- never a second stacked timeout after a
    get-state timeout/missing binary."""
    if not valid_adb_target(target):
        return False
    result = _run_adb(["-s", target, "get-state"])
    if result is None:
        return None
    _rc, out, err = result
    state = out.strip().splitlines()[0].strip() if out.strip() else ""
    if state == "device":
        return True
    if state in ("offline", "unauthorized", "bootloader", "recovery",
                 "sideload", "host", "unknown"):
        return False
    lowered = (out + "\n" + err).lower()
    if "not found" in lowered or "no devices" in lowered \
            or "device offline" in lowered \
            or "unauthorized" in lowered:
        return False
    result = _run_adb(["devices"])
    if result is not None and result[0] == 0:
        for line in result[1].splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == target:
                return parts[1] == "device"
        if "List of devices attached" in result[1]:
            return False  # adb answered; target is not attached
    return None


def verify_connected(target=None, max_age=None):
    """Verify the given (or stored) ADB target is state "device".

    A target verified within VERIFY_CACHE_SECONDS is trusted from
    the .connected stamp without running adb again (the stamp is
    not refreshed by a cache hit, so verification still happens at
    least that often): this keeps per-command wrapper latency at
    one python startup instead of an adb round-trip every time.
    On "device", (re)create/refresh .connected -- including when
    the flag was absent, which is how presence resumes after an
    ordinary wrapper command to a reconnected target while the
    reconnection block is still on. On a definitive non-device
    answer, remove .connected so no presence is claimed. When
    verification is inconclusive, create nothing and keep any
    existing flag. max_age=0 forces a fresh adb check."""
    refresh_config()
    if not target:
        target = read_connected_target()
    if not valid_adb_target(target or ""):
        return False
    cache_age = VERIFY_CACHE_SECONDS if max_age is None else max_age
    if cache_age > 0:
        cached_target, stamp = _connected_stamp()
        age = time.time() - stamp
        if cached_target == target and 0 <= age <= cache_age:
            return True
    state = adb_device_state(target)
    if state is True:
        try:
            write_connected(target)
        except (OSError, MonitorError):
            return False
        return True
    if state is False and read_connected_target() == target:
        remove_connected()
    return False


class Backoff:
    """Exponential backoff with jitter, reset on success."""

    def __init__(self, base, cap):
        self.base = base
        self.cap = cap
        self.failures = 0
        self.next_at = 0.0

    def due(self, now):
        return now >= self.next_at

    def success(self, now, interval):
        self.failures = 0
        self.next_at = now + interval

    def failure(self, now, jitter=True):
        self.failures += 1
        delay = min(self.cap, self.base * (2 ** (self.failures - 1)))
        if jitter:
            delay *= 1.0 + random.uniform(0, 0.2)
        self.next_at = now + delay
        return delay


def daemon():
    ensure_state()
    lock = _FileLock(".daemon.lock")
    if not lock.acquire():
        return 0  # another daemon already owns the spool
    pid_info = write_daemon_pid()
    stop = {"flag": False}

    def _stop(signum, _frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    flush_bo = Backoff(3, 60)
    presence_bo = Backoff(3, 60)
    blocked_bo = Backoff(3, 60)
    identity_bo = Backoff(5, 300)
    last_activity = time.monotonic()
    last_cleanup = 0.0
    identity_marker_seen = _identity_marker_exists()
    verified_target = ""
    verified_at = 0.0
    try:
        while not stop["flag"]:
            now = time.monotonic()
            # Total HTTP budget for this cycle (identity + flush +
            # blocked poll + presence), on top of each operation's
            # own deadline, so a hanging server/DNS cannot pin the
            # daemon loop indefinitely.
            cycle_deadline = now + 45.0
            if now - last_activity > DAEMON_IDLE_SECONDS:
                break
            if refresh_config():
                # Identity/endpoint/token config changed under the
                # daemon: re-check identity soon, not in an hour.
                identity_bo.next_at = min(identity_bo.next_at, now + 5)
            marker_now = _identity_marker_exists()
            if identity_marker_seen and not marker_now:
                # Marker dropped externally (identity-reset command, or
                # a reset signal seen by a flush subprocess).
                identity_bo.next_at = min(identity_bo.next_at, now)
            identity_marker_seen = marker_now
            if now - last_cleanup > 3600:
                last_cleanup = now
                try:
                    cleanup_spool()
                except Exception as e:
                    warn("spool cleanup failed: %s" % e)
            target = read_connected_target()
            connected = bool(target)
            pending = queued()
            if connected:
                # Presence keeps a connected session alive; a stuck
                # queue alone does not pin the daemon forever -- the
                # next enqueue/flush respawns it.
                last_activity = now
            # While blocked the daemon only flushes the spool and
            # polls GET /blocked: no ADB probe, no presence, no
            # identity, and .blocked is not cleared. After
            # unblocking, presence/identity are only sent while the
            # stored ADB target verifies as state
            # "device" (adb get-state/devices); a definitive
            # non-device answer removes .connected and no presence
            # is claimed, an inconclusive check keeps the flag and
            # retries soon.
            verified = False
            # While blocked, never probe ADB or send presence: probing
            # (get-state/devices) can resurrect the transport the user
            # just disconnected, and presence would mark Connected.
            if is_blocked_local():
                connected = False
            if connected and (presence_bo.due(now)
                              or identity_bo.due(now)):
                verified = verify_connected(target)
                if not verified:
                    target = read_connected_target()
                    connected = bool(target)
            elif connected:
                verified = verified_target == target \
                    and now - verified_at < 20
            if verified:
                verified_target = target
                verified_at = now
                last_activity = now
            # Identity (own backoff; invalid media retries rarely).
            # A server-signalled identity reset (in-app reset, seen on
            # any response) makes it due now, not in an hour. The
            # daemon sends identity only while ADB is verified
            # connected, so an identity event marking the agent
            # connected on the phone is never a false claim; the
            # manual `send.py identity` command sends immediately.
            if _identity_reset_signalled or _identity_requested_signalled:
                globals()["_identity_reset_signalled"] = False
                globals()["_identity_requested_signalled"] = False
                identity_bo.next_at = min(identity_bo.next_at, now)
            if identity_bo.due(now):
                if not verified:
                    identity_bo.next_at = now + 15
                else:
                    try:
                        status = send_identity(
                            deadline=cycle_deadline)
                        if status == "rejected_invalid":
                            warn("identity rejected as invalid by "
                                 "the server; retrying rarely")
                            identity_bo.failure(now)
                            identity_bo.next_at = now + max(
                                identity_bo.next_at - now, 300)
                        elif status in ("ignored_opt_out", "unconfirmed"):
                            # Not delivered: retry soon so enabling
                            # the opt-in in Settings takes effect
                            # promptly.
                            identity_bo.success(
                                now, IDENTITY_IGNORED_RETRY_SECONDS)
                        else:
                            identity_bo.success(now, 3600)
                    except BlockedError:
                        # Authoritative blocked signal: back off,
                        # keep monitoring; never busy-loop.
                        identity_bo.failure(now)
                    except (ValueError, OSError) as e:
                        warn("identity not sent: %s" % e)
                        identity_bo.failure(now)
                        identity_bo.next_at = now + max(
                            identity_bo.next_at - now, 300)
                    except Exception:
                        identity_bo.failure(now)
            # Spool flush (also while blocked).
            if pending and flush_bo.due(now):
                before = pending
                try:
                    ok = flush_once(deadline=cycle_deadline)
                except Exception as e:
                    # e.g. a symlink/FIFO flush lock: clear warning
                    # + backoff, never a silently dead daemon.
                    warn("spool flush failed: %s" % e)
                    ok = False
                after = queued()
                if after < before:
                    last_activity = now
                if ok:
                    flush_bo.success(now, 3)
                else:
                    flush_bo.failure(now)
            # Blocked poll: learns a block set on the phone and
            # clears .blocked only on an explicit not-blocked answer.
            if blocked_bo.due(now):
                state = poll_blocked(deadline=cycle_deadline)
                if state is None:
                    blocked_bo.failure(now)
                else:
                    blocked_bo.success(now, 15)
            # Presence heartbeat (never while blocked).
            if presence_bo.due(now):
                if not verified:
                    # Recheck soon: a wrapper command may recreate
                    # .connected for a reconnected target at any time.
                    presence_bo.next_at = now + 3
                else:
                    ok_ip, _err = validate_agent_ip(AGENT_IP)
                    if ok_ip:
                        try:
                            result = post_detailed(json.dumps({
                                "id": uuid.uuid4().hex, "commandId": "",
                                "ts": time.strftime("%F %T"),
                                "epoch": int(time.time()),
                                "type": "presence", "command": AGENT_IP,
                                "output": "", "exit": 0}).encode(),
                                deadline=cycle_deadline)
                            if result.json().get(
                                    "agentIpAccepted") is False:
                                warn("presence delivered but the "
                                     "server did not accept "
                                     "ADB_AGENT_MONITOR_AGENT_IP %r"
                                     % AGENT_IP)
                            presence_bo.success(now, 15)
                        except BlockedError:
                            presence_bo.failure(now)
                        except Exception:
                            presence_bo.failure(now)
                    else:
                        presence_bo.success(now, 15)
            _daemon_sleep([flush_bo.next_at, presence_bo.next_at,
                           blocked_bo.next_at, identity_bo.next_at], stop)
    finally:
        # Remove the PID file only if it is still ours.
        try:
            raw = read_regular_file(daemon_pid_path(), 65536)
            current = json.loads(raw.decode("utf-8")) if raw else {}
            if current.get("pid") == pid_info["pid"] and \
                    current.get("starttime") == pid_info["starttime"]:
                remove_quiet(daemon_pid_path())
        except Exception:
            pass
        lock.release()
    return 0


def _daemon_sleep(deadlines, stop):
    now = time.monotonic()
    wake = min([d for d in deadlines if d > now] or [now + 3])
    delay = min(3.0, max(0.05, wake - now))
    end = now + delay
    while not stop["flag"] and time.monotonic() < end:
        time.sleep(min(0.2, max(0.0, end - time.monotonic())))


# --------------------------------------------------------------------------
# Reconnection gate (wrapper): allow_connect confirmed before reconnect
# --------------------------------------------------------------------------

def gate(force, argv):
    """Return 0 = proceed, 10 = blocked, 11 = unconfirmed/bogus.

    Fail-closed in every direction: a reconnection proceeds only
    on an explicit server confirmation that the block is off.
    Without force that is a protocol-shaped GET /blocked answer
    {"ok": true, "blocked": false}; a 423 with its authenticated
    protocol body {"ok": false, "blocked": true} blocks (and
    records .blocked), a bare 423/blocked:true claim from an
    unauthenticated endpoint records nothing and the other
    endpoints are tried, and *no* authoritative answer (server
    unreachable, bare 200/423, wrong service) also refuses --
    the absence of a local .blocked flag
    is not permission, since the block may have been set on the
    phone while this client was offline and .blocked simply never
    got recorded here. With force (wrapper passes it only for
    FORCE exactly "1"): allow_connect is posted synchronously and
    .blocked is deleted only after explicit confirmation: HTTP
    200 with {"allowConnect": "accepted"|"duplicate",
    "blocked": false, ...} AND a follow-up GET /blocked answering
    the explicit not-blocked body on the same endpoint, both
    inside one operation deadline. A bogus reconnection target
    (connect/pair/tcpip/reconnect syntax) is refused before any
    of that, so it cannot consume an allow_connect and lift the
    block only to fail inside adb."""
    ensure_state()
    subcommand, sub_target, _serial = parse_adb_argv(argv)
    if subcommand in ("connect", "pair", "tcpip", "reconnect") \
            and not valid_reconnect_target(subcommand, sub_target):
        print("adb-agent-monitor: refusing reconnection with bogus "
              "%s target %r; not reconnecting."
              % (subcommand, sub_target), file=sys.stderr)
        return 11
    if force:
        deadline = _operation_deadline()
        safe_argv, _b64 = _json_safe_argv(argv)
        payload = {"id": uuid.uuid4().hex, "commandId": "",
                   "ts": time.strftime("%F %T"), "epoch": int(time.time()),
                   "type": "allow_connect",
                   "command": shlex.join(safe_argv), "argv": safe_argv,
                   "output": "", "exit": 0}
        try:
            result = post_detailed(json.dumps(payload).encode(),
                                   deadline=deadline)
        except BlockedError:
            print("adb-agent-monitor: server still reports the block; "
                  "not reconnecting.", file=sys.stderr)
            return 10
        except (HttpStatusError, InvalidResponseError) as e:
            rejection = _allow_rejection(e.status, e.body)
            if rejection is not None:
                # Authenticated, explicit rejection. Record the
                # block only when the body says it is on (a stale/
                # future rejection can also arrive unblocked).
                if rejection.get("blocked") is True:
                    set_blocked()
                print("adb-agent-monitor: server rejected allow_connect "
                      "(%s); not reconnecting."
                      % rejection.get("allowConnect"), file=sys.stderr)
                return 10
            print("adb-agent-monitor: allow_connect was not confirmed "
                  "by the server (%s); keeping the local block and not "
                  "reconnecting." % e, file=sys.stderr)
            return 11
        except Exception as e:
            print("adb-agent-monitor: allow_connect was not confirmed "
                  "by the server (%s); keeping the local block and not "
                  "reconnecting." % e, file=sys.stderr)
            return 11
        body = result.json()
        confirmed, detail = _delivery_confirmed(body, "allow_connect")
        if not confirmed:
            print("adb-agent-monitor: allow_connect answer did not "
                  "explicitly confirm the unblock (%s); keeping the "
                  "local block and not reconnecting." % detail,
                  file=sys.stderr)
            return 11
        # Confirm on the endpoint that just answered: it must also
        # explicitly report not-blocked. Anything else keeps the
        # existing .blocked and refuses; only an authoritative
        # blocked signal (423/200 with the consistent protocol
        # body) records a block -- a bare 423/blocked:true claim
        # here neither sets .blocked nor counts as the block
        # still being on, it is simply unconfirmed.
        try:
            check = _request(_blocked_url(result.endpoint),
                             method="GET", deadline=deadline)
            _note_identity_reset(check.headers, check.body,
                                 check.status)
        except Exception as e:
            print("adb-agent-monitor: /blocked confirmation failed "
                  "(%s); keeping the local block and not reconnecting."
                  % e, file=sys.stderr)
            return 11
        if _blocked_signal(check.status, check.body) is not None:
            set_blocked()
            print("adb-agent-monitor: /blocked still reports the block "
                  "after allow_connect; not reconnecting.",
                  file=sys.stderr)
            return 10
        check_body = _consistent_protocol_body(check.status,
                                               check.body)
        if check.status != 200 or check_body is None \
                or check_body.get("ok") is not True \
                or check_body.get("blocked") is not False:
            print("adb-agent-monitor: /blocked did not explicitly "
                  "confirm the unblock; keeping the local block and "
                  "not reconnecting.", file=sys.stderr)
            return 11
        clear_blocked()
        _remember_endpoint(result.endpoint)
        return 0
    state = poll_blocked()
    if state is False:
        return 0
    if state is True:
        return 10
    print("adb-agent-monitor: the server did not confirm that "
          "reconnection is allowed (unreachable or unconfirmed "
          "answer); failing closed and not reconnecting%s."
          % ("; a local block is recorded" if is_blocked_local()
             else " even though no local block is recorded"),
          file=sys.stderr)
    return 11


# --------------------------------------------------------------------------
# Binary detection, event emission, forge-resistant log
# --------------------------------------------------------------------------

def looks_binary(data):
    """Broad binary detection over a sample: NUL bytes, invalid UTF-8,
    or a high density of control characters (tab/newline/CR/FF/BS and
    ANSI ESC are treated as text)."""
    if not data:
        return False
    if b"\0" in data:
        return True
    sample = data[:65536]
    try:
        text = sample.decode("utf-8")
        invalid = 0
    except UnicodeDecodeError:
        text = sample.decode("utf-8", "replace")
        invalid = text.count("\ufffd")
    if invalid > max(4, len(sample) // 100):
        return True
    controls = sum(1 for c in text
                   if (ord(c) < 0x20 and c not in "\t\n\r\f\b\x1b")
                   or ord(c) == 0x7F)
    return controls > max(8, len(text) // 50)


def _read_capture(path):
    if not path:
        return b""
    return read_regular_file(path, MAX_CAPTURE_BYTES + 65536) or b""


def _load_meta(path):
    raw = read_regular_file(path, 65536) if path else None
    if raw is None:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _stream_text(data, meta, prefix):
    """Text for one captured stream, or a size note when binary."""
    total = meta.get(prefix + "Bytes", len(data))
    binary = meta.get(prefix + "Binary")
    if binary is None:
        binary = looks_binary(data)
    if binary:
        digest = meta.get(prefix + "Sha256", "")
        note = "[binary %s of %d bytes, not recorded as text" % (
            "output" if prefix == "stdout" else "stderr", total)
        if digest:
            note += "; sha256=%s" % digest
        return note + "]", True
    return data.decode("utf-8", "replace"), False


def build_event(etype, rc, command_id, argv, out_path, err_path, meta_path):
    meta = _load_meta(meta_path)
    output, out_binary = _stream_text(_read_capture(out_path), meta, "stdout")
    stderr, err_binary = _stream_text(_read_capture(err_path), meta, "stderr")
    safe_argv, argv_b64 = _json_safe_argv(argv)
    event = {
        "id": uuid.uuid4().hex,
        "commandId": _json_safe_text(command_id or "")[0],
        "ts": time.strftime("%F %T"),
        "epoch": int(time.time()),
        "type": _json_safe_text(etype)[0],
        # argv is authoritative; command is its unambiguous shell
        # quoting. Non-UTF-8 argv bytes are shown with U+FFFD in
        # argv/command and preserved exactly in argvBytesB64, so
        # such a command is still monitored instead of crashing
        # the emitter and vanishing from the record.
        "argv": safe_argv,
        "command": shlex.join(safe_argv),
        "output": output,
        "stderr": stderr,
        "exit": int(rc),
    }
    if argv_b64 is not None:
        event["argvNonUtf8"] = True
        event["argvBytesB64"] = argv_b64
    for key in ("stdoutBytes", "stderrBytes", "stdoutSha256",
                "stderrSha256"):
        if key in meta:
            event[key] = meta[key]
    event["stdoutBinary"] = out_binary
    event["stderrBinary"] = err_binary
    truncated = [name for name, key in
                 (("output", "stdoutCaptureTruncated"),
                  ("stderr", "stderrCaptureTruncated")) if meta.get(key)]
    if truncated:
        event["truncated"] = True
        event["truncatedFields"] = truncated
        event["captureTruncated"] = True
    return event


def _sanitize_log_line(line):
    """One log output line with nothing that can visually spoof
    the record: C0/C1 controls, DEL, surrogates and bidi/format
    controls (embeddings, overrides, isolates, directional marks,
    zero-width characters, line/paragraph separators) are escaped
    as \\xNN/\\uNNNN; ordinary text (including RTL scripts)
    passes through unchanged."""
    out = []
    for c in line:
        o = ord(c)
        if c == "\t" or (o >= 0x20 and not 0x7F <= o <= 0x9F
                          and c not in _BIDI_FORMAT_CHARS
                          and not 0xD800 <= o <= 0xDFFF):
            out.append(c)
        elif c == "\r":
            out.append("\\r")
        elif o < 0x100:
            out.append("\\x%02x" % o)
        else:
            out.append("\\u%04x" % o)
    return "".join(out)


def _cap_log_argv(safe_argv, argv_b64):
    """Bound the log header: at most 64 argv elements of at most
    1024 chars each, marked when truncated (a huge argv otherwise
    made a single log entry unbounded). argvBytesB64 stays
    parallel; a truncated element loses its exact-bytes entry."""
    # Scale with the quota so the header alone always fits one
    # entry (64 x 1024 chars at the default 16 MiB).
    max_elements = 64 if LOG_MAX_BYTES >= 65536 else 8
    keep_chars = 1024 if LOG_MAX_BYTES >= 65536 else 128
    capped = []
    capped_b64 = [] if argv_b64 is not None else None
    truncated = len(safe_argv) > max_elements
    for idx, arg in enumerate(safe_argv[:max_elements]):
        if len(arg) > keep_chars:
            capped.append(_truncate_text(arg, keep_chars))
            truncated = True
            if capped_b64 is not None:
                capped_b64.append(None)
        else:
            capped.append(arg)
            if capped_b64 is not None:
                capped_b64.append(argv_b64[idx])
    return capped, capped_b64, truncated


def _cap_log_entry(lines):
    """One log entry as bytes, at most LOG_MAX_BYTES: the header
    and end-marker lines are kept, output lines are head/tail
    truncated with an explicit marker line."""
    entry = ("\n".join(lines) + "\n").encode("utf-8", "replace")
    cap = max(1024, LOG_MAX_BYTES)
    if len(entry) <= cap:
        return entry
    header = lines[0] if lines else ""
    marker = "| [log entry truncated to fit the log quota]"
    tail = lines[-1] if len(lines) > 1 and \
        lines[-1].startswith("ADBLOG1 ") else ""
    fixed = [header, marker] + ([tail] if tail else [])
    budget = cap - len(("\n".join(fixed) + "\n").encode())
    body = lines[1:-1] if tail else lines[1:]
    kept = []
    used = 0
    for line in body:
        size = len(line.encode("utf-8", "replace")) + 1
        if used + size > max(0, budget):
            # Keep a head slice of this line if it is the first
            # body line and nothing else fit.
            if not kept and budget > 64:
                kept.append(line[:max(0, budget - 1)])
            break
        kept.append(line)
        used += size
    out_lines = [header] + kept + [marker] + ([tail] if tail else [])
    entry = ("\n".join(out_lines) + "\n").encode("utf-8", "replace")
    return entry[:cap] if len(entry) > cap else entry


def _cap_rotated_log(path):
    """Truncate a rotated log to LOG_MAX_BYTES keeping its tail,
    so a pre-existing oversized log cannot defeat the quota."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= LOG_MAX_BYTES:
            return
        fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return
            os.lseek(fd, st.st_size - LOG_MAX_BYTES, os.SEEK_SET)
            chunks = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            data = b"".join(chunks)
            os.lseek(fd, 0, os.SEEK_SET)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.ftruncate(fd, len(data))
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except OSError:
        pass


def _rotate_log(log_path):
    """Shift <log>.1 .. <log>.N (oldest deleted) and move the
    current log to <log>.1. A symlinked log rotates its target, so
    the symlink keeps pointing at the live log. Caller holds the
    flock on the current log fd."""
    real = os.path.realpath(log_path) if os.path.islink(log_path) \
        else log_path
    if LOG_ROTATIONS < 1:
        _cap_rotated_log(real)
        return
    oldest = "%s.%d" % (real, LOG_ROTATIONS)
    remove_quiet(oldest)
    for idx in range(LOG_ROTATIONS - 1, 0, -1):
        src = "%s.%d" % (real, idx)
        if os.path.lexists(src):
            os.replace(src, "%s.%d" % (real, idx + 1))
            _cap_rotated_log("%s.%d" % (real, idx + 1))
    if os.path.lexists(real):
        os.replace(real, real + ".1")
        _cap_rotated_log(real + ".1")


def log_event(phase, etype, rc, command_id, argv, out_path, err_path,
              meta_path):
    """Append to the optional local log. Headers are single-line JSON
    (argv newlines/quotes cannot forge entries) and every output line is
    prefixed, so command output cannot forge a log header either.
    The log is quota-bounded: an entry is at most LOG_MAX_BYTES
    (header argv and output truncated, marked), and before an
    entry would push the file past LOG_MAX_BYTES it rotates to
    <log>.1 .. <log>.LOG_ROTATIONS (oldest deleted, mode 600)."""
    cfg = effective_config()
    log_path = cfg.get("ADB_AGENT_MONITOR_LOG", "")
    if not log_path:
        return True
    log_path = _expand_home_path(log_path)
    meta = _load_meta(meta_path)
    safe_argv, argv_b64 = _json_safe_argv(argv)
    safe_argv, argv_b64, argv_truncated = _cap_log_argv(
        safe_argv, argv_b64)
    header = {"ts": time.strftime("%F %T"),
              "phase": _json_safe_text(phase)[0][:64],
              "type": _json_safe_text(etype)[0][:64],
              "commandId": _json_safe_text(command_id or "")[0][:128]}
    if argv_truncated:
        header["argvTruncated"] = True
        header["originalArgvCount"] = len(argv or [])
    header["argv"] = safe_argv
    if argv_b64 is not None:
        header["argvNonUtf8"] = True
        header["argvBytesB64"] = argv_b64
    lines = []
    if phase == "end":
        header["exit"] = int(rc)
        for key in ("stdoutBytes", "stderrBytes"):
            if key in meta:
                header[key] = meta[key]
    # ensure_ascii: bidi/format controls in argv are \u-escaped in
    # the header, never raw bytes a log viewer could be spoofed by.
    lines.append("ADBLOG1 " + json.dumps(header, ensure_ascii=True))
    if phase == "end":
        for label, path, prefix in (("stdout", out_path, "stdout"),
                                    ("stderr", err_path, "stderr")):
            text, _binary = _stream_text(_read_capture(path), meta, prefix)
            lines.append(label + ":")
            if text:
                for line in text.split("\n"):
                    lines.append("| " + _sanitize_log_line(line))
        lines.append("ADBLOG1 " + json.dumps(
            {"phase": "end-marker",
             "commandId": _json_safe_text(command_id or "")[0][:128]},
            ensure_ascii=True))
    entry = _cap_log_entry(lines)
    parent = os.path.dirname(os.path.abspath(log_path))
    os.makedirs(parent, exist_ok=True)
    # O_NONBLOCK + fstat: a FIFO/device at the log path fails fast
    # instead of hanging the wrapper; a symlink to a regular file is
    # the user's own choice. Permissions are tightened via the fd.
    # The flock + inode recheck serializes appenders against a
    # concurrent rotation: a process that opened the pre-rotation
    # inode notices the path now names a different file and
    # reopens instead of writing into the rotated log.
    for _attempt in range(8):
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NONBLOCK", 0), 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MonitorError("log path %s is not a regular file"
                                   % log_path)
            if stat.S_IMODE(st.st_mode) & 0o077 and \
                    (st.st_uid == os.geteuid() or os.geteuid() == 0):
                os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                path_st = os.stat(log_path)
            except OSError:
                path_st = None
            if path_st is None or \
                    (path_st.st_dev, path_st.st_ino) != \
                    (st.st_dev, st.st_ino):
                continue  # rotated under us: reopen the live log
            size = os.fstat(fd).st_size
            if size > 0 and size + len(entry) > LOG_MAX_BYTES:
                _rotate_log(log_path)
                continue  # reopen the fresh log and append there
            view = memoryview(entry)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write to log %s" % log_path)
                view = view[written:]
            os.fsync(fd)
            return True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
    raise MonitorError("log %s kept rotating; entry not written"
                       % log_path)


# --------------------------------------------------------------------------
# run-capture: stream stdout/stderr separately, capture head+tail
# --------------------------------------------------------------------------
# Limitation (documented in config.example.env): when the wrapper captures
# a command, adb's stdout/stderr are pipes, not a TTY, so adb may disable
# colours/progress bars and interactive `adb shell` loses TTY features
# (it still works line-by-line). That is the price of separate streaming
# plus a faithful record; the wrapper's fallback path (no send.py) runs
# adb directly on the terminal and records nothing.

class _Capture:
    def __init__(self, cap):
        self.cap = cap
        self.head_cap = cap // 2
        self.tail_cap = cap - self.head_cap
        self.head = bytearray()
        self.tail = bytearray()
        self.total = 0
        self.sha = hashlib.sha256()
        self.nul = False
        self.controls = 0
        self.invalid = 0
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def feed(self, chunk):
        self.total += len(chunk)
        self.sha.update(chunk)
        if b"\0" in chunk:
            self.nul = True
        text = self._decoder.decode(chunk)
        self.invalid += text.count("\ufffd")
        self.controls += sum(
            1 for c in text
            if (ord(c) < 0x20 and c not in "\t\n\r\f\b\x1b")
            or ord(c) == 0x7F)
        if len(self.head) < self.head_cap:
            take = min(self.head_cap - len(self.head), len(chunk))
            self.head += chunk[:take]
            chunk = chunk[take:]
        if chunk:
            self.tail += chunk
            if len(self.tail) > self.tail_cap:
                del self.tail[:len(self.tail) - self.tail_cap]

    def finish(self):
        text = self._decoder.decode(b"", final=True)
        self.invalid += text.count("\ufffd")
        captured = len(self.head) + len(self.tail)
        truncated = self.total > captured
        data = bytes(self.head)
        if truncated:
            data += ("\n...[capture truncated: %d of %d bytes kept]...\n"
                     % (captured, self.total)).encode()
        data += bytes(self.tail)
        binary = (self.nul or self.invalid > max(4, self.total // 100)
                  or self.controls > max(8, self.total // 50))
        return data, {"bytes": self.total, "sha256": self.sha.hexdigest(),
                      "binary": binary, "captureTruncated": truncated}


def _write_capture_file(path, data):
    """Write a capture/meta file without following a planted symlink
    or blocking on a FIFO; permissions via the fd."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC \
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise MonitorError("%s is not a regular file" % path)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(data)
    finally:
        if fd is not None:
            os.close(fd)


def run_capture(argv, out_path, err_path, meta_path, max_capture=None):
    cap = MAX_CAPTURE_BYTES if max_capture is None else max_capture
    captures = {"stdout": _Capture(cap), "stderr": _Capture(cap)}
    streams = {"stdout": sys.stdout.buffer, "stderr": sys.stderr.buffer}
    broken = set()
    received = {"signal": 0, "count": 0, "last_at": 0.0, "last_sig": 0}
    child = {"proc": None}
    # The child gets its own process group so a terminal Ctrl-C reaches
    # only the wrapper/runner, which forward it exactly once (duplicate
    # deliveries of the same signal within 0.5 s -- terminal plus the
    # wrapper's forward -- are deduplicated; a later second signal
    # escalates to SIGKILL).
    def forward(signum):
        proc = child["proc"]
        if proc is None or proc.poll() is not None:
            return
        try:
            if received["count"] >= 2:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                os.killpg(proc.pid, signum)
        except (OSError, ProcessLookupError):
            pass

    def handler(signum, _frame):
        now = time.monotonic()
        if signum == received["last_sig"] and \
                now - received["last_at"] < 0.5 and received["count"] >= 1:
            return
        received["signal"] = signum
        received["count"] += 1
        received["last_at"] = now
        received["last_sig"] = signum
        forward(signum)

    old_handlers = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        old_handlers[sig] = signal.signal(sig, handler)
    rc = 127
    try:
        try:
            # Restore the caller's umask for adb itself (the client
            # runs with 077 for its own state files; adb pull etc. must
            # not inherit that).
            try:
                child_umask = int(
                    os.environ.get("ADB_AGENT_MONITOR_UMASK", "022"), 8)
            except ValueError:
                child_umask = 0o022
            previous_umask = os.umask(child_umask)
            try:
                proc = subprocess.Popen(
                    argv, stdin=None, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, start_new_session=True)
            finally:
                os.umask(previous_umask)
        except FileNotFoundError:
            message = ("adb-agent-monitor: cannot execute %r: not found\n"
                       % (argv[0] if argv else ""))
            sys.stderr.write(message)
            captures["stderr"].feed(
                message.encode("utf-8", "replace"))
            proc = None
            rc = 127
        except PermissionError:
            message = ("adb-agent-monitor: cannot execute %r: "
                       "permission denied\n" % (argv[0] if argv else ""))
            sys.stderr.write(message)
            captures["stderr"].feed(
                message.encode("utf-8", "replace"))
            proc = None
            rc = 126
        except OSError as e:
            message = "adb-agent-monitor: cannot execute %r: %s\n" % (
                argv[0] if argv else "", e)
            sys.stderr.write(message)
            captures["stderr"].feed(
                message.encode("utf-8", "replace"))
            proc = None
            rc = 127
        if proc is not None:
            child["proc"] = proc
            if received["signal"]:
                forward(received["signal"])
            selector = selectors.DefaultSelector()
            fd_names = {}
            for name, pipe in (("stdout", proc.stdout),
                               ("stderr", proc.stderr)):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ)
                fd_names[pipe.fileno()] = name
            open_pipes = len(fd_names)
            exited_at = None
            while open_pipes:
                # A grandchild that inherits adb's stdout/stderr pipes
                # (daemonizing helper, `adb shell` background job) must
                # not hang the wrapper after adb itself exited: drain
                # for a short grace period, then stop reading. The
                # grandchild keeps running; its later output is not
                # part of this command's record.
                if proc.poll() is not None:
                    if exited_at is None:
                        exited_at = time.monotonic()
                    elif time.monotonic() - exited_at > 1.0:
                        break
                for key, _mask in selector.select(timeout=0.2):
                    name = fd_names[key.fd]
                    try:
                        chunk = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        selector.unregister(key.fileobj)
                        open_pipes -= 1
                        continue
                    captures[name].feed(chunk)
                    if name not in broken:
                        try:
                            streams[name].write(chunk)
                            streams[name].flush()
                        except (BrokenPipeError, OSError):
                            broken.add(name)
                if proc.poll() is not None and open_pipes == 0:
                    break
            selector.close()
            rc = proc.wait()
            if rc < 0:
                rc = 128 + (-rc)
            if received["signal"]:
                rc = 128 + received["signal"]
    finally:
        for sig, old in old_handlers.items():
            signal.signal(sig, old)
        meta = {}
        for name, path in (("stdout", out_path), ("stderr", err_path)):
            data, info = captures[name].finish()
            meta[name + "Bytes"] = info["bytes"]
            meta[name + "Sha256"] = info["sha256"]
            meta[name + "Binary"] = info["binary"]
            meta[name + "CaptureTruncated"] = info["captureTruncated"]
            if path:
                _write_capture_file(path, data)
        if meta_path:
            _write_capture_file(meta_path, json.dumps(meta).encode())
    return rc


# --------------------------------------------------------------------------
# check + CLI
# --------------------------------------------------------------------------

def check():
    """Validate monitoring prerequisites. Returns list of problems
    (empty = events will be queued and deliverable once reachable)."""
    problems = []
    refresh_config()
    try:
        ensure_state()
        # State/spool/dead must be private and writable.
        for path in (STATE_HOME, SPOOL, DEAD):
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            if mode & 0o077:
                problems.append("%s is mode %o, expected 700" % (path, mode))
            if not os.access(path, os.W_OK | os.X_OK):
                problems.append("%s is not writable" % path)
    except (OSError, MonitorError) as e:
        problems.append("state directory unusable: %s" % e)
    for path, what in ((CONFIG_PATH, "config file"),
                       (TOKEN_FILE, "token file")):
        try:
            secure_file(path, what)
        except MonitorError as e:
            problems.append(str(e))
    for lock_name in (".flush.lock", ".daemon.lock", ".spool.lock"):
        problem = _lock_path_problem(lock_name)
        if problem:
            problems.append(problem)
    if not token():
        problems.append("pairing token missing or unusable (%s); events "
                        "will queue but cannot be delivered" % TOKEN_FILE)
    if not valid_event_urls():
        problems.append("no valid event endpoint configured; events will "
                        "queue but cannot be delivered")
    if AGENT_IP:
        ok, err = validate_agent_ip(AGENT_IP)
        if not ok:
            problems.append("ADB_AGENT_MONITOR_AGENT_IP %r: %s"
                            % (AGENT_IP, err))
    try:
        build_identity()
    except Exception as e:
        warn("agent identity is invalid and will not be sent: %s" % e)
    return problems


def _config_value_text(value):
    """Serialize one config.env value so parse_config_text reads it
    back exactly. Plain when safe, single-quoted otherwise, and
    double-quoted with the parser's escapes when the value itself
    contains a single quote."""
    if value and value.strip() == value and not any(
            c in value for c in " \t#'\"\\$"):
        return value
    if "'" not in value:
        return "'%s'" % value
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("\n", "\\n").replace("\r", "\\r")
               .replace("\t", "\\t").replace("$", "\\$"))
    return '"%s"' % escaped


def _setup_existing_pairing():
    """The configured token when it is present, securable and
    app-generated strength; '' otherwise. Raises MonitorError when
    a token file exists but cannot be secured, so setup never
    overwrites a planted symlink/FIFO or foreign-owned file."""
    refresh_config()
    if not secure_file(TOKEN_FILE, "token file"):
        return ""
    raw = read_regular_file(TOKEN_FILE, 4096)
    if raw is None:
        return ""
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""
    return value if valid_pairing_token(value) else ""


def _setup_identity_prompts(ask, out, merged):
    """Optional agent identity during setup, asked only after the
    authenticated GET /blocked verification succeeded. Enter skips
    (an existing configured value is preserved, never overwritten
    with empty); "-" clears a previously configured value; anything
    entered is validated with the runtime rules and stored in
    config.env (mode 600). Nothing is sent here: identity is only
    sent later by the daemon / `send.py identity`, and the app only
    accepts it while the user keeps the identity opt-in on.
    Returns True when merged changed."""
    out("Optional agent identity: a display name and logo the app "
        "shows for this agent, only if you enable 'Allow the agent "
        "to set its name and logo' in the app. Press Enter to skip "
        "(existing values are kept), or enter - to clear a "
        "previously configured value. Nothing is sent now.")
    changed = False
    while True:
        try:
            answer = ask("Agent display name (optional, max 40 "
                         "characters): ")
        except (EOFError, KeyboardInterrupt):
            raise MonitorError(
                "setup aborted at identity prompt; the verified "
                "configuration was already written")
        answer = (answer or "").strip()
        if not answer:
            break
        if answer == "-":
            if merged.pop("ADB_AGENT_MONITOR_AGENT_NAME", None) \
                    is not None:
                changed = True
            break
        try:
            name = validate_agent_name(answer)
        except ValueError as e:
            out("Invalid agent name: %s" % e)
            continue
        if not name:
            out("Invalid agent name: empty after cleanup")
            continue
        merged["ADB_AGENT_MONITOR_AGENT_NAME"] = name
        changed = True
        break
    while True:
        try:
            answer = ask("Agent logo path (optional PNG/JPEG/WebP, "
                         "max 256 KiB): ")
        except (EOFError, KeyboardInterrupt):
            raise MonitorError(
                "setup aborted at identity prompt; the verified "
                "configuration was already written")
        answer = (answer or "").strip()
        if not answer:
            break
        if answer == "-":
            if merged.pop("ADB_AGENT_MONITOR_LOGO", None) is not None:
                changed = True
            break
        try:
            _media(answer, 256 * 1024, "logo")
        except (OSError, ValueError) as e:
            out("Invalid logo: %s" % e)
            continue
        merged["ADB_AGENT_MONITOR_LOGO"] = answer
        changed = True
        break
    return changed


def setup(event_urls=None, agent_ip=None, assume_yes=False,
          test_connection=True, input_fn=None, password_fn=None,
          out_fn=None):
    """Assisted secure configuration. Returns 0 when the written
    configuration passes check() and, unless test_connection is
    off, the app answers an authenticated GET /blocked; 1 when the
    files were written but verification did not pass. Raises
    MonitorError (writing nothing) on invalid supplied values, an
    unsecurable existing file, or an aborted prompt.

    The pairing token is read with hidden input only: there is no
    --token option, no QR code and no short pairing code, and no
    unauthenticated endpoint is involved. Existing config keys
    other than the endpoint/agent IP are preserved."""
    ask = input if input_fn is None else input_fn
    ask_secret = getpass.getpass if password_fn is None else password_fn
    out = print if out_fn is None else out_fn
    refresh_config(force=True)
    ensure_state()
    # Refuse to merge over a config that exists but cannot be
    # secured (symlink/FIFO/foreign owner): read_config_file would
    # silently ignore it and setup would lose its keys.
    secure_file(CONFIG_PATH, "config file")
    existing = read_config_file()
    existing_pairing = _setup_existing_pairing()
    # A custom token file outside the state directory: never chmod
    # a shared parent directory to 700 as a side effect of writing
    # the token. Require it to be private already (or missing, in
    # which case it is created mode 700).
    token_dir = os.path.dirname(os.path.abspath(TOKEN_FILE))
    if token_dir != os.path.abspath(STATE_HOME):
        try:
            dir_mode = stat.S_IMODE(os.lstat(token_dir).st_mode)
        except OSError:
            dir_mode = 0o700
        if dir_mode & 0o077:
            raise MonitorError(
                "token directory %s is mode %o; setup will not "
                "chmod a shared directory -- point "
                "ADB_AGENT_MONITOR_TOKEN_FILE into a private "
                "mode-700 directory first" % (token_dir, dir_mode))

    def prompt_value(label, default):
        suffix = " [%s]" % default if default else ""
        try:
            answer = ask("%s%s: " % (label, suffix))
        except (EOFError, KeyboardInterrupt):
            raise MonitorError("setup aborted; nothing written")
        answer = (answer or "").strip()
        return answer if answer else default

    # Event endpoint(s).
    if event_urls is not None:
        urls = [u.strip() for u in event_urls.split(",") if u.strip()]
        for url in urls:
            ok, err = validate_event_url(url)
            if not ok:
                raise MonitorError(
                    "invalid event endpoint %r: %s" % (url, err))
        if not urls:
            raise MonitorError("no event endpoint supplied")
    else:
        default_urls = existing.get(
            "ADB_AGENT_MONITOR_EVENT_URLS", "").strip() \
            or "http://127.0.0.1:5556/event"
        out("Event endpoint of the app: http://127.0.0.1:5556/event "
            "with a local forwarder, or http://<phone private-VPN "
            "IP>:5556/event direct (CGNAT 100.64.0.0/10 or ULA "
            "fc00::/7; bracket an IPv6 address). Comma-separate "
            "several endpoints to try them in order.")
        while True:
            answer = prompt_value("Event endpoint(s)", default_urls)
            urls = [u.strip() for u in answer.split(",") if u.strip()]
            errors = ["%s: %s" % (u, validate_event_url(u)[1])
                      for u in urls if not validate_event_url(u)[0]]
            if urls and not errors:
                break
            out("Invalid endpoint: %s" % (
                "; ".join(errors) if errors else "empty"))

    # This machine's private-network IP (presence/disconnect target).
    if agent_ip is not None:
        chosen_ip = agent_ip.strip()
        if chosen_ip == "-":
            chosen_ip = ""
        if chosen_ip:
            ok, err = validate_agent_ip(chosen_ip)
            if not ok:
                raise MonitorError(
                    "invalid agent IP %r: %s" % (chosen_ip, err))
    else:
        default_ip = existing.get(
            "ADB_AGENT_MONITOR_AGENT_IP", "").strip()
        out("This machine's private-network IP, sent with presence "
            "so the app can identify and disconnect exactly this "
            "agent. Enter - to leave it unset (disconnect targeting "
            "then cannot identify this machine).")
        while True:
            answer = prompt_value("Agent IP", default_ip)
            if answer == "-":
                chosen_ip = ""
                break
            ok, err = validate_agent_ip(answer)
            if ok:
                chosen_ip = answer
                break
            out("Invalid agent IP: %s" % err)

    # Pairing token: hidden input only, app-generated strength only.
    if existing_pairing:
        out("A pairing token is already configured. Leave the next "
            "prompt blank to keep it, or paste the current token "
            "from Settings -> Connection in the app to replace it.")
    else:
        out("Paste the pairing token from Settings -> Connection "
            "in the app. Input is hidden; the token is never "
            "printed, logged or taken from the command line.")
    while True:
        try:
            entered = ask_secret("Pairing token (hidden): ")
        except (EOFError, KeyboardInterrupt):
            raise MonitorError("setup aborted; nothing written")
        entered = (entered or "").strip()
        if not entered and existing_pairing:
            chosen_pairing = existing_pairing
            break
        if valid_pairing_token(entered):
            chosen_pairing = entered
            break
        out("That is not an app-generated token (64 lowercase hex "
            "characters). Copy it again from Settings -> "
            "Connection; nothing was written.")

    preserved = [k for k in CONFIG_KEYS
                 if k in existing and k not in (
                     "ADB_AGENT_MONITOR_EVENT_URLS",
                     "ADB_AGENT_MONITOR_AGENT_IP")]
    out("Ready to write:")
    out("  endpoints: %s" % ",".join(urls))
    out("  agent IP: %s" % (chosen_ip or "(not set)"))
    out("  config: %s (mode 600)" % CONFIG_PATH)
    out("  token: %s (mode 600, value not shown)" % TOKEN_FILE)
    if preserved:
        out("  preserving existing keys: %s" % ", ".join(preserved))
    overridden = [k for k in (
        "ADB_AGENT_MONITOR_EVENT_URLS", "ADB_AGENT_MONITOR_AGENT_IP",
        "ADB_AGENT_MONITOR_TOKEN_FILE") if k in os.environ]
    if overridden:
        out("  warning: %s set in the environment override the "
            "written config while they are set"
            % ", ".join(overridden))
    if test_connection:
        out("  then verify with an authenticated GET /blocked "
            "(sends no presence, never lifts the block)")
    if not assume_yes:
        try:
            confirm = ask("Write this configuration? [y/N]: ")
        except (EOFError, KeyboardInterrupt):
            raise MonitorError("setup aborted; nothing written")
        if (confirm or "").strip().lower() not in ("y", "yes"):
            raise MonitorError("setup aborted; nothing written")

    merged = dict(existing)
    merged["ADB_AGENT_MONITOR_EVENT_URLS"] = ",".join(urls)
    if chosen_ip:
        merged["ADB_AGENT_MONITOR_AGENT_IP"] = chosen_ip
    else:
        merged.pop("ADB_AGENT_MONITOR_AGENT_IP", None)
    def write_config():
        lines = [
            "# Written by send.py setup. The pairing token lives in its",
            "# own mode-600 file, never here. Never commit this file:",
            "# it contains your phone's addresses.",
        ]
        for key in CONFIG_KEYS:
            if key in merged:
                lines.append("%s=%s" % (key, _config_value_text(
                    merged[key])))
        atomic_write(CONFIG_PATH,
                     ("\n".join(lines) + "\n").encode(), 0o600)

    if chosen_pairing != existing_pairing:
        atomic_write(TOKEN_FILE, (chosen_pairing + "\n").encode(), 0o600)
    try:
        write_config()
    except OSError as e:
        raise MonitorError(
            "token file updated but writing %s failed: %s"
            % (CONFIG_PATH, e))
    refresh_config(force=True)
    out("Configuration written.")
    problems = check()
    for problem in problems:
        out("warning: %s" % problem)
    if not test_connection:
        out("Connection not tested (--no-test). Run "
            "'send.py check' and a wrapper command to verify.")
        return 1 if problems else 0
    blocked = poll_blocked()
    if blocked is None:
        out("Not verified: the app gave no authoritative answer. "
            "Check the app is open, the private network is up, the "
            "endpoint is the phone's CGNAT/ULA address (or your "
            "forwarder), and the token matches Settings -> "
            "Connection. The configuration above was still written.")
        return 1
    if blocked:
        out("Verified: the app answered and the reconnection block "
            "is ON. Setup did not lift it; reconnect only when you "
            "explicitly decide to.")
    else:
        out("Verified: the app answered the authenticated check "
            "and the reconnection block is off.")
    # Identity is offered only after the token verified against the
    # app; entered values are stored, never sent from setup.
    if _setup_identity_prompts(ask, out, merged):
        try:
            write_config()
        except OSError as e:
            raise MonitorError(
                "verified configuration written but storing identity "
                "in %s failed: %s" % (CONFIG_PATH, e))
        refresh_config(force=True)
        out("Identity stored in config (mode 600). It is sent only "
            "while the app identity opt-in is on; run "
            "'send.py identity --force' to send it now.")
    return 1 if problems else 0


def _parse_setup_args(args):
    """Parse setup options. The token is deliberately not an
    option: argv lands in shell history and process listings."""
    opts = {"event_urls": None, "agent_ip": None,
            "assume_yes": False, "test_connection": True}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--yes":
            opts["assume_yes"] = True
            i += 1
        elif arg == "--no-test":
            opts["test_connection"] = False
            i += 1
        elif arg in ("--event-urls", "--agent-ip"):
            if i + 1 >= len(args):
                raise MonitorError("option %s needs a value" % arg)
            key = "event_urls" if arg == "--event-urls" else "agent_ip"
            opts[key] = args[i + 1]
            i += 2
        elif arg == "--token" or arg.startswith("--token" + "="):
            raise MonitorError(
                "the pairing token is never taken from the command "
                "line; setup reads it with hidden input")
        else:
            raise MonitorError(
                "usage: send.py setup [--event-urls U] "
                "[--agent-ip IP] [--yes] [--no-test]")
    return opts


def _parse_opts(args, allowed):
    """Parse --key value options up to '--'; rest is returned verbatim."""
    opts = {}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return opts, args[i + 1:]
        if arg.startswith("--") and arg[2:] in allowed:
            if i + 1 >= len(args):
                raise MonitorError("option %s needs a value" % arg)
            opts[arg[2:]] = args[i + 1]
            i += 2
            continue
        raise MonitorError("unexpected argument %r" % arg)
    return opts, []


def main(argv=None):
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    refresh_config()
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    command, rest = args[0], args[1:]
    try:
        if command == "enqueue":
            if len(rest) != 1:
                raise MonitorError("usage: send.py enqueue <event.json>")
            data = read_regular_file(rest[0], 16 * 1024 * 1024)
            if data is None:
                raise MonitorError(
                    "event file is missing or not a regular file")
            if len(data) > 16 * 1024 * 1024:
                raise MonitorError("event exceeds 16 MiB hard limit")
            enqueue_bytes(data)
            return 0
        if command == "flush":
            flush_once()
            if queued() or is_blocked_local() or connected_fresh():
                ensure_daemon()
            return 0
        if command == "daemon":
            return daemon()
        if command == "verify-connected":
            force = "--force" in rest
            opts, argv_rest = _parse_opts(
                [a for a in rest if a != "--force"], {"target"})
            if argv_rest:
                raise MonitorError(
                    "usage: send.py verify-connected [--force] "
                    "[--target T]")
            return 0 if verify_connected(
                opts.get("target"),
                max_age=0 if force else None) else 1
        if command == "cleanup-captures":
            cleanup_captures()
            return 0
        if command == "valid-target":
            opts, argv_rest = _parse_opts(rest, {"kind"})
            kind = opts.get("kind", "")
            if kind not in ("connect", "pair", "tcpip", "reconnect",
                            "disconnect", "target") \
                    or len(argv_rest) > 1:
                raise MonitorError(
                    "usage: send.py valid-target --kind KIND "
                    "-- [TARGET]")
            target = argv_rest[0] if argv_rest else ""
            if kind == "target":
                ok = valid_adb_target(target)
                print(target if ok else "")
            elif kind == "connect":
                normalized = normalize_connect_target(target)
                ok = normalized is not None
                print(normalized or "")
            elif kind == "disconnect":
                # Normalized like connect (missing port -> :5555)
                # so the wrapper can compare it with .connected;
                # empty (disconnect everything) prints empty.
                normalized = normalize_disconnect_target(target)
                ok = normalized is not None
                print(normalized or "")
            else:
                ok = valid_reconnect_target(kind, target)
                print(target if ok else "")
            return 0 if ok else 1
        if command == "health":
            print("ok")
            return 0
        if command == "identity":
            # Honest exit codes: only an explicit server verdict of
            # {"identity": "accepted"} (or already-current / nothing
            # configured) is success. An identity the app ignored
            # because the user has not opted in is exit 2, never 0;
            # anything unconfirmed (network failure, malformed or
            # unexpected reply, rejected as invalid) is exit 1.
            try:
                status = send_identity(force="--force" in rest)
            except BlockedError:
                raise
            except (MonitorError, OSError, ValueError) as e:
                print("adb-agent-monitor: identity not confirmed: "
                      "%s" % e, file=sys.stderr)
                return 1
            if status == "accepted":
                print("identity accepted by the app")
                return 0
            if status == "already_current":
                print("identity already current (previously "
                      "accepted, unchanged)")
                return 0
            if status == "empty":
                print("no identity configured; nothing sent")
                return 0
            if status == "ignored_opt_out":
                print("adb-agent-monitor: identity ignored: the "
                      "user has not enabled 'Allow the agent to "
                      "set its name and logo' in the app; nothing "
                      "was stored", file=sys.stderr)
                return 2
            if status == "rejected_invalid":
                print("adb-agent-monitor: error: identity rejected "
                      "as invalid by the server", file=sys.stderr)
                return 1
            print("adb-agent-monitor: identity not confirmed: the "
                  "app gave no explicit accepted verdict; it will "
                  "be retried", file=sys.stderr)
            return 1
        if command == "identity-reset":
            reset_identity_marker()
            return 0
        if command == "setup":
            return setup(**_parse_setup_args(rest))
        if command == "check":
            problems = check()
            for problem in problems:
                print("adb-agent-monitor: warning: %s" % problem,
                      file=sys.stderr)
            return 1 if problems else 0
        if command == "config-nul":
            # File values only, NUL-separated key/value pairs; the
            # wrapper applies environment-over-file precedence itself.
            out = sys.stdout.buffer
            for key, value in read_config_file().items():
                # Defense in depth: the parser already rejects NUL
                # in config lines; never emit a value that would
                # split into a smuggled pair on the wrapper side.
                if "\0" in key or "\0" in value:
                    warn("config value for %s contains NUL; skipped"
                         % key)
                    continue
                out.write(key.encode() + b"\0" + value.encode() + b"\0")
            out.flush()
            return 0
        if command == "gate":
            # --force is only a gate option before "--"; an adb
            # argument literally named --force is not force.
            if "--" in rest:
                split = rest.index("--")
                gate_opts, argv_rest = rest[:split], rest[split + 1:]
            else:
                gate_opts, argv_rest = [], rest
            return gate("--force" in gate_opts, argv_rest)
        if command in ("emit", "log-event"):
            opts, argv_rest = _parse_opts(
                rest, {"type", "rc", "command-id", "out", "err", "meta",
                       "phase"})
            if command == "emit":
                event = build_event(
                    opts.get("type", "command_end"), int(opts.get("rc", 0)),
                    opts.get("command-id", ""), argv_rest,
                    opts.get("out", ""), opts.get("err", ""),
                    opts.get("meta", ""))
                _event, encoded = truncate_event(event)
                enqueue_bytes(encoded)
            else:
                log_event(opts.get("phase", "end"),
                          opts.get("type", "command_end"),
                          int(opts.get("rc", 0)),
                          opts.get("command-id", ""), argv_rest,
                          opts.get("out", ""), opts.get("err", ""),
                          opts.get("meta", ""))
            return 0
        if command == "run-capture":
            opts, argv_rest = _parse_opts(
                rest, {"out", "err", "meta", "max-capture"})
            if not argv_rest:
                raise MonitorError("run-capture needs a command after --")
            max_capture = int(opts["max-capture"]) \
                if "max-capture" in opts else None
            return run_capture(argv_rest, opts.get("out", ""),
                               opts.get("err", ""), opts.get("meta", ""),
                               max_capture)
    except BlockedError as e:
        print("adb-agent-monitor: %s" % e, file=sys.stderr)
        return 10
    except (MonitorError, OSError, ValueError) as e:
        print("adb-agent-monitor: error: %s" % e, file=sys.stderr)
        return 1
    print("adb-agent-monitor: unknown command %r" % command, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
