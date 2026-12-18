# SPDX-FileCopyrightText: 2026 trollkillerin
# SPDX-License-Identifier: GPL-3.0-only
#!/usr/bin/env python3
"""Adversarial regression tests for the ADB Agent Monitor client.

Unlike tests/test_client.py (a well-behaved http.server double),
these tests talk to the client through a raw TCP socket that can
answer with arbitrary bytes: ambiguous response framing, slow-drip
(slowloris) replies, auth failures, HTTP 200 without the protocol
verdict, connections cut after the event was read, a corrupt spool,
and concurrent flushes. The invariant throughout: an event leaves
the spool only after an explicit, unambiguous server confirmation;
anything else keeps it queued for a retry with the same event id
(or quarantines it to dead-letter when the spool file itself is
corrupt), and no peer behaviour can pin the client past its total
HTTP deadline.

Strict framing semantics: any duplicated Content-Length or
Transfer-Encoding header is ambiguous and must not confirm.
"""
import importlib.util
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEND = os.path.join(ROOT, "client", "send.py")
TOKEN = "test-token-1234567890"


def load_send(env):
    # Same loading pattern as tests/test_client.py: a fresh module
    # per test, configured purely through the environment. Not
    # imported from test_client, so importing this file runs
    # nothing but these tests.
    for k in list(os.environ):
        if k.startswith("ADB_AGENT_MONITOR_") \
                or k.startswith("FAKE_ADB_"):
            del os.environ[k]
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location(
        "send_adversarial_%d" % time.time_ns(), SEND)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verdict_body(**overrides):
    """The protocol confirmation body for an ordinary event."""
    payload = {"ok": True, "blocked": False, "identityReset": False,
               "status": "accepted", "duplicate": False}
    payload.update(overrides)
    return json.dumps(payload).encode()


def raw_response(body, header_lines=(), status=200, reason="OK"):
    lines = ["HTTP/1.1 %d %s" % (status, reason),
             "Content-Type: application/json"]
    lines.extend(header_lines)
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def good_raw(body=None):
    body = verdict_body() if body is None else body
    return raw_response(body, ["Content-Length: %d" % len(body)])


def chunked_raw(body):
    framed = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    return raw_response(framed, ["Transfer-Encoding: chunked"])


# -- raw-socket behaviours: callable(conn, request) -------------------

def respond(raw):
    def behaviour(conn, _request):
        conn.sendall(raw)
    return behaviour


def drip(data, interval=0.05, max_seconds=3.0):
    """Send one byte at a time (slowloris). Bounded so a client
    that wrongly waits for the whole reply still lets the test
    finish and fail on its elapsed-time assertion."""
    def behaviour(conn, _request):
        deadline = time.monotonic() + max_seconds
        for i in range(len(data)):
            if time.monotonic() >= deadline:
                return
            conn.sendall(data[i:i + 1])
            time.sleep(interval)
    return behaviour


def stall_then_respond(seconds, raw):
    def behaviour(conn, _request):
        time.sleep(seconds)
        conn.sendall(raw)
    return behaviour


def close_without_reply(mark_seen=False):
    """Read the event, then close without answering: the server
    may or may not have processed it, so the client must keep it
    queued and retry with the same id. mark_seen models a server
    that did process it before the cut, so the retry is answered
    as a duplicate of the same logical event."""
    def behaviour(conn, request):
        if mark_seen:
            request["server"].mark_seen(request["event_id"])
        conn.shutdown(socket.SHUT_RDWR)
    return behaviour


def reset_without_reply():
    def behaviour(conn, _request):
        # SO_LINGER with a zero timeout turns close() into a RST.
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                        struct.pack("ii", 1, 0))
    return behaviour


class RawServer:
    """One-request-per-connection TCP server answering raw bytes.

    Behaviours are consumed in queue order, one per connection;
    with none queued, the default behaviour is a well-formed
    protocol confirmation that deduplicates by event id (a second
    delivery of the same id is answered "duplicate", like the
    app), so tests can prove a retry is the same logical event.
    """

    def __init__(self):
        self.requests = []      # dicts: raw, headers, body, event_id
        self.seen_ids = set()
        self.hold_first = False  # concurrency test: park reply #1
        self.first_started = threading.Event()
        self.release_first = threading.Event()
        self._behaviours = []
        self._lock = threading.Lock()
        self._good_count = 0
        self._conns = set()
        self._stopped = threading.Event()
        self._listener = socket.socket(socket.AF_INET,
                                       socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET,
                                  socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self._listener.settimeout(0.1)
        self.port = self._listener.getsockname()[1]
        self.url = "http://127.0.0.1:%d/event" % self.port
        self._accept_thread = threading.Thread(
            target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def queue(self, *behaviours):
        with self._lock:
            self._behaviours.extend(behaviours)

    def mark_seen(self, event_id):
        with self._lock:
            self.seen_ids.add(event_id)

    def received_ids(self):
        with self._lock:
            return [r["event_id"] for r in self.requests]

    def stop(self):
        self._stopped.set()
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2)

    def _accept_loop(self):
        while not self._stopped.is_set():
            try:
                conn, _addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._conns.add(conn)
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _read_request(self, conn):
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers.setdefault(
                    key.decode("ascii", "replace").strip().lower(),
                    []).append(
                        value.decode("ascii", "replace").strip())
        try:
            length = int(headers.get("content-length", ["0"])[0])
        except ValueError:
            length = 0
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
        try:
            event = json.loads(body[:length].decode("utf-8"))
        except Exception:
            event = {}
        return {"raw": head + b"\r\n\r\n" + body, "headers": headers,
                "body": body[:length],
                "event_id": event.get("id") if isinstance(event, dict)
                else None,
                "server": self}

    def _handle(self, conn):
        try:
            request = self._read_request(conn)
            with self._lock:
                self.requests.append(request)
                behaviour = (self._behaviours.pop(0)
                             if self._behaviours else None)
            if behaviour is None:
                self._default_good(conn, request)
            else:
                behaviour(conn, request)
        except (OSError, socket.timeout):
            # The client hanging up on a drip/stall, or a reset we
            # provoked, is the behaviour under test, not a failure.
            pass
        finally:
            with self._lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _default_good(self, conn, request):
        with self._lock:
            self._good_count += 1
            count = self._good_count
            duplicate = request["event_id"] in self.seen_ids
            self.seen_ids.add(request["event_id"])
        if self.hold_first and count == 1:
            self.first_started.set()
            self.release_first.wait(timeout=5)
        body = verdict_body(
            status="duplicate" if duplicate else "accepted",
            duplicate=duplicate)
        conn.sendall(good_raw(body))


class AdversarialTestCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="aam-adv-")
        self.state = os.path.join(self.td, "state")
        os.makedirs(self.state)
        self.token_path = os.path.join(self.state, "token")
        with open(self.token_path, "w") as f:
            f.write(TOKEN + "\n")
        os.chmod(self.token_path, 0o600)
        self.server = RawServer()
        # addCleanup is LIFO: stop the server, then remove state.
        # Nothing here spawns the daemon (spawn_flush=False and
        # flush_once is called directly), so there is no daemon
        # process to kill.
        self.addCleanup(shutil.rmtree, self.td, True)
        self.addCleanup(self.server.stop)
        self._seq = 0

    def load(self, timeout="1"):
        env = dict(os.environ)
        for k in list(env):
            if k.startswith("ADB_AGENT_MONITOR_") \
                    or k.startswith("FAKE_ADB_"):
                del env[k]
        env.update({
            "ADB_AGENT_MONITOR_HOME": self.state,
            "ADB_AGENT_MONITOR_EVENT_URLS": self.server.url,
            "ADB_AGENT_MONITOR_TIMEOUT": timeout,
        })
        return load_send(env)

    def enqueue(self, send, event_id=None):
        self._seq += 1
        event_id = event_id or "adv-%d" % self._seq
        send.enqueue_bytes(json.dumps(
            {"id": event_id, "type": "command_end",
             "exit": 0}).encode(), spawn_flush=False)
        return event_id

    def dead_names(self):
        dead = os.path.join(self.state, "spool", "dead-letter")
        if not os.path.isdir(dead):
            return []
        return sorted(n for n in os.listdir(dead)
                      if n.endswith(".json")
                      and not n.endswith(".reason.json"))

    def assert_not_confirmed_then_retry_delivers(self, send):
        """The queued event must survive one flush against the
        queued adversarial behaviour, then deliver on the next
        flush against the well-formed default reply."""
        before = len(self.server.requests)
        self.assertFalse(send.flush_once())
        self.assertEqual(len(self.server.requests), before + 1)
        self.assertEqual(send.queued(), 1)
        self.assertEqual(self.dead_names(), [])
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)


class AmbiguousFramingTests(AdversarialTestCase):
    def test_conflicting_duplicate_content_length_not_confirmed(self):
        send = self.load()
        body = verdict_body()
        for second in (len(body) + 10, len(body) - 1, 0):
            with self.subTest(second=second):
                self.enqueue(send)
                self.server.queue(respond(raw_response(body, [
                    "Content-Length: %d" % len(body),
                    "Content-Length: %d" % second])))
                self.assert_not_confirmed_then_retry_delivers(send)

    def test_content_length_plus_transfer_encoding_not_confirmed(self):
        send = self.load()
        body = verdict_body()
        framed = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
        for headers in (
                ["Content-Length: %d" % len(body),
                 "Transfer-Encoding: chunked"],
                ["Transfer-Encoding: chunked",
                 "Content-Length: %d" % len(body)]):
            with self.subTest(headers=headers):
                self.enqueue(send)
                self.server.queue(respond(
                    raw_response(framed, headers)))
                self.assert_not_confirmed_then_retry_delivers(send)

    def test_malformed_framing_headers_not_confirmed(self):
        send = self.load()
        body = verdict_body()
        cases = {
            # A comma-joined length is two lengths, not one.
            "comma content-length": raw_response(body, [
                "Content-Length: %d, %d" % (len(body), len(body))]),
            "non-numeric content-length": raw_response(body, [
                "Content-Length: soon"]),
            "negative content-length": raw_response(body, [
                "Content-Length: -1"]),
            "unsupported transfer-encoding": raw_response(body, [
                "Transfer-Encoding: gzip"]),
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                self.enqueue(send)
                self.server.queue(respond(raw))
                self.assert_not_confirmed_then_retry_delivers(send)

    def test_identical_duplicate_content_length_not_confirmed(self):
        # Desired strict semantics: any duplicated Content-Length
        # is ambiguous framing (the classic request-smuggling
        # shape) and must not confirm delivery, even when both
        # values agree. The client must not deduplicate identical
        # values in _request() and confirms, so this fails today;
        # remove the marker when duplicated lengths are rejected.
        send = self.load()
        body = verdict_body()
        self.enqueue(send)
        self.server.queue(respond(raw_response(body, [
            "Content-Length: %d" % len(body),
            "Content-Length: %d" % len(body)])))
        self.assert_not_confirmed_then_retry_delivers(send)

    def test_duplicate_transfer_encoding_not_confirmed(self):
        # Desired strict semantics: a second Transfer-Encoding
        # after "chunked" (here "gzip", i.e. a coding applied
        # after chunked, which is never valid) is ambiguous
        # framing and must not confirm. The client must not read only
        # only the first Transfer-Encoding header and confirms,
        # so this fails today; remove the marker when duplicated
        # Transfer-Encoding is rejected.
        send = self.load()
        self.enqueue(send)
        framed = chunked_raw(verdict_body()).replace(
            b"Transfer-Encoding: chunked\r\n",
            b"Transfer-Encoding: chunked\r\n"
            b"Transfer-Encoding: gzip\r\n")
        self.server.queue(respond(framed))
        self.assert_not_confirmed_then_retry_delivers(send)

    def test_well_formed_chunked_and_interim_confirm(self):
        # Positive control: the raw harness itself is not the
        # reason the cases above fail. Chunked framing and an
        # interim 100 response before the final 200 both confirm.
        send = self.load()
        self.enqueue(send)
        self.server.queue(respond(chunked_raw(verdict_body())))
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        self.enqueue(send)
        self.server.queue(respond(
            b"HTTP/1.1 100 Continue\r\n\r\n" + good_raw()))
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)


class SlowlorisTests(AdversarialTestCase):
    def test_header_drip_times_out_bounded_and_keeps_event(self):
        # Total deadline 0.5 s; the peer drips the whole reply at
        # one byte per 50 ms, which would take seconds. The flush
        # must give up near the deadline, not per-recv.
        send = self.load(timeout="0.5")
        self.enqueue(send)
        self.server.queue(drip(good_raw(), interval=0.05))
        started = time.monotonic()
        self.assertFalse(send.flush_once())
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, 0.35)
        self.assertLess(elapsed, 1.5)
        self.assertEqual(send.queued(), 1)
        self.assertEqual(self.dead_names(), [])
        # The same event still delivers once the peer behaves.
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)

    def test_body_drip_and_stall_time_out_bounded(self):
        send = self.load(timeout="0.5")
        body = verdict_body()
        head = raw_response(b"", ["Content-Length: %d" % len(body)])

        def drip_body(conn, _request):
            conn.sendall(head)
            drip(body, interval=0.05)(conn, _request)

        for name, behaviour in (
                ("body drip", drip_body),
                ("no bytes at all",
                 stall_then_respond(2.0, good_raw()))):
            with self.subTest(name=name):
                self.enqueue(send)
                self.server.queue(behaviour)
                started = time.monotonic()
                self.assertFalse(send.flush_once())
                elapsed = time.monotonic() - started
                self.assertGreaterEqual(elapsed, 0.35)
                self.assertLess(elapsed, 1.5)
                self.assertEqual(send.queued(), 1)
                self.assertTrue(send.flush_once())
                self.assertEqual(send.queued(), 0)


class AuthAndVerdictTests(AdversarialTestCase):
    def test_401_neither_confirms_nor_deletes_event(self):
        send = self.load()
        event_id = self.enqueue(send)
        for body in (json.dumps(
                {"ok": False, "blocked": False,
                 "identityReset": False}).encode(),
                b"unauthorized"):
            with self.subTest(body=body[:20]):
                self.server.queue(respond(raw_response(
                    body, ["Content-Length: %d" % len(body)],
                    status=401, reason="Unauthorized")))
                self.assertFalse(send.flush_once())
                self.assertEqual(send.queued(), 1)
                self.assertEqual(self.dead_names(), [])
                self.assertFalse(os.path.exists(os.path.join(
                    self.state, "spool", ".blocked")))
        # The bearer token really was presented; the 401s were the
        # server's verdict, not a missing credential.
        for request in self.server.requests:
            self.assertEqual(
                request["headers"].get("authorization"),
                ["Bearer " + TOKEN])
        # Once auth succeeds the very same event delivers.
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        self.assertEqual(self.server.received_ids(),
                         [event_id, event_id, event_id])

    def test_200_with_wrong_json_never_confirms(self):
        send = self.load()
        cases = {
            "plain ok": b"ok",
            "captive portal html":
                b"<html><body>sign in</body></html>",
            "empty object": b"{}",
            "no status verdict": json.dumps(
                {"ok": True, "blocked": False}).encode(),
            "unknown status verdict": verdict_body(status="queued"),
            "status verdict wrong case":
                verdict_body(status="ACCEPTED"),
            "ok false but accepted": verdict_body(ok=False),
            "ok as string": verdict_body(ok="true"),
            "blocked as string": verdict_body(blocked="false"),
            "duplicate as string": verdict_body(duplicate="false"),
            "identityReset as string":
                verdict_body(identityReset="no"),
            "duplicate json keys":
                b'{"ok": true, "ok": true, "blocked": false,'
                b' "status": "accepted"}',
            "trailing junk": verdict_body() + b" garbage",
            "json array": b'[{"ok": true, "status": "accepted"}]',
            "truncated json": verdict_body()[:20],
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                self.enqueue(send)
                self.server.queue(respond(good_raw(body)))
                self.assert_not_confirmed_then_retry_delivers(send)


class CutConnectionTests(AdversarialTestCase):
    def test_cut_after_accept_retries_same_id(self):
        # The server read (and, in this model, processed) the
        # event, then the connection died before any reply. The
        # event stays queued and the retry carries the same id,
        # so the server deduplicates it as one logical event.
        send = self.load()
        event_id = self.enqueue(send)
        self.server.queue(close_without_reply(mark_seen=True))
        self.assertFalse(send.flush_once())
        self.assertEqual(send.queued(), 1)
        self.assertEqual(self.dead_names(), [])
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        self.assertEqual(self.server.received_ids(),
                         [event_id, event_id])
        self.assertEqual(self.server.seen_ids, {event_id})

    def test_reset_without_reply_retries_same_id(self):
        send = self.load()
        event_id = self.enqueue(send)
        self.server.queue(reset_without_reply())
        self.assertFalse(send.flush_once())
        self.assertEqual(send.queued(), 1)
        self.assertEqual(self.dead_names(), [])
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        self.assertEqual(self.server.received_ids(),
                         [event_id, event_id])


class CorruptSpoolTests(AdversarialTestCase):
    def test_truncated_and_corrupt_spool_files_dead_lettered(self):
        send = self.load()
        send.ensure_state()
        spool = os.path.join(self.state, "spool")
        corrupt = {
            "000-truncated.json":
                b'{"id": "adv-x", "type": "command_end", "outp',
            "001-invalid-utf8.json": b"\xff\xfe{not json",
            "002-empty.json": b"",
        }
        for name, data in corrupt.items():
            with open(os.path.join(spool, name), "wb") as f:
                f.write(data)
        # The valid event sorts after the corrupt ones: they must
        # be quarantined, not block the queue behind them.
        event_id = self.enqueue(send)
        self.assertTrue(send.flush_once())
        self.assertEqual(send.queued(), 0)
        self.assertEqual(self.server.received_ids(), [event_id])
        self.assertEqual(self.dead_names(), sorted(corrupt))
        dead = os.path.join(spool, "dead-letter")
        for name, data in corrupt.items():
            with open(os.path.join(dead, name), "rb") as f:
                self.assertEqual(f.read(), data)  # preserved as-is
            with open(os.path.join(dead, name + ".reason.json")) as f:
                self.assertIn("corrupt", json.load(f)["reason"])


class ConcurrentFlushTests(AdversarialTestCase):
    def test_two_simultaneous_flushes_deliver_each_id_once(self):
        send = self.load()
        ids = [self.enqueue(send) for _ in range(3)]
        # Park the first delivery inside the server: while it is
        # in flight, the other flush must lose the flock race and
        # return without sending anything.
        self.server.hold_first = True
        results = {}
        errors = {}

        def run(index):
            try:
                results[index] = send.flush_once()
            except Exception as e:  # reported by assertion below
                errors[index] = e

        threads = [threading.Thread(target=run, args=(i,))
                   for i in range(2)]
        for thread in threads:
            thread.start()
        try:
            self.assertTrue(
                self.server.first_started.wait(timeout=5))
            # Exactly one flush finishes (the flock loser) while
            # the winner is still parked in the server, and it
            # has sent nothing.
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                finished = [t for t in threads if not t.is_alive()]
                if len(finished) == 1:
                    break
                time.sleep(0.02)
            self.assertEqual(
                len([t for t in threads if not t.is_alive()]), 1)
            self.assertEqual(len(self.server.requests), 1)
        finally:
            self.server.release_first.set()
        for thread in threads:
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, {})
        # Winner drained the queue; loser reported "another flush
        # is handling it", which flush_once also returns as True.
        self.assertEqual(sorted(results.values()), [True, True])
        self.assertEqual(send.queued(), 0)
        received = self.server.received_ids()
        self.assertEqual(sorted(received), sorted(ids))
        self.assertEqual(len(received), len(set(received)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
