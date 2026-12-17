// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/** Persistent root shell with bounded output handling.
 *
 * Lines are read with a hard per-line cap (a single unbounded
 * readLine() could OOM the app before any total-output check runs),
 * the line queue is bounded with backpressure instead of unbounded
 * growth, and each session is an immutable object: a reader thread
 * from a destroyed session can only ever feed its own queue, never
 * the replacement session's. A fair lock serializes exec() calls, so
 * at most one command is in flight on the shell; close() can still
 * destroy a hung session without waiting for that lock.
 *
 * close() is terminal for every exec() that entered before it: it
 * bumps a generation counter and sets a closed flag, and exec()
 * revalidates both after acquiring the lock (and again before
 * spawning su / writing the command), so a call queued behind a
 * hung command can never start a fresh su after the user opted out
 * of root, cleared private data, or the activity was destroyed.
 * The shell only becomes usable again through an explicit reopen()
 * from a legitimate re-enable path (root toggled back on, activity
 * recreated with root still on); exec() itself never reopens. */
public class RootShell {
    private static final long TIMEOUT_MS = 8000;
    private static final int MAX_OUTPUT_CHARS = 1_000_000;
    private static final int MAX_LINE_CHARS = 65536;
    private static final int MAX_QUEUED_LINES = 256;
    private static final Object EOF = new Object();
    private static RootShell instance;

    private static class Session {
        final Process proc;
        final BufferedWriter in;
        final LinkedBlockingQueue<Object> lines =
            new LinkedBlockingQueue<>(MAX_QUEUED_LINES);
        volatile boolean dead;
        final AtomicBoolean destroyed = new AtomicBoolean();
        Session(Process proc, BufferedWriter in) {
            this.proc = proc;
            this.in = in;
        }
    }
    private volatile Session session;
    private final ReentrantLock execLock = new ReentrantLock(true);
    // Guards closed/generation. Never held while waiting on execLock
    // or doing command I/O, so close() stays non-blocking even when
    // a command is hung holding execLock. Lock order when nested:
    // execLock -> stateLock (brief checks only).
    private final Object stateLock = new Object();
    private boolean closed;
    private long generation;

    /** Caller holds stateLock. */
    private void checkOpenLocked(long gen) throws IOException {
        if (closed || gen != generation)
            throw new IOException("RootShell closed");
    }
    private void checkOpen(long gen) throws IOException {
        synchronized (stateLock) { checkOpenLocked(gen); }
    }
    /** Explicitly make the shell usable again after close(). Call
     *  only from a legitimate re-enable path; a no-op (and no
     *  generation bump, so queued legitimate calls stay valid) when
     *  the shell was never closed. Does not run su. */
    public void reopen() {
        synchronized (stateLock) {
            if (closed) { closed = false; generation++; }
        }
    }

    public static synchronized RootShell get() {
        if (instance == null) instance = new RootShell();
        return instance;
    }
    /** Whether a su binary exists, checked by file lookup only. This never
     *  executes su, so it is safe to call before the user opts in to root. */
    public static boolean isSuAvailable() {
        String[] dirs = {"/system/bin", "/system/xbin", "/sbin", "/vendor/bin",
            "/product/bin", "/system_ext/bin", "/data/adb/ksu/bin", "/data/adb/magisk"};
        for (String dir : dirs) {
            java.io.File f = new java.io.File(dir, "su");
            if (f.isFile() && f.canExecute()) return true;
        }
        String path = System.getenv("PATH");
        if (path != null) for (String dir : path.split(":")) {
            if (dir.isEmpty()) continue;
            java.io.File f = new java.io.File(dir, "su");
            if (f.isFile() && f.canExecute()) return true;
        }
        return false;
    }

    /** Read one line with a hard length cap. Overlong lines are
     *  truncated with an explicit marker and the remainder is drained
     *  to the newline, so the stream stays in sync for the marker
     *  line that ends the command. Returns null on EOF. */
    private static String readLineLimited(Reader r) throws IOException {
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        boolean truncated = false;
        int c;
        while ((c = r.read()) != -1) {
            any = true;
            if (c == '\n') break;
            if (sb.length() < MAX_LINE_CHARS) sb.append((char) c);
            else truncated = true;
        }
        if (!any) return null;
        int len = sb.length();
        if (len > 0 && sb.charAt(len - 1) == '\r') sb.setLength(len - 1);
        if (truncated) sb.append("...[line truncated]");
        return sb.toString();
    }

    private Session startLocked(long gen) throws Exception {
        final Process p;
        // Spawn decision and close() are mutually exclusive: either
        // su is spawned before close() marks the shell closed (and
        // close() then destroys that session), or the check fails
        // and no su is spawned at all. Runtime.exec only forks; it
        // does not wait for the root prompt.
        synchronized (stateLock) {
            checkOpenLocked(gen);
            p = Runtime.getRuntime().exec("su");
        }
        try {
            final BufferedReader out = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
            final Session s = new Session(p, new BufferedWriter(
                new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8)));
            Thread reader = new Thread(() -> {
                try {
                    String line;
                    while (!s.dead && (line = readLineLimited(out)) != null) {
                        // Backpressure: block (briefly, rechecking the
                        // session is still alive) instead of dropping
                        // lines or growing without bound. A destroyed
                        // session's reader exits instead of feeding a
                        // queue nobody will drain.
                        while (!s.dead && !s.lines.offer(line, 200, TimeUnit.MILLISECONDS)) {
                            // keep waiting for the consumer
                        }
                        if (s.dead) break;
                    }
                } catch (Exception ignored) {
                } finally {
                    s.dead = true;
                    if (!s.lines.offer(EOF)) { s.lines.poll(); s.lines.offer(EOF); }
                }
            }, "rootshell-reader");
            reader.setDaemon(true); reader.start();
            Thread err = new Thread(() -> {
                try {
                    byte[] buf = new byte[8192];
                    while (p.getErrorStream().read(buf) > 0) { }
                } catch (Exception ignored) {}
            }, "rootshell-stderr");
            err.setDaemon(true); err.start();
            // Publish only if no close() intervened while the reader
            // threads were starting; otherwise the catch below
            // destroys this never-published session.
            synchronized (stateLock) {
                checkOpenLocked(gen);
                session = s;
            }
            return s;
        } catch (Exception e) {
            synchronized (stateLock) {
                if (session != null && session.proc == p) session = null;
            }
            try { p.getOutputStream().close(); } catch (Exception ignored) {}
            try { p.getInputStream().close(); } catch (Exception ignored) {}
            try { p.getErrorStream().close(); } catch (Exception ignored) {}
            p.destroyForcibly();
            throw e;
        }
    }

    private void destroyLocked() {
        Session s = session;
        session = null;
        destroySession(s);
    }

    private void destroyIfCurrent(Session s) {
        if (session == s) session = null;
        destroySession(s);
    }

    private static void destroySession(Session s) {
        if (s == null || !s.destroyed.compareAndSet(false, true)) return;
        s.dead = true;
        try { s.in.close(); } catch (Exception ignored) {}
        try { s.proc.getOutputStream().close(); } catch (Exception ignored) {}
        try { s.proc.getInputStream().close(); } catch (Exception ignored) {}
        try { s.proc.getErrorStream().close(); } catch (Exception ignored) {}
        s.proc.destroyForcibly();
    }

    public String exec(String cmd) throws Exception {
        final long gen;
        synchronized (stateLock) {
            if (closed) throw new IOException("RootShell closed");
            gen = generation;
        }
        execLock.lockInterruptibly();
        try {
            // Revalidate after acquiring the lock: this call may
            // have queued behind a hung command while close() ran
            // (root opt-out, clear, activity destroy). It must fail
            // here instead of starting a fresh su, even if a later
            // reopen() already made the shell usable for new calls.
            checkOpen(gen);
            return execLocked(cmd, gen);
        } finally {
            execLock.unlock();
        }
    }

    private String execLocked(String cmd, long gen) throws Exception {
        Session s = session;
        if (s == null || s.dead || !s.proc.isAlive()) {
            destroyLocked();
            s = startLocked(gen);
        }
        // Drain anything a previous (timed-out/failed) command left in
        // this session's queue so it cannot be mistaken for this
        // command's output. Normally empty: exec is synchronized and
        // a failed exec destroys the session.
        s.lines.clear();
        if (s.dead || !s.proc.isAlive()) {
            // Reader hit EOF between the check above and the clear
            // (which may have dropped the EOF sentinel): restart once
            // instead of waiting out the full timeout on a dead shell.
            destroyLocked();
            s = startLocked(gen);
        }
        // Last check before the command reaches su: a close() that
        // landed while the session was being (re)started destroys
        // the session, and this call must not write into a
        // replacement shell from a newer generation.
        try {
            checkOpen(gen);
        } catch (IOException closedNow) {
            destroyIfCurrent(s);
            throw closedNow;
        }
        String marker = "__FIN_" + UUID.randomUUID().toString().replace("-", "") + "__";
        try {
            s.in.write(cmd + "; echo " + marker + "\n"); s.in.flush();
        } catch (Exception e) {
            destroyLocked();
            throw e;
        }
        StringBuilder sb = new StringBuilder();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
        try {
            while (true) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    destroyLocked();
                    throw new IOException("RootShell timeout");
                }
                Object item = s.lines.poll(remaining, TimeUnit.NANOSECONDS);
                if (item == null) {
                    destroyLocked();
                    throw new IOException("RootShell timeout");
                }
                if (item == EOF) {
                    destroyLocked();
                    throw new IOException("RootShell closed");
                }
                String line = (String) item;
                if (line.equals(marker)) break;
                sb.append(line).append("\n");
                if (sb.length() > MAX_OUTPUT_CHARS) {
                    destroyLocked();
                    throw new IOException("RootShell output too large");
                }
            }
        } catch (InterruptedException e) {
            destroyLocked();
            Thread.currentThread().interrupt();
            throw new IOException("RootShell interrupted", e);
        } catch (RuntimeException e) {
            destroyLocked();
            throw e;
        }
        return sb.toString();
    }
    public void close() {
        // Mark closed first, without waiting for execLock: queued
        // exec() calls then fail their generation check instead of
        // restarting su, and only an explicit reopen() revives the
        // shell. Safe to call synchronously from the UI thread: the
        // paths below only write "exit" to a live shell's stdin or
        // destroy the session, never wait for a command.
        synchronized (stateLock) {
            if (!closed) { closed = true; generation++; }
        }
        if (execLock.tryLock()) {
            try {
                Session s = session;
                try { if (s != null) { s.in.write("exit\n"); s.in.flush(); } }
                catch (Exception ignored) {}
                destroyLocked();
            } finally {
                execLock.unlock();
            }
        } else {
            // A command is hung holding the lock: destroying its
            // session makes exec() observe EOF and release the lock.
            Session s = session;
            session = null;
            destroySession(s);
        }
    }
}
