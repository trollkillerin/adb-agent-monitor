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
 * recreated with root still on); exec() itself never reopens.
 *
 * Before the first command on a session, the shell reports its own
 * PID ($$, never reflection on hidden Process internals) and any
 * shell banner lines are discarded. On timeout, output overflow or
 * interruption of a running command, that PID is used to kill the
 * whole process tree still attached to the shell: descendants are
 * collected repeatedly, SIGSTOPped so they cannot spawn more, then
 * SIGKILLed and verified gone (zombies count as gone), with each
 * PID rechecked against its /proc start time before signalling so
 * a reused PID is never killed. The root of the tree must still
 * look like a shell (comm check) or the tree kill refuses. Limits,
 * stated plainly: a process that already detached and reparented
 * itself away from the shell before the timeout cannot be
 * attributed to the command safely and may survive, and if root
 * was turned off (close()) before the cleanup could start, no new
 * su is spawned for it -- the fallback is destroyForcibly() on the
 * direct su process only. */
public class RootShell {
    private static final long TIMEOUT_MS = 8000;
    private static final int MAX_OUTPUT_CHARS = 1_000_000;
    private static final int MAX_LINE_CHARS = 65536;
    private static final int MAX_QUEUED_LINES = 256;
    private static final int MAX_BANNER_LINES = 64;
    private static final long TREE_KILL_WAIT_MS = 3000;
    private static final String PID_PREFIX = "ADB_AGENT_MONITOR_PID=";
    private static final Object EOF = new Object();
    private static RootShell instance;

    private static class Session {
        final Process proc;
        final BufferedWriter in;
        final LinkedBlockingQueue<Object> lines =
            new LinkedBlockingQueue<>(MAX_QUEUED_LINES);
        volatile boolean dead;
        // The shell's own PID, learned from its $$ marker before the
        // first command; 0 until then. Used only to kill the tree
        // of a timed-out/overflowing/interrupted command.
        volatile long shellPid;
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

    /** Destroy the current session and kill the whole process tree
     *  still attached to its shell. Used when a command is hung
     *  (timeout), flooding (output overflow) or interrupted: merely
     *  destroying the direct su process would orphan the command's
     *  children. */
    private void destroyLockedTree(long gen) {
        Session s = session;
        session = null;
        destroySessionTree(s, gen);
    }

    private void destroyIfCurrent(Session s) {
        if (session == s) session = null;
        destroySession(s);
    }

    private static void closeSessionStreams(Session s) {
        try { s.in.close(); } catch (Exception ignored) {}
        try { s.proc.getOutputStream().close(); } catch (Exception ignored) {}
        try { s.proc.getInputStream().close(); } catch (Exception ignored) {}
        try { s.proc.getErrorStream().close(); } catch (Exception ignored) {}
    }

    private static void destroySession(Session s) {
        if (s == null || !s.destroyed.compareAndSet(false, true)) return;
        s.dead = true;
        closeSessionStreams(s);
        s.proc.destroyForcibly();
    }

    /** POSIX sh script, run as root via a one-shot su -c, that kills
     *  the tree rooted at the persistent shell. The shell PID is a
     *  validated integer embedded by killTreeScript(), never text
     *  from command output. Descendants are collected repeatedly
     *  and SIGSTOPped (children before the shell, post-order) until
     *  a full round finds nothing new, so a still-running child
     *  cannot keep spawning orphans while the kill proceeds; then
     *  every collected PID is SIGKILLed and verified gone, zombies
     *  counting as gone. Each PID is recorded with its /proc start
     *  time and rechecked before every signal, so a PID reused in
     *  the meantime is never signalled. Descendants are collected
     *  by one POSIX awk invocation per round reading
     *  /proc/<pid>/stat files passed by the shell glob; vanished files are skipped, stat is parsed
     *  after the last ") " so a comm containing spaces or
     *  parentheses cannot shift the fields, and starttime is
     *  field 20 of the remainder (field 22 of the full stat).
     *  No process-listing tool dependency: trimmed Toybox/BusyBox
     *  builds do not always provide one with parent filtering.
     *  The tree root must still
     *  have a shell comm, or the script refuses (exit 2) rather
     *  than kill an unrelated tree. Bounded: at most 4096 PIDs,
     *  50 collect rounds and about 2 s of verification. A process
     *  in uninterruptible sleep can outlast the verification; the
     *  script then exits 1 and the caller still destroys su. */
    // Package-private: MainActivity reuses this exact script for
    // a timed-out one-shot root command instead of keeping a
    // second, weaker recursive kill.
    static String killTreeScript(long shellPid) {
        return "root=" + shellPid + "; "
            + "comm=$(cat /proc/$root/comm 2>/dev/null); "
            + "case \"$comm\" in sh|mksh|bash|ash|dash|su) ;; "
            + "*) exit 2;; esac; "
            + "stat_rest(){ s=$(cat /proc/$1/stat 2>/dev/null) "
            + "|| return 1; printf '%s' \"${s##*) }\"; }; "
            + "start_of(){ r=$(stat_rest $1) || return 1; "
            + "set -- $r; printf '%s' \"${20}\"; }; "
            + "state_of(){ r=$(stat_rest $1) || return 1; "
            + "set -- $r; printf '%s' \"$1\"; }; "
            + "collect(){ set --; for f in /proc/[0-9]*/stat; do [ -f \"$f\" ] && set -- \"$@\" \"$f\"; done; out=\"\"; if [ $# -gt 0 ]; then out=$(awk -v root=\"$root\" 'BEGIN{for(i=1;i<ARGC;i++){f=ARGV[i];if((getline line<f)<=0){close(f);continue}close(f);split(f,fp,\"/\");pid=fp[3];if(pid!~/^[0-9]+$/)continue;if(!match(line,/.*\\) /))continue;rest=substr(line,RLENGTH+1);split(rest,rf,\" \");ppid[pid]=rf[2];start[pid]=rf[20];comm[pid]=substr(line,index(line,\"(\")+1,RLENGTH-index(line,\"(\")-2);kids[rf[2]]=kids[rf[2]]\" \"pid}queued[root]=1;st[1]=root;sf[1]=0;sp=1;count=0;while(sp>0){pid=st[sp];flag=sf[sp];sp--;if(flag){if(!(pid in isroot)){print pid\":\"start[pid];if(++count>=4096)exit}}else{st[++sp]=pid;sf[sp]=1;m=split(kids[pid],ch,\" \");for(j=m;j>=1;j--){c=ch[j];if(c!=\"\"&&!(c in queued)){queued[c]=1;st[++sp]=c;sf[sp]=0}}}}}' \"$@\"); fi; if [ -n \"$out\" ]; then printf '%s\\n' \"$out\"; else st=$(start_of $root) && printf '%s:%s\\n' \"$root\" \"$st\"; fi; }; "
            + "seen=' '; count=0; round=0; "
            + "while [ $round -lt 50 ]; do "
            + "round=$((round+1)); added=0; "
            + "for e in $(collect); do pid=${e%%:*}; st=${e#*:}; "
            + "case \"$seen\" in *\" $pid:\"*) continue;; esac; "
            + "if [ \"$(start_of $pid)\" = \"$st\" ]; then "
            + "seen=\"$seen$pid:$st \"; count=$((count+1)); added=1; "
            + "kill -STOP $pid 2>/dev/null; fi; "
            + "if [ $count -ge 4096 ]; then break; fi; "
            + "done; "
            + "if [ $added -eq 0 ] || [ $count -ge 4096 ]; "
            + "then break; fi; "
            + "done; "
            + "for e in $seen; do pid=${e%%:*}; st=${e#*:}; "
            + "if [ \"$(start_of $pid)\" = \"$st\" ]; "
            + "then kill -9 $pid 2>/dev/null; fi; done; "
            + "try=0; "
            + "while [ $try -lt 40 ]; do alive=0; "
            + "for e in $seen; do pid=${e%%:*}; st=${e#*:}; "
            + "if [ \"$(start_of $pid)\" = \"$st\" ] "
            + "&& [ \"$(state_of $pid)\" != Z ]; "
            + "then alive=1; kill -9 $pid 2>/dev/null; fi; done; "
            + "if [ $alive -eq 0 ]; then exit 0; fi; "
            + "try=$((try+1)); sleep 0.05 2>/dev/null || sleep 1; "
            + "done; exit 1";
    }

    private void destroySessionTree(Session s, long gen) {
        if (s == null || !s.destroyed.compareAndSet(false, true)) return;
        s.dead = true;
        long shellPid = s.shellPid;
        if (shellPid > 1 && shellPid <= Integer.MAX_VALUE) {
            Process killer = null;
            try {
                // Spawn decision and close() are mutually exclusive,
                // exactly as in startLocked(): either the cleanup su
                // is spawned before close() marks the shell closed,
                // or root was turned off first and no new su runs
                // for the cleanup at all.
                synchronized (stateLock) {
                    checkOpenLocked(gen);
                    killer = Runtime.getRuntime().exec(new String[]{
                        "su", "-c", killTreeScript(shellPid)});
                }
            } catch (Exception ignored) {
                killer = null;
            }
            if (killer != null) {
                final Process k = killer;
                Thread drain = new Thread(() -> {
                    try {
                        byte[] buf = new byte[8192];
                        while (k.getInputStream().read(buf) > 0) { }
                    } catch (Exception ignored) {}
                }, "rootshell-killtree-stdout");
                drain.setDaemon(true); drain.start();
                Thread drainErr = new Thread(() -> {
                    try {
                        byte[] buf = new byte[8192];
                        while (k.getErrorStream().read(buf) > 0) { }
                    } catch (Exception ignored) {}
                }, "rootshell-killtree-stderr");
                drainErr.setDaemon(true); drainErr.start();
                try {
                    if (!k.waitFor(TREE_KILL_WAIT_MS,
                            TimeUnit.MILLISECONDS))
                        k.destroyForcibly();
                } catch (InterruptedException e) {
                    k.destroyForcibly();
                    Thread.currentThread().interrupt();
                } catch (Exception ignored) {
                    k.destroyForcibly();
                }
            }
        }
        closeSessionStreams(s);
        s.proc.destroyForcibly();
    }

    public String exec(String cmd) throws Exception {
        return exec(cmd, TIMEOUT_MS);
    }

    /** Exec with a caller-chosen deadline. The root-permission
     *  probe in Settings uses a longer one so the owner has time
     *  to answer the root manager's grant prompt; every other
     *  caller keeps the default TIMEOUT_MS bound. */
    public String exec(String cmd, long timeoutMs) throws Exception {
        if (timeoutMs <= 0) throw new IllegalArgumentException("timeoutMs");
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
            return execLocked(cmd, gen, timeoutMs);
        } finally {
            execLock.unlock();
        }
    }

    /** Learn the shell's own PID before the first command on a
     *  session, discarding any shell banner lines. The marker is
     *  printed by the shell itself ($$) before any command output
     *  exists, so command output cannot spoof the PID the tree
     *  kill later targets; the kill script additionally refuses a
     *  root whose comm is not a shell. Shares the command's
     *  deadline: a su prompt that is never granted times out here,
     *  before the command is sent, so nothing was spawned to
     *  orphan and the plain destroy is enough. */
    private void learnShellPid(Session s, long deadline) throws Exception {
        if (s.shellPid > 0) return;
        try {
            s.in.write("printf '" + PID_PREFIX + "%s\\n' \"$$\"\n");
            s.in.flush();
        } catch (Exception e) {
            destroyLocked();
            throw e;
        }
        int bannerLines = 0;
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
                if (line.startsWith(PID_PREFIX)) {
                    try {
                        long pid = Long.parseLong(
                            line.substring(PID_PREFIX.length()).trim());
                        if (pid > 1 && pid <= Integer.MAX_VALUE) {
                            s.shellPid = pid;
                            return;
                        }
                    } catch (NumberFormatException ignored) {}
                }
                if (++bannerLines > MAX_BANNER_LINES) {
                    destroyLocked();
                    throw new IOException("RootShell banner too large");
                }
            }
        } catch (InterruptedException e) {
            destroyLocked();
            Thread.currentThread().interrupt();
            throw new IOException("RootShell interrupted", e);
        }
    }

    private String execLocked(String cmd, long gen, long timeoutMs)
            throws Exception {
        // One deadline for the PID handshake (first command on a
        // session) plus the command itself, so a slow su grant
        // cannot stretch the total wait beyond the caller's bound.
        long deadline = System.nanoTime()
            + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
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
        // Last check before anything reaches su: a close() that
        // landed while the session was being (re)started destroys
        // the session, and this call must not write into a
        // replacement shell from a newer generation.
        try {
            checkOpen(gen);
        } catch (IOException closedNow) {
            destroyIfCurrent(s);
            throw closedNow;
        }
        learnShellPid(s, deadline);
        // The handshake may have waited on a su grant while close()
        // ran; revalidate before the command itself is written.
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
        try {
            while (true) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    destroyLockedTree(gen);
                    throw new IOException("RootShell timeout");
                }
                Object item = s.lines.poll(remaining, TimeUnit.NANOSECONDS);
                if (item == null) {
                    destroyLockedTree(gen);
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
                    destroyLockedTree(gen);
                    throw new IOException("RootShell output too large");
                }
            }
        } catch (InterruptedException e) {
            destroyLockedTree(gen);
            Thread.currentThread().interrupt();
            throw new IOException("RootShell interrupted", e);
        } catch (RuntimeException e) {
            destroyLockedTree(gen);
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
            // No tree kill here: close() means root was turned off,
            // so no new su may run for cleanup; descendants of the
            // hung command may survive this path, as documented.
            Session s = session;
            session = null;
            destroySession(s);
        }
    }
}
