// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.adbagentmonitor.RootShell;

/** Host-side regression test for RootShell's timeout tree kill.
 *
 * Run with a fake `su` first on PATH (a script that execs /bin/sh),
 * so the persistent shell, its child and its grandchild are real
 * processes this test can observe. The command under test spawns a
 * child sleep and a grandchild sleep and then waits forever; the
 * 8-second RootShell timeout must kill the whole tree, leaving no
 * orphan sleep behind, and the next command must work on a fresh
 * session. A zombie counts as dead: it has been killed and only
 * awaits reaping by init. */
public class RootShellTimeoutTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static boolean alive(long pid) {
        Path stat = Paths.get("/proc", Long.toString(pid), "stat");
        try {
            String text = new String(Files.readAllBytes(stat),
                StandardCharsets.UTF_8);
            int close = text.lastIndexOf(") ");
            if (close < 0 || close + 2 >= text.length()) return true;
            return text.charAt(close + 2) != 'Z';
        } catch (IOException e) {
            return false;
        }
    }

    private static long readPid(Path file) throws Exception {
        for (int i = 0; i < 50; i++) {
            try {
                String text = new String(Files.readAllBytes(file),
                    StandardCharsets.UTF_8).trim();
                if (!text.isEmpty()) return Long.parseLong(text);
            } catch (IOException ignored) {}
            Thread.sleep(100);
        }
        throw new AssertionError("pid file never appeared: " + file);
    }

    private static void checkDead(long pid, String what)
            throws Exception {
        for (int i = 0; i < 30; i++) {
            if (!alive(pid)) return;
            Thread.sleep(100);
        }
        ProcessHandle.of(pid).ifPresent(ProcessHandle::destroyForcibly);
        throw new AssertionError(what + " survived the timeout: " + pid);
    }

    public static void main(String[] args) throws Exception {
        Path work = Paths.get(args.length > 0 ? args[0] : ".");
        Files.createDirectories(work);
        RootShell shell = RootShell.get();
        shell.reopen();

        String hello = shell.exec("echo hello");
        check("hello\n".equals(hello),
            "plain output polluted or wrong: " + hello);

        Path childPidFile = work.resolve("child.pid");
        Path grandchildPidFile = work.resolve("grandchild.pid");
        String command = "sleep 60 & echo $! > '" + childPidFile + "'; "
            + "sh -c 'sleep 60 & echo $! > \"" + grandchildPidFile
            + "\"; wait' & wait";
        long started = System.nanoTime();
        try {
            shell.exec(command);
            throw new AssertionError("hung command did not time out");
        } catch (IOException expected) {
            check(expected.getMessage() != null
                    && expected.getMessage().contains("timeout"),
                "unexpected failure: " + expected);
        }
        long elapsedMs = (System.nanoTime() - started) / 1_000_000;
        check(elapsedMs >= 7000 && elapsedMs < 30000,
            "timeout elapsed out of range: " + elapsedMs + " ms");

        checkDead(readPid(childPidFile), "child sleep");
        checkDead(readPid(grandchildPidFile), "grandchild sleep");

        String again = shell.exec("echo again");
        check("again\n".equals(again),
            "fresh session after timeout failed: " + again);

        shell.close();
        try {
            shell.exec("echo closed");
            throw new AssertionError("exec after close did not fail");
        } catch (IOException expected) {
            check(expected.getMessage() != null
                    && expected.getMessage().contains("closed"),
                "unexpected failure after close: " + expected);
        }
        shell.reopen();
        check("back\n".equals(shell.exec("echo back")),
            "exec after reopen failed");
        shell.close();
        System.out.println("RootShellTimeoutTest PASS");
    }
}
