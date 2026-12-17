// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.content.*;
import org.json.JSONObject;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

public class Store {
    public static class Event {
        public String id, commandId, ts, type, command, output, stderr, outputRef;
        public int exit; public long epoch;
    }
    /** Explicit protocol verdict for one submitted event. The client
     *  only clears its local block / writes its identity-delivered
     *  marker from these fields, never from the HTTP status alone. */
    public static class AddResult {
        public String status = "accepted";
        public String allowConnect;
        public String identity;
        public boolean duplicate;
        public boolean blocked;
        public boolean agentIpAccepted;
    }
    public interface Listener { void onEvent(Event e); }
    private static Store instance;
    public static synchronized Store get(Context c) {
        if (instance == null) instance = new Store(c.getApplicationContext());
        return instance;
    }
    private final Context ctx;
    public final List<Event> events = Collections.synchronizedList(new ArrayList<>());
    public synchronized List<Event> snapshot() { return new ArrayList<>(events); }
    public final List<Listener> listeners = new CopyOnWriteArrayList<>();
    public volatile boolean connected = false;
    public volatile long lastSeenMs = 0;
    public volatile String agentIp = "";
    public volatile String sentAgentName = "";
    public volatile boolean blockedAll = false;
    public volatile boolean loading = false;
    public volatile long blockedAt = 0;
    public volatile int executing = 0;
    // seenIds stores SHA-256 hashes of event ids, persisted in
    // seen-ids.txt so dedup (including allow_connect and identity)
    // survives process death and clear-log. Hashes only: no event
    // content is retained by the dedup record.
    private final Set<String> seenIds = new LinkedHashSet<>();
    // addLock serializes the add pipeline; ioLock serializes file
    // mutation (append/trim/clear). Neither is the Store monitor, so
    // snapshot()/status reads are not blocked behind fsync I/O.
    // Lock order: addLock -> ioLock -> this.
    private final Object addLock = new Object();
    private final Object ioLock = new Object();
    private volatile long lastIdentityEpoch = 0;
    private volatile long identityResetEpoch = 0;
    private int addsSinceTrim = 0;
    private final Map<String,Long> activeIds = new HashMap<>();
    // Storage quotas (DoS bounds): history file, saved large outputs,
    // in-memory events and the output cache are all byte-capped, not only
    // count-capped.
    static final int MAX_EVENTS = 5000;
    static final long MAX_HISTORY_BYTES = 8L * 1024 * 1024;
    static final long MAX_OUTPUTS_BYTES = 32L * 1024 * 1024;
    static final int MAX_CACHE_ENTRIES = 8;
    static final int MAX_CACHE_CHARS = 2_000_000;
    static final int MAX_LINE_CHARS = 2_000_000;
    private long eventsApproxBytes = 0;
    private final Map<String,String> outputCache =
        new LinkedHashMap<String,String>(16, 0.75f, true);
    private int outputCacheChars = 0;
    private synchronized String cacheGet(String key) { return outputCache.get(key); }
    private synchronized void cachePut(String key, String value) {
        String old = outputCache.put(key, value);
        outputCacheChars += (int)utf8Bytes(value) - (old == null ? 0 : (int)utf8Bytes(old));
        while (outputCache.size() > MAX_CACHE_ENTRIES || outputCacheChars > MAX_CACHE_CHARS) {
            java.util.Iterator<Map.Entry<String,String>> it = outputCache.entrySet().iterator();
            if (!it.hasNext()) break;
            Map.Entry<String,String> eldest = it.next();
            outputCacheChars -= (int)utf8Bytes(eldest.getValue());
            it.remove();
        }
    }
    private synchronized void cacheClear() { outputCache.clear(); outputCacheChars = 0; }
    /** Strings in the language the user picked in the app, resolved fresh
     *  each time so a language change applies without recreating Store. */
    private String loc(int resId, Object... args) {
        return LocaleHelper.wrap(ctx).getString(resId, args);
    }
    private volatile boolean identityResetPending = false;
    public boolean identityResetPending() { return identityResetPending; }
    // A reset that could not be completed (rename/commit/delete
    // failure) leaves identity data behind. This flag tombstones
    // it: the sent name/media are never displayed while it is set,
    // and re-enabling the identity opt-in must first retry the
    // reset successfully (see SettingsActivity), so a failed reset
    // cannot resurrect the old identity on reactivation. Cleared
    // only by a successful reset or a freshly accepted identity.
    private volatile boolean identityResetFailed = false;
    public boolean identityResetFailed() { return identityResetFailed; }
    // Set when the user enables agent identity (or resets it while
    // enabled): authenticated responses carry identityRequested=true
    // until an identity is accepted, so the client/agent learns it
    // should configure/send name/logo/animations. Cleared on accept
    // and on clear-data; derived false whenever the opt-in is off.
    private volatile boolean identityRequestedPending = false;
    public boolean identityRequested() {
        return ctx.getSharedPreferences("cfg",0)
                .getBoolean("allow_agent_identity", false)
            && (identityRequestedPending || identityResetPending);
    }
    public boolean requestIdentity() {
        boolean ok = ctx.getSharedPreferences("cfg",0).edit()
            .putBoolean("identity_requested_pending", true).commit();
        if (ok) identityRequestedPending = true;
        return ok;
    }
    public volatile String lastStateTs = "";
    public volatile long lastStateEpoch = 0;
    private Store(Context c) { ctx = c; agentIp = c.getSharedPreferences("adbmonitor",0).getString("agentIp",""); blockedAll = c.getSharedPreferences("adbmonitor",0).getBoolean("blockedAll", false); blockedAt = c.getSharedPreferences("adbmonitor",0).getLong("blockedAtMs", 0); sentAgentName = sanitizeAgentName(c.getSharedPreferences("cfg",0).getString("sent_agent_name","")); identityResetPending = c.getSharedPreferences("cfg",0).getBoolean("identity_reset_pending", false); lastIdentityEpoch = c.getSharedPreferences("cfg",0).getLong("identity_epoch", 0); identityResetEpoch = c.getSharedPreferences("cfg",0).getLong("identity_reset_epoch", 0); identityResetFailed = c.getSharedPreferences("cfg",0).getBoolean("identity_reset_failed", false); identityRequestedPending = c.getSharedPreferences("cfg",0).getBoolean("identity_requested_pending", false); String nip = normalizeIp(agentIp); if (nip != null) agentIp = nip; loadSeenIds(); cleanupIdentityOrphans(); if (!c.getSharedPreferences("cfg",0).getBoolean("allow_agent_identity", false) && identityDataPresent()) { identityResetFailed = true; identityResetPending = true; if (identityResetEpoch <= 0) identityResetEpoch = System.currentTimeMillis() / 1000L; } load(); }
    private boolean identityDataPresent() {
        if (sentAgentName != null && !sentAgentName.isEmpty()) return true;
        for (String kind : new String[]{"logo","idle","working"})
            if (!identityHash(kind).isEmpty() || identityFile(kind).isFile())
                return true;
        return false;
    }
    private File jsonl() { return new File(ctx.getFilesDir(), "events.jsonl"); }
    private File seenFile() { return new File(ctx.getFilesDir(), "seen-ids.txt"); }
    private static String seenKey(String id) {
        try { return sha256(id.getBytes(StandardCharsets.UTF_8)); }
        catch (Exception e) { return id; }
    }
    private void loadSeenIds() {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(seenFile()), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.matches("[0-9a-f]{64}")) seenIds.add(line);
            }
        } catch (Exception ignored) {}
        trimSeenIdsLocked();
    }
    /** Caller holds this. Appends and fsyncs before the verdict is
     *  returned; false means the id must not be treated as seen. */
    private boolean persistSeenLocked(String key) {
        try (FileOutputStream fos = new FileOutputStream(seenFile(), true)) {
            fos.write((key + "\n").getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
            return true;
        } catch (Exception e) { return false; }
    }
    private boolean markSeenLocked(String id) {
        String key = seenKey(id);
        if (seenIds.contains(key)) return true;
        if (!persistSeenLocked(key)) return false;
        seenIds.add(key);
        trimSeenIdsLocked();
        return true;
    }
    private boolean isSeenLocked(String id) { return seenIds.contains(seenKey(id)); }
    private void trimSeenIdsLocked() {
        boolean trimmed = false;
        while (seenIds.size() > 10000) {
            java.util.Iterator<String> it = seenIds.iterator();
            it.next(); it.remove(); trimmed = true;
        }
        if (!trimmed) return;
        rewriteSeenLocked();
    }
    private void rewriteSeenLocked() {
        // Rewrite compacted, fsynced, renamed over the old file.
        try {
            File tmp = new File(ctx.getFilesDir(), "seen-ids.txt.tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                for (String k : seenIds)
                    fos.write((k + "\n").getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            if (!tmp.renameTo(seenFile())) tmp.delete();
            else syncDir(ctx.getFilesDir());
        } catch (Exception ignored) {}
    }
    // Best-effort directory fsync so a rename into dir survives a
    // crash. Os.open with O_DIRECTORY is used instead of
    // FileInputStream(dir): opening a directory as a stream fails
    // with EISDIR on some kernels/filesystems, which would make
    // this a silent no-op exactly where durability matters.
    static void syncDir(File dir) {
        java.io.FileDescriptor fd = null;
        try {
            // OsConstants does not expose O_DIRECTORY; its value
            // is 0200000 on every ABI this app ships (arm, arm64,
            // x86, x86_64).
            fd = android.system.Os.open(dir.getPath(),
                android.system.OsConstants.O_RDONLY | 0200000, 0);
            android.system.Os.fsync(fd);
        } catch (Exception ignored) {
        } finally {
            if (fd != null) {
                try { android.system.Os.close(fd); }
                catch (Exception ignored) {}
            }
        }
    }
    private void cleanupIdentityOrphans() {
        try {
            File[] fs = ctx.getFilesDir().listFiles();
            if (fs != null) for (File f : fs) {
                String n = f.getName();
                if (n.startsWith("identity-") && (n.contains(".tmp-")
                        || n.contains(".bak-") || n.contains(".reset-")))
                    f.delete();
            }
        } catch (Exception ignored) {}
    }
    static long utf8Bytes(String v) {
        return v == null ? 0 : v.getBytes(StandardCharsets.UTF_8).length;
    }
    static boolean validIp(String ip) {
        if (ip == null) return false;
        if (ip.startsWith("::ffff:")) return validIp(ip.substring(7));
        if (ip.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            for (String part : ip.split("\\.")) if (Integer.parseInt(part) > 255) return false;
            return true;
        }
        try {
            java.net.InetAddress a = java.net.InetAddress.getByName(ip);
            return ip.contains(":") && a instanceof java.net.Inet6Address
                && ip.matches("[0-9a-fA-F:]+");
        } catch (Exception e) { return false; }
    }
    // Canonical form as ss reports it: dotted IPv4 (mapped ::ffff:a.b.c.d
    // becomes a.b.c.d) and compressed lowercase IPv6.
    static String normalizeIp(String ip) {
        if (!validIp(ip)) return null;
        try {
            byte[] b = java.net.InetAddress.getByName(ip).getAddress();
            if (b.length == 4)
                return (b[0] & 0xff) + "." + (b[1] & 0xff) + "." + (b[2] & 0xff) + "." + (b[3] & 0xff);
            boolean mapped = true;
            for (int i = 0; i < 10; i++) if (b[i] != 0) mapped = false;
            if (mapped && b[10] == (byte) 0xff && b[11] == (byte) 0xff)
                return (b[12] & 0xff) + "." + (b[13] & 0xff) + "." + (b[14] & 0xff) + "." + (b[15] & 0xff);
            int[] g = new int[8];
            for (int i = 0; i < 8; i++) g[i] = ((b[2*i] & 0xff) << 8) | (b[2*i+1] & 0xff);
            int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
            for (int i = 0; i < 8; i++) {
                if (g[i] == 0) {
                    if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
                    if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
                } else { curStart = -1; curLen = 0; }
            }
            if (bestLen < 2) bestStart = -1;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; ) {
                if (i == bestStart) {
                    if (sb.length() == 0 || sb.charAt(sb.length()-1) != ':') sb.append(':');
                    sb.append(':');
                    i += bestLen;
                    if (i >= 8) break;
                    continue;
                }
                if (sb.length() > 0 && sb.charAt(sb.length()-1) != ':') sb.append(':');
                sb.append(Integer.toHexString(g[i]));
                i++;
            }
            return sb.toString();
        } catch (Exception e) { return null; }
    }

    /** Display name hardening: strips control, bidi-override/isolate and
     *  zero-width characters so a sent (or typed) name cannot spoof the
     *  surrounding UI, collapses whitespace and caps at 40 code points. */
    public static String sanitizeAgentName(String n) {
        if (n == null) return "";
        StringBuilder b = new StringBuilder();
        int codePoints = 0;
        boolean lastWasSpace = true;
        for (int i = 0; i < n.length() && codePoints < 40; ) {
            int cp = n.codePointAt(i);
            i += Character.charCount(cp);
            if (Character.isISOControl(cp)) continue;
            int type = Character.getType(cp);
            if (type == Character.FORMAT) continue; // bidi controls, ZW*, BOM, soft hyphen
            if (cp == 0x061C || (cp >= 0x202A && cp <= 0x202E)
                    || (cp >= 0x2066 && cp <= 0x2069)) continue;
            if (Character.isWhitespace(cp)) {
                if (lastWasSpace) continue;
                b.append(' '); lastWasSpace = true; codePoints++;
                continue;
            }
            b.appendCodePoint(cp); lastWasSpace = false; codePoints++;
        }
        return b.toString().trim();
    }
    public String displayAgentName() {
        String manual = sanitizeAgentName(ctx.getSharedPreferences("cfg",0).getString("agent_name",""));
        if (!manual.isEmpty()) return manual;
        if (ctx.getSharedPreferences("cfg",0).getBoolean("allow_agent_identity", false)
                && !identityResetFailed
                && sentAgentName != null && !sentAgentName.isEmpty()) return sentAgentName;
        return loc(R.string.agent_generic);
    }
    public File identityFile(String kind) { return new File(ctx.getFilesDir(), "identity-" + kind + ".bin"); }
    public String identityHash(String kind) {
        return ctx.getSharedPreferences("cfg",0).getString("identity_" + kind + "_sha256", "");
    }
    /** In-app identity reset / opt-out. Atomic from the user's
     *  point of view: media files are first renamed aside, the
     *  preference change (name, hashes, reset-pending) is committed,
     *  and only then are the old files deleted. If the commit fails
     *  the files are renamed back and false is returned, so the UI
     *  never claims a reset that did not persist. Any failure also
     *  tombstones the leftover identity (identityResetFailed):
     *  it is not displayed, and re-enabling the opt-in retries the
     *  reset first, so it cannot resurrect on reactivation. The
     *  reset-pending flag is reported as identityReset in
     *  authenticated server
     *  responses until an identity is explicitly accepted, so the
     *  client drops its delivered marker and resends -- including
     *  after the user re-enables the opt-in. */
    public boolean resetIdentity() {
        synchronized (addLock) { synchronized (ioLock) { synchronized (this) {
            return resetIdentityLocked();
        } } }
    }
    /** Caller holds the reset locks. Tombstones a failed reset in
     *  memory and, best effort, in preferences: even when the main
     *  reset commit itself is what failed, the in-memory flag
     *  suppresses display and gates reactivation for this process,
     *  and the constructor re-derives it after a restart from
     *  identity data present while the opt-in is off. */
    private void markResetFailedLocked() {
        identityResetEpoch = Math.max(identityResetEpoch,
            System.currentTimeMillis() / 1000L);
        identityResetPending = true;
        identityResetFailed = true;
        try {
            ctx.getSharedPreferences("cfg",0).edit()
                .putBoolean("identity_reset_pending", true)
                .putBoolean("identity_reset_failed", true)
                .putLong("identity_reset_epoch", identityResetEpoch)
                .commit();
        } catch (Exception ignored) {}
    }
    private boolean resetIdentityLocked() {
        // Drop orphans from an earlier failed attempt so a retry
        // can succeed; the reset locks exclude in-flight staging.
        cleanupIdentityOrphans();
        String stamp = UUID.randomUUID().toString();
        java.util.Map<File,File> moved = new LinkedHashMap<>();
        for (String kind : new String[]{"logo","idle","working"}) {
            File f = identityFile(kind);
            if (f.isFile()) {
                File aside = new File(ctx.getFilesDir(),
                    "identity-" + kind + ".reset-" + stamp);
                if (!f.renameTo(aside)) {
                    for (java.util.Map.Entry<File,File> e : moved.entrySet())
                        e.getValue().renameTo(e.getKey());
                    markResetFailedLocked();
                    return false;
                }
                moved.put(f, aside);
            }
        }
        long resetEpoch = System.currentTimeMillis() / 1000L;
        SharedPreferences.Editor e = ctx.getSharedPreferences("cfg",0).edit()
            .remove("sent_agent_name")
            .putLong("identity_reset_epoch", resetEpoch)
            .putBoolean("identity_reset_pending", true)
            .putBoolean("identity_requested_pending", true)
            .remove("identity_reset_failed");
        for (String kind : new String[]{"logo","idle","working"})
            e.remove("identity_" + kind + "_sha256");
        if (!e.commit()) {
            for (java.util.Map.Entry<File,File> en : moved.entrySet())
                en.getValue().renameTo(en.getKey());
            markResetFailedLocked();
            return false;
        }
        sentAgentName = "";
        identityRequestedPending = true;
        identityResetPending = true;
        identityResetFailed = false;
        identityResetEpoch = resetEpoch;
        boolean deleted = true;
        for (File aside : moved.values())
            if (!aside.delete() && aside.exists()) deleted = false;
        syncDir(ctx.getFilesDir());
        for (String kind : new String[]{"logo","idle","working"})
            if (identityFile(kind).exists()) deleted = false;
        if (!deleted) { markResetFailedLocked(); return false; }
        Event ev = new Event(); ev.type = "identity"; notifyListeners(ev);
        return true;
    }
    /** Block state is security state: commit() so a process death
     *  right after "Disconnect all clients" (or an allow_connect)
     *  cannot resurrect the opposite state from an unflushed apply().
     *  This is also the entry point the UI should use to set the
     *  server-side block even when root is unavailable for killing
     *  adbd clients. Returns false when the commit failed, in which
     *  case the in-memory state is left unchanged. */
    public synchronized boolean setBlockedAll(boolean blocked, long atMs) {
        boolean ok = ctx.getSharedPreferences("adbmonitor",0).edit()
            .putBoolean("blockedAll", blocked)
            .putLong("blockedAtMs", blocked ? atMs : 0)
            .commit();
        if (ok) { blockedAll = blocked; blockedAt = blocked ? atMs : 0; }
        return ok;
    }
    private static String sha256(byte[] data) throws Exception {
        byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder b = new StringBuilder();
        for (byte x : h) b.append(String.format(Locale.ROOT, "%02x", x));
        return b.toString();
    }
    private static boolean magic(byte[] d, String kind) {
        if (d.length < 12) return false;
        boolean png = (d[0]&0xff)==0x89 && d[1]=='P' && d[2]=='N' && d[3]=='G';
        boolean jpg = (d[0]&0xff)==0xff && (d[1]&0xff)==0xd8 && (d[2]&0xff)==0xff;
        boolean webp = d[0]=='R'&&d[1]=='I'&&d[2]=='F'&&d[3]=='F'&&d[8]=='W'&&d[9]=='E'&&d[10]=='B'&&d[11]=='P';
        boolean gif = d[0]=='G'&&d[1]=='I'&&d[2]=='F'&&d[3]=='8';
        return kind.equals("logo") ? (png || jpg || webp) : (gif || webp);
    }
    private static int le24(byte[] d, int o) { return (d[o]&0xff)|((d[o+1]&0xff)<<8)|((d[o+2]&0xff)<<16); }
    private static boolean animationDurationOk(byte[] d) {
        try {
            if (d[0]=='G') { // GIF graphic-control delays, centiseconds
                long total = 0; int frames = 0;
                for (int i = 0; i + 7 < d.length; i++) {
                    if ((d[i]&0xff)==0x21 && (d[i+1]&0xff)==0xf9 && d[i+2]==4) {
                        total += ((d[i+4]&0xff)|((d[i+5]&0xff)<<8)) * 10L; frames++;
                        if (total > 10000 || frames > 240) return false;
                    }
                }
                return frames > 0;
            }
            // WebP: sum ANMF frame durations (24-bit little endian).
            long total = 0; int frames = 0;
            for (int i = 12; i + 24 <= d.length; ) {
                String tag = new String(d, i, 4, StandardCharsets.US_ASCII);
                int size = (d[i+4]&0xff)|((d[i+5]&0xff)<<8)|((d[i+6]&0xff)<<16)|((d[i+7]&0xff)<<24);
                if (size < 0 || i + 8L + size > d.length) return frames > 0;
                if (tag.equals("ANMF")) {
                    if (size < 16) return false;
                    total += le24(d, i + 8 + 12); frames++;
                    if (total > 10000 || frames > 240) return false;
                }
                i += 8 + size + (size & 1);
            }
            return frames > 0;
        } catch (Exception e) { return false; }
    }
    private static class StagedMedia {
        String kind; String hash; File tmp; File backup; boolean delete;
    }
    /** Validate one supplied media object completely (strict base64,
     *  size, magic, hash, dimensions, animation duration) without
     *  changing any stored state. Returns null when invalid. A
     *  staged entry with tmp == null means the identical verified
     *  file is already stored. */

    /** Removes EXIF/XMP (and comment/text) metadata from identity media
     *  before it is stored: JPEG APP1/COM segments, PNG eXIf and text
     *  chunks, WebP EXIF/XMP chunks, and GIF comment (0xFE),
     *  plain-text (0x01) and application (0xFF) extensions -- the
     *  NETSCAPE2.0/ANIMEXTS1.0 looping application extension is
     *  kept, since it carries no metadata and animations need it.
     *  A structurally malformed GIF is rejected, not stored. The
     *  supplied hash still identifies the original for
     *  dedup; only the stripped bytes ever reach disk. Unparseable
     *  structure returns the input only when no metadata marker is
     *  present, otherwise null (rejected). */
    static byte[] stripIdentityMetadata(byte[] d) {
        try {
            if (d.length >= 2 && (d[0]&0xff)==0xff && (d[1]&0xff)==0xd8) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                out.write(d[0]); out.write(d[1]);
                int i = 2;
                while (i + 4 <= d.length) {
                    if ((d[i]&0xff) != 0xff) return null;
                    int marker = d[i+1]&0xff;
                    if (marker == 0xda) { out.write(d, i, d.length - i); return out.toByteArray(); }
                    int len = ((d[i+2]&0xff) << 8) | (d[i+3]&0xff);
                    if (len < 2 || i + 2 + len > d.length) return null;
                    boolean drop = marker == 0xe1 || marker == 0xfe
                        || (marker >= 0xe2 && marker <= 0xef);
                    if (!drop) out.write(d, i, 2 + len);
                    i += 2 + len;
                }
                return null;
            }
            if (d.length >= 8 && (d[0]&0xff)==0x89 && d[1]=='P') {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                out.write(d, 0, 8);
                int i = 8;
                while (i + 12 <= d.length) {
                    long len = ((d[i]&0xffL)<<24)|((d[i+1]&0xffL)<<16)|((d[i+2]&0xffL)<<8)|(d[i+3]&0xffL);
                    if (len > d.length || i + 12 + len > d.length) return null;
                    String type = new String(d, i+4, 4, StandardCharsets.US_ASCII);
                    boolean drop = type.equals("eXIf") || type.equals("tEXt")
                        || type.equals("iTXt") || type.equals("zTXt") || type.equals("tIME");
                    if (!drop) out.write(d, i, (int)(12 + len));
                    i += 12 + (int)len;
                    if (type.equals("IEND")) break;
                }
                return out.toByteArray();
            }
            if (d.length >= 12 && d[0]=='R' && d[8]=='W') {
                java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
                body.write(d, 8, 4);
                int i = 12;
                while (i + 8 <= d.length) {
                    String tag = new String(d, i, 4, StandardCharsets.US_ASCII);
                    long size = (d[i+4]&0xffL)|((d[i+5]&0xffL)<<8)|((d[i+6]&0xffL)<<16)|((d[i+7]&0xffL)<<24);
                    if (size > d.length || i + 8 + size > d.length) return null;
                    int chunk = (int)(8 + size + (size & 1));
                    if (!tag.equals("EXIF") && !tag.equals("XMP "))
                        body.write(d, i, Math.min(chunk, d.length - i));
                    i += chunk;
                }
                byte[] b = body.toByteArray();
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                out.write(new byte[]{'R','I','F','F'});
                int riff = b.length;
                out.write(riff & 0xff); out.write((riff>>8)&0xff);
                out.write((riff>>16)&0xff); out.write((riff>>24)&0xff);
                out.write(b);
                return out.toByteArray();
            }
            if (d.length >= 6 && d[0]=='G' && d[1]=='I' && d[2]=='F') {
                // Parse the block structure and drop metadata
                // extensions for real: comment, plain-text and
                // application extensions (XMP/Exif live in the
                // latter) never reach disk, wherever they appear.
                // Only the looping application extension is kept.
                // Anything unparseable is rejected (null).
                if (d.length < 13) return null;
                String header = new String(d, 0, 6, StandardCharsets.US_ASCII);
                if (!header.equals("GIF87a") && !header.equals("GIF89a"))
                    return null;
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                out.write(d, 0, 13); // header + logical screen descriptor
                int i = 13;
                int packed = d[10] & 0xff;
                if ((packed & 0x80) != 0) { // global color table
                    int gct = 3 * (1 << ((packed & 0x07) + 1));
                    if (i + gct > d.length) return null;
                    out.write(d, i, gct); i += gct;
                }
                boolean trailer = false;
                while (i < d.length) {
                    int introducer = d[i] & 0xff;
                    if (introducer == 0x3b) { // trailer; drop any trailing bytes
                        out.write(d[i]); i++; trailer = true; break;
                    }
                    if (introducer == 0x21) { // extension
                        if (i + 2 > d.length) return null;
                        int label = d[i + 1] & 0xff;
                        int start = i; i += 2;
                        int firstBlock = -1, firstLen = 0;
                        while (true) { // data sub-blocks
                            if (i >= d.length) return null;
                            int block = d[i] & 0xff; i++;
                            if (block == 0) break;
                            if (i + block > d.length) return null;
                            if (firstBlock < 0) { firstBlock = i; firstLen = block; }
                            i += block;
                        }
                        boolean keep;
                        if (label == 0xf9) { // graphic control: delays/disposal
                            if (firstLen != 4) return null;
                            keep = true;
                        } else if (label == 0xff && firstLen == 11) {
                            String app = new String(d, firstBlock, 11,
                                StandardCharsets.US_ASCII);
                            keep = app.equals("NETSCAPE2.0")
                                || app.equals("ANIMEXTS1.0");
                        } else {
                            // Comment, plain text, other application
                            // and unknown extensions: dropped.
                            keep = false;
                        }
                        if (keep) out.write(d, start, i - start);
                        continue;
                    }
                    if (introducer == 0x2c) { // image descriptor
                        if (i + 10 > d.length) return null;
                        int start = i;
                        int imgPacked = d[i + 9] & 0xff;
                        i += 10;
                        if ((imgPacked & 0x80) != 0) { // local color table
                            int lct = 3 * (1 << ((imgPacked & 0x07) + 1));
                            if (i + lct > d.length) return null;
                            i += lct;
                        }
                        if (i >= d.length) return null;
                        i++; // LZW minimum code size
                        while (true) { // image data sub-blocks
                            if (i >= d.length) return null;
                            int block = d[i] & 0xff; i++;
                            if (block == 0) break;
                            if (i + block > d.length) return null;
                            i += block;
                        }
                        out.write(d, start, i - start);
                        continue;
                    }
                    return null; // unknown block introducer
                }
                return trailer ? out.toByteArray() : null;
            }
            return d;
        } catch (Exception e) { return null; }
    }
    private StagedMedia validateIdentityMedia(String kind, JSONObject media) {
        try {
            String hash = media.optString("sha256", "").toLowerCase(Locale.ROOT);
            String b64 = media.optString("data", "");
            int max = kind.equals("logo") ? 256 * 1024 : 1024 * 1024;
            if (!hash.matches("[0-9a-f]{64}") || b64.isEmpty()
                    || b64.length() > ((max + 2) / 3) * 4 + 4
                    || !b64.matches("[A-Za-z0-9+/]+={0,2}")) return null;
            byte[] data = android.util.Base64.decode(b64, android.util.Base64.NO_WRAP);
            if (data.length == 0 || data.length > max || !magic(data, kind)) return null;
            if (!sha256(data).equals(hash)) return null;
            data = stripIdentityMetadata(data);
            if (data == null || data.length == 0 || !magic(data, kind)) return null;
            android.graphics.BitmapFactory.Options o = new android.graphics.BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            android.graphics.BitmapFactory.decodeByteArray(data, 0, data.length, o);
            if (o.outWidth < 1 || o.outHeight < 1 || o.outWidth > 512 || o.outHeight > 512) return null;
            if (!kind.equals("logo") && !animationDurationOk(data)) return null;
            StagedMedia st = new StagedMedia();
            st.kind = kind; st.hash = hash;
            File current = identityFile(kind);
            if (hash.equals(identityHash(kind)) && current.isFile()) {
                // Already stored: verify the file really is that
                // content, not a corrupted/replaced leftover.
                byte[] existing = java.nio.file.Files.readAllBytes(current.toPath());
                if (sha256(existing).equals(sha256(data))) return st;
            }
            st.tmp = new File(ctx.getFilesDir(),
                "identity-" + kind + ".tmp-" + UUID.randomUUID());
            try (FileOutputStream fos = new FileOutputStream(st.tmp)) {
                fos.write(data); fos.getFD().sync();
            }
            return st;
        } catch (Exception ignored) { return null; }
    }
    /** Returns the explicit identity verdict: "accepted" only when
     *  the opt-in is on and the whole identity was stored atomically
     *  (every field validated first, files swapped with rollback,
     *  one preference commit for name + hashes + reset-pending);
     *  "ignored_opt_out" when the user has not opted in (nothing is
     *  stored and the client must not mark it delivered);
     *  "rejected_invalid" when supplied media/name was unusable, in
     *  which case the previous identity is left completely intact.
     *  A full identity event is authoritative: a kind (or the name)
     *  absent from it is removed, so media the agent stopped sending
     *  does not linger. An identity object attached to another event
     *  is a partial update; an explicit null kind deletes that kind. */
    private synchronized String handleIdentity(JSONObject identity, boolean fullSet, Event event) {
        if (identity == null) return null;
        if (!ctx.getSharedPreferences("cfg",0).getBoolean("allow_agent_identity", false))
            return "ignored_opt_out";
        // After a failed reset, leftover identity data is
        // tombstoned. A fresh identity is therefore treated as a
        // full set even when attached to another event: kinds (or
        // the name) absent from it are deleted instead of letting
        // the leftover media survive under the new identity when
        // the tombstone clears on accept.
        if (identityResetFailed) fullSet = true;
        // Freshness/dedup: an old queued or redelivered identity event
        // must never overwrite a newer identity (or resurrect one after
        // a reset). Same event id already applied is an idempotent
        // accept; older/equal epoch with a different id is stale.
        long nowSec = System.currentTimeMillis() / 1000L;
        long eventEpoch = event != null && event.epoch > 0 ? event.epoch : nowSec;
        if (event != null && isSeenLocked(event.id)
                && eventEpoch <= lastIdentityEpoch) {
            if (identityRequestedPending) {
                identityRequestedPending = false;
                try { ctx.getSharedPreferences("cfg",0).edit()
                    .remove("identity_requested_pending").commit(); }
                catch (Exception ignored) {}
            }
            return "accepted";
        }
        if (eventEpoch <= identityResetEpoch
                || (lastIdentityEpoch > 0 && eventEpoch < lastIdentityEpoch)
                || (lastIdentityEpoch > 0 && eventEpoch == lastIdentityEpoch
                    && (event == null || !isSeenLocked(event.id))))
            return "rejected_stale";
        if (eventEpoch > nowSec + 60) return "rejected_stale";
        boolean hasName = identity.has("name") && !identity.isNull("name");
        boolean anyField = hasName;
        String newName = null;
        if (hasName) {
            Object rawName = identity.opt("name");
            if (!(rawName instanceof String)) return "rejected_invalid";
            newName = sanitizeAgentName((String) rawName);
            if (!((String) rawName).trim().isEmpty() && newName.isEmpty())
                return "rejected_invalid";
        } else if (fullSet) {
            newName = "";
        }
        java.util.List<StagedMedia> staged = new ArrayList<>();
        for (String kind : new String[]{"logo","idle","working"}) {
            if (identity.has(kind) && !identity.isNull(kind)) {
                anyField = true;
                JSONObject media = identity.optJSONObject(kind);
                StagedMedia st = media == null ? null
                    : validateIdentityMedia(kind, media);
                if (st == null) {
                    for (StagedMedia x : staged) if (x.tmp != null) x.tmp.delete();
                    return "rejected_invalid";
                }
                staged.add(st);
            } else if (fullSet || identity.has(kind)) {
                StagedMedia st = new StagedMedia();
                st.kind = kind; st.delete = true;
                staged.add(st);
            }
        }
        if (!anyField && !fullSet) return "rejected_invalid";
        // Swap files with rollback, then one preference commit.
        String stamp = UUID.randomUUID().toString();
        java.util.List<StagedMedia> swapped = new ArrayList<>();
        boolean filesOk = true;
        for (StagedMedia st : staged) {
            File target = identityFile(st.kind);
            if (target.isFile()) {
                st.backup = new File(ctx.getFilesDir(),
                    "identity-" + st.kind + ".bak-" + stamp);
                if (!target.renameTo(st.backup)) { filesOk = false; break; }
            }
            swapped.add(st);
            if (!st.delete && st.tmp != null && !st.tmp.renameTo(target)) {
                filesOk = false; break;
            }
            if (!st.delete && st.tmp == null && st.backup != null) {
                // Identical verified content: put it back.
                if (!st.backup.renameTo(target)) { filesOk = false; break; }
                st.backup = null;
            }
        }
        boolean prefsOk = false;
        if (filesOk) {
            SharedPreferences.Editor e = ctx.getSharedPreferences("cfg",0).edit();
            if (newName != null) e.putString("sent_agent_name", newName);
            for (StagedMedia st : staged) {
                if (st.delete) e.remove("identity_" + st.kind + "_sha256");
                else e.putString("identity_" + st.kind + "_sha256", st.hash);
            }
            e.putBoolean("identity_reset_pending", false);
            e.remove("identity_requested_pending");
            e.remove("identity_reset_failed");
            e.putLong("identity_epoch", eventEpoch);
            prefsOk = e.commit();
        }
        if (!filesOk || !prefsOk) {
            for (StagedMedia st : swapped) {
                File target = identityFile(st.kind);
                if (st.backup != null) {
                    target.delete();
                    st.backup.renameTo(target);
                } else if (!st.delete && st.tmp != null) {
                    target.delete();
                }
            }
            for (StagedMedia st : staged) if (st.tmp != null) st.tmp.delete();
            return "rejected_invalid";
        }
        for (StagedMedia st : staged) {
            if (st.backup != null) st.backup.delete();
            if (st.tmp != null) st.tmp.delete();
        }
        if (newName != null) sentAgentName = newName;
        identityResetPending = false;
        identityRequestedPending = false;
        identityResetFailed = false;
        lastIdentityEpoch = eventEpoch;
        if (event != null) markSeenLocked(event.id);
        Event ev = new Event(); ev.type = "identity"; notifyListeners(ev);
        return "accepted";
    }
    /** Reads one line with a hard length cap; overlong lines are skipped
     *  to the next newline and reported as empty, so a corrupt or hostile
     *  history file cannot force unbounded allocations. */
    private static String readLineLimited(BufferedReader r) throws IOException {
        StringBuilder sb = new StringBuilder();
        boolean overlong = false;
        int c;
        boolean any = false;
        while ((c = r.read()) != -1) {
            any = true;
            if (c == '\n') break;
            if (sb.length() < MAX_LINE_CHARS) sb.append((char) c);
            else overlong = true;
        }
        if (!any) return null;
        if (overlong) return "";
        int len = sb.length();
        if (len > 0 && sb.charAt(len - 1) == '\r') sb.setLength(len - 1);
        return sb.toString();
    }
    private void load() { loading = true;
        trimJsonl();
        File f = jsonl(); if (!f.exists()) { activeIds.clear(); executing = 0; connected = false; lastSeenMs = 0; saveActive(); loading = false; return; }
        java.util.List<String> missingSeen = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line; while ((line = readLineLimited(r)) != null) {
                if (line.trim().isEmpty()) continue;
                try {
                    Event ev = parse(new JSONObject(line), true);
                    // Control events are never persisted anymore; old
                    // history lines of those types must not resurrect
                    // a block, a presence or an agent IP on load.
                    if (isControlType(ev.type)) continue;
                    if (!isSeenLocked(ev.id)) missingSeen.add(seenKey(ev.id));
                    apply(ev, false, false);
                } catch (Exception ignored) {}
            }
        } catch (Exception ignored) {}
        if (!missingSeen.isEmpty()) {
            try (FileOutputStream fos = new FileOutputStream(seenFile(), true)) {
                for (String k : missingSeen)
                    fos.write((k + "\n").getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            } catch (Exception ignored) {}
            synchronized (this) { trimSeenIdsLocked(); }
        }
        // Loaded history is a record, not live state: it must not
        // resurrect connected/working/lastSeen after a restart, with
        // or without the reconnection block. Persisted active ids
        // are purged for the same reason; only a fresh live event
        // (presence/command/identity/heartbeat) marks state again.
        activeIds.clear(); executing = 0; connected = false;
        lastSeenMs = 0; saveActive(); loading = false;
    }
    /** Keeps the newest history within count and byte quotas, including
     *  the bytes of referenced large-output files, and deletes output
     *  files that are no longer referenced or no longer fit. */
    private void trimJsonl() { synchronized (ioLock) { trimJsonlLocked(); } }
    private void trimJsonlLocked() {
        java.util.Set<String> keep = new HashSet<>();
        boolean scanned = false;
        try {
            File f = jsonl();
            if (!f.exists()) {
                scanned = true;
            } else {
                java.util.ArrayDeque<String> lines = new java.util.ArrayDeque<>();
                long historyBytes = 0;
                try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = readLineLimited(r)) != null) {
                        if (line.trim().isEmpty()) continue;
                        try {
                            if (isControlType(new JSONObject(line)
                                    .optString("type"))) continue;
                        } catch (Exception ignored) {}
                        lines.addLast(line);
                        historyBytes += utf8Bytes(line) + 1L;
                        while (lines.size() > MAX_EVENTS || historyBytes > MAX_HISTORY_BYTES) {
                            String dropped = lines.pollFirst();
                            if (dropped == null) break;
                            historyBytes -= utf8Bytes(dropped) + 1L;
                        }
                    }
                }
                // Referenced-output byte quota, newest first: older events
                // whose output file no longer fits are dropped entirely.
                File dir = new File(ctx.getFilesDir(), "outputs");
                long outputBytes = 0;
                java.util.List<String> keptNewestFirst = new ArrayList<>();
                java.util.Iterator<String> desc = lines.descendingIterator();
                while (desc.hasNext()) {
                    String line = desc.next();
                    String ref = null;
                    try {
                        JSONObject j = new JSONObject(line);
                        if (j.has("outputRef") && !j.isNull("outputRef")) ref = j.optString("outputRef");
                    } catch (Exception ignored) {}
                    if (ref != null && isSafeOutputRef(ref) && !keep.contains(ref)) {
                        long size = new File(dir, ref).length();
                        if (outputBytes + size > MAX_OUTPUTS_BYTES) continue;
                        outputBytes += size;
                        keep.add(ref);
                    } else if (ref != null && !isSafeOutputRef(ref)) {
                        continue;
                    }
                    keptNewestFirst.add(line);
                }
                Collections.reverse(keptNewestFirst);
                File tmp = new File(ctx.getFilesDir(), "events.jsonl.tmp");
                try (FileOutputStream fos = new FileOutputStream(tmp);
                     BufferedWriter w = new BufferedWriter(new OutputStreamWriter(fos, StandardCharsets.UTF_8))) {
                    for (String line : keptNewestFirst) { w.write(line); w.write('\n'); }
                    w.flush(); fos.getFD().sync();
                }
                if (tmp.renameTo(f)) { scanned = true; syncDir(ctx.getFilesDir()); }
                else tmp.delete();
            }
        } catch (Exception ignored) {}
        if (!scanned) return;
        try {
            File dir = new File(ctx.getFilesDir(), "outputs");
            File[] fs = dir.listFiles();
            if (fs != null) for (File fo : fs)
                if (fo.isFile() && !keep.contains(fo.getName())) fo.delete();
            synchronized (this) {
                java.util.Iterator<String> it = outputCache.keySet().iterator();
                while (it.hasNext()) {
                    String key = it.next();
                    if (!keep.contains(key)) {
                        outputCacheChars -= (int)utf8Bytes(outputCache.get(key));
                        it.remove();
                    }
                }
            }
        } catch (Exception ignored) {}
    }
    static boolean isSafeOutputRef(String ref) {
        return ref != null && ref.matches("[A-Za-z0-9][A-Za-z0-9._-]*\\.txt")
            && !ref.contains("..");
    }
    private static String field(JSONObject j, String key, int max, boolean fromDisk) {
        String v = j.optString(key, "");
        if (v.length() > max) {
            if (!fromDisk) throw new IllegalArgumentException(key + " too long");
            v = v.substring(0, max);
        }
        return v;
    }
    static boolean isControlType(String type) {
        return "presence".equals(type) || "allow_connect".equals(type)
            || "identity".equals(type) || "heartbeat".equals(type);
    }
    private static final java.util.Set<String> KNOWN_TYPES =
        new HashSet<>(Arrays.asList("command_start", "command_end",
            "connect_end", "disconnect_end", "pair_end", "tcpip_end",
            "reconnect_end", "command", "presence", "allow_connect",
            "identity", "heartbeat"));
    /** Head+tail truncation with an explicit marker: a long command
     *  or stream is shortened, never rejected/lost as a whole event. */
    private static String truncateMarked(String v, int max, String what) {
        if (v == null || v.length() <= max) return v == null ? "" : v;
        String marker = "\n...[" + what + " truncated: "
            + (v.length() - max) + " chars omitted]...\n";
        int keep = Math.max(0, max - marker.length());
        int head = keep * 2 / 3;
        return v.substring(0, head) + marker
            + v.substring(v.length() - (keep - head));
    }
    private Event parse(JSONObject j, boolean fromDisk) throws Exception {
        Event e = new Event();
        e.id = field(j, "id", 128, fromDisk);
        if (e.id.isEmpty()) e.id = UUID.randomUUID().toString();
        e.commandId = field(j, "commandId", 128, fromDisk);
        e.ts = field(j, "ts", 64, fromDisk);
        e.type = field(j, "type", 32, fromDisk);
        if (e.type.isEmpty()) e.type = "command";
        if (!KNOWN_TYPES.contains(e.type)) {
            if (!fromDisk) throw new IllegalArgumentException("bad type");
            e.type = "command";
        }
        // Long commands are kept (head+tail, marked), not rejected:
        // rejecting them quarantined the whole command record.
        e.command = truncateMarked(j.optString("command", ""), 262144, "command");
        e.exit = j.optInt("exit", 0); e.epoch = j.optLong("epoch", 0);
        // An outputRef arriving over the network is never trusted: it could
        // point at another event's file. Only refs this app wrote to its
        // own history file are read back, and only in safe basename form.
        e.outputRef = null;
        if (fromDisk && j.has("outputRef") && !j.isNull("outputRef")) {
            String ref = j.optString("outputRef");
            if (isSafeOutputRef(ref)) e.outputRef = ref;
        }
        String out = truncateMarked(j.optString("output", ""),
            4 * 1024 * 1024, "output");
        e.stderr = truncateMarked(j.optString("stderr", ""),
            1024 * 1024, "stderr");
        if (isBinaryGarbage(e.stderr))
            e.stderr = loc(R.string.binary_output_omitted);
        // Recorded output is kept verbatim: no personal-build marker
        // phrases are stripped or rewritten here.
        e.output = out;
        // stderr is shown, not dropped: the UI renders Event.output,
        // so stderr is merged into it under an explicit [stderr]
        // label (and persisted merged, exactly once). Event.stderr
        // keeps the separate stream for any future consumer.
        if (!e.stderr.isEmpty()) {
            e.output = e.output.isEmpty()
                ? "[stderr]\n" + e.stderr
                : e.output + "\n[stderr]\n" + e.stderr;
        }
        return e;
    }
    /** Loopback/CGNAT/RFC1918/link-local/ULA only: the agent IP is
     *  used to recognise the agent's adbd client, so a public or
     *  documentation address is never a legitimate value. */
    static boolean isPrivateAgentIp(String normalized) {
        if (normalized == null) return false;
        try {
            byte[] b = java.net.InetAddress.getByName(normalized).getAddress();
            if (b.length == 4) {
                int a = b[0] & 0xff, c = b[1] & 0xff;
                return a == 127 || a == 10 || (a == 172 && c >= 16 && c <= 31)
                    || (a == 192 && c == 168) || (a == 100 && (c & 0xc0) == 64)
                    || (a == 169 && c == 254);
            }
            boolean loopback = true;
            for (int i = 0; i < 15; i++) if (b[i] != 0) loopback = false;
            if (loopback && b[15] == 1) return true;
            int a = b[0] & 0xff, c = b[1] & 0xff;
            return (a & 0xfe) == 0xfc || (a == 0xfe && (c & 0xc0) == 0x80);
        } catch (Exception ex) { return false; }
    }
    /** A live event is recent enough to mark connection state when
     *  its epoch is within the 45 s presence-expiry window (with a
     *  60 s future clock-skew tolerance, matching allow_connect).
     *  Queued events older than that are still accepted into history
     *  -- including while the reconnection block is on -- but they
     *  do not resurrect connected/working/lastSeen. Control events
     *  (presence/identity/heartbeat) are sent synchronously and are
     *  never queued by the client, so a missing epoch there means
     *  "arriving live now"; a present-but-old epoch is stale. */
    static boolean isRecentLive(Event e, long nowMs, boolean control) {
        if (e.epoch <= 0) return control;
        long epochMs = e.epoch * 1000L;
        return epochMs >= nowMs - 45000 && epochMs <= nowMs + 60000;
    }
    private void markConnected(long nowMs) {
        connected = true;
        lastSeenMs = nowMs;
    }

    public AddResult add(JSONObject j) throws Exception {
        return add(j, null);
    }
    /** peerIp is the authenticated connection's source address (null
     *  for in-app events). Control events (presence/allow_connect/
     *  identity/heartbeat) are never persisted to events.jsonl and
     *  never trigger a full UI refill. */
    public AddResult add(JSONObject j, String peerIp) throws Exception {
        synchronized (addLock) { return addLocked(j, peerIp); }
    }
    private AddResult addLocked(JSONObject j, String peerIp) throws Exception {
        Event e = parse(j, false);
        executingCount();
        AddResult result = new AddResult();
        result.blocked = blockedAll;
        if (isBinaryGarbage(e.output)) { e.output = loc(R.string.binary_output_omitted); e.outputRef = null; }
        long nowMs = System.currentTimeMillis();
        if ("heartbeat".equals(e.type)) {
            if (isRecentLive(e, nowMs, true)) markConnected(nowMs);
            result.blocked = blockedAll;
            return result;
        }
        JSONObject identity = j.optJSONObject("identity");
        if (identity == null && "identity".equals(e.type)) identity = j;
        if (identity != null && !"allow_connect".equals(e.type)
                && !"presence".equals(e.type) && !"heartbeat".equals(e.type))
            result.identity = handleIdentity(identity, "identity".equals(e.type), e);
        if ("identity".equals(e.type)) {
            // Identity delivery is confirmed even while blockedAll;
            // the block stays on (result.blocked) and only an
            // explicit allow_connect lifts it.
            if (isRecentLive(e, nowMs, true)) markConnected(nowMs);
            result.status = result.identity == null ? "accepted" : result.identity;
            result.blocked = blockedAll;
            return result;
        }
        if ("presence".equals(e.type)) {
            boolean recentPresence = isRecentLive(e, nowMs, true);
            // agentIp is validated against the peer: a CGNAT peer may
            // only claim its own address; a loopback peer (local
            // forwarder) may claim a private/CGNAT address, which is
            // how the agent's adbd client is recognised. Anything
            // else leaves agentIp untouched.
            String nip = normalizeIp(e.command);
            String peer = normalizeIp(peerIp);
            boolean peerLoopback = peer != null
                && (peer.startsWith("127.") || "::1".equals(peer));
            if (recentPresence && nip != null && isPrivateAgentIp(nip)
                    && (peerLoopback || nip.equals(peer))) {
                if (nip.equals(agentIp)) {
                    result.agentIpAccepted = true;
                } else if (ctx.getSharedPreferences("adbmonitor",0).edit()
                        .putString("agentIp", nip).commit()) {
                    agentIp = nip;
                    result.agentIpAccepted = true;
                }
                // Persist failure: keep the old IP and report
                // agentIpAccepted=false instead of claiming it.
            }
            // Presence marks connected even while blockedAll: the
            // block gates reconnection, it does not hide a live
            // connection or stop event delivery.
            if (recentPresence) markConnected(nowMs);
            result.blocked = blockedAll;
            return result;
        }
        if ("allow_connect".equals(e.type)) {
            // Idempotent only after validation and persistence: the
            // id is marked seen solely for an accepted allow_connect,
            // so a rejected (stale/future) one keeps its verdict on
            // retry and a persistence failure can be retried with the
            // same id instead of being poisoned as a duplicate.
            synchronized (this) { if (isSeenLocked(e.id)) {
                result.duplicate = true;
                result.allowConnect = blockedAll ? "duplicate_blocked" : "duplicate";
                result.status = result.allowConnect;
                result.blocked = blockedAll;
                return result;
            } }
            if (e.epoch <= 0 || (blockedAll
                    && e.epoch * 1000L < blockedAt - 60000)) {
                // Stale allow_connect (queued/replayed from before the
                // block): explicit rejection, block stays on.
                result.allowConnect = "rejected_stale";
                result.status = "rejected_stale";
                result.blocked = blockedAll;
                return result;
            }
            if (e.epoch > nowMs / 1000L + 60) {
                result.allowConnect = "rejected_future";
                result.status = "rejected_future";
                result.blocked = blockedAll;
                return result;
            }
            if (blockedAll && !setBlockedAll(false, 0))
                throw new IOException("could not persist unblock");
            synchronized (this) {
                if (!markSeenLocked(e.id))
                    throw new IOException("could not persist seen id");
            }
            // Lifting the block does not disconnect anything: keep a
            // fresh connected state, drop only a stale one. The next
            // presence/command re-marks it after a real reconnect.
            if (lastSeenMs <= 0 || nowMs - lastSeenMs > 45000)
                connected = false;
            result.allowConnect = "accepted";
            result.blocked = false;
            Event ev = new Event(); ev.type = "allow_connect";
            notifyListeners(ev);
            return result;
        }
        boolean duplicateEvent;
        synchronized (this) {
            duplicateEvent = isSeenLocked(e.id);
            if (!duplicateEvent && !markSeenLocked(e.id))
                throw new IOException("could not persist seen id");
        }
        if (duplicateEvent) {
            result.duplicate = true;
            result.status = "duplicate";
            result.blocked = blockedAll;
            // A recent live redelivery (lost response, client retry)
            // still confirms delivery/state, even while blocked; an
            // old replay does not resurrect anything.
            if (isRecentLive(e, nowMs, false)) {
                if ("disconnect_end".equals(e.type)) {
                    if (!(connected && lastSeenMs > 0
                            && e.epoch * 1000L < lastSeenMs - 45000)) {
                        connected = false;
                        activeIds.clear(); executing = 0; saveActive();
                    }
                } else if ("command_start".equals(e.type)
                        || "command_end".equals(e.type)
                        || ("connect_end".equals(e.type) && e.exit == 0
                            && e.output != null
                            && e.output.contains("connected to"))) {
                    if (e.epoch >= lastStateEpoch) markConnected(nowMs);
                }
            }
            return result;
        }
        long now0 = System.currentTimeMillis();
        activeIds.entrySet().removeIf(en -> now0 - en.getValue() > 10 * 60 * 1000);
        synchronized (ioLock) {
        try {
        if (e.output != null && e.output.length() > 65536) {
            File dir = new File(ctx.getFilesDir(), "outputs"); dir.mkdirs();
            // Name is a hash of id + content hash: distinct ids that would
            // sanitize to the same string cannot collide or overwrite.
            String name = sha256((e.id + "\n" + sha256(e.output.getBytes(StandardCharsets.UTF_8)))
                .getBytes(StandardCharsets.UTF_8)) + ".txt";
            File tmp = new File(dir, name + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(e.output.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            if (!tmp.renameTo(new File(dir, name))) { tmp.delete(); throw new java.io.IOException("rename"); }
            e.outputRef = name; e.output = "";
        }
        JSONObject out = new JSONObject();
        out.put("id", e.id); out.put("commandId", e.commandId == null ? "" : e.commandId); out.put("ts", e.ts); out.put("type", e.type);
        out.put("command", e.command); out.put("exit", e.exit); out.put("epoch", e.epoch);
        if (e.outputRef != null) out.put("outputRef", e.outputRef); else out.put("output", e.output == null ? "" : e.output);
        try (FileOutputStream fos = new FileOutputStream(jsonl(), true)) {
            fos.write((out.toString() + "\n").getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
        }
        } catch (Exception ex) {
            synchronized (this) {
                seenIds.remove(seenKey(e.id));
                rewriteSeenLocked();
            }
            throw ex;
        }
        }
        apply(e, true, true);
        // Enforce byte quotas promptly, not only every 100 events.
        boolean overQuota = jsonl().length() > MAX_HISTORY_BYTES;
        if (!overQuota && e.outputRef != null) {
            File[] fs = new File(ctx.getFilesDir(), "outputs").listFiles();
            long total = 0;
            if (fs != null) for (File fo : fs) total += fo.length();
            overQuota = total > MAX_OUTPUTS_BYTES;
        }
        if (overQuota || ++addsSinceTrim >= 100) { addsSinceTrim = 0; trimJsonl(); }
        result.blocked = blockedAll;
        return result;
    }
    static boolean isBinaryGarbage(String out){
        if (out == null || out.length() < 200) return false;
        int bad = 0, n = Math.min(out.length(), 4000);
        for (int i = 0; i < n; i++) if (out.charAt(i) == '\uFFFD') bad++;
        return bad > n / 10;
    }
    private static long approxBytes(Event e) {
        long n = 64;
        n += utf8Bytes(e.command) + utf8Bytes(e.output) + utf8Bytes(e.ts);
        return n;
    }
    private synchronized void apply(Event e, boolean notify, boolean live) {
        if (isBinaryGarbage(e.output)) { e.output = loc(R.string.binary_output_omitted); e.outputRef = null; }
        seenIds.add(seenKey(e.id));
        long now = System.currentTimeMillis();
        activeIds.entrySet().removeIf(en -> now - en.getValue() > 10 * 60 * 1000);
        boolean recent = live && isRecentLive(e, now, false);
        boolean newerThanState = e.epoch <= 0 || e.epoch >= lastStateEpoch;
        if (live && "command_start".equals(e.type)) {
            // Only a recent live start marks Working. An old queued
            // start (or one loaded from history) is recorded, but it
            // must not resurrect an executing command.
            if (recent && newerThanState
                    && e.commandId != null && !e.commandId.isEmpty())
                activeIds.put(e.commandId, now);
        } else if (live && e.type != null && e.type.endsWith("_end")
                && e.commandId != null && !e.commandId.isEmpty()) {
            activeIds.remove(e.commandId);
        }
        executing = activeIds.size();
        if (notify) saveActive();
        if (isControlType(e.type)) return;
        events.add(e);
        eventsApproxBytes += approxBytes(e);
        while (events.size() > MAX_EVENTS || eventsApproxBytes > MAX_HISTORY_BYTES) {
            Event dropped = events.remove(0);
            eventsApproxBytes -= approxBytes(dropped);
            if (events.isEmpty()) { eventsApproxBytes = 0; break; }
        }
        if (!live) {
            // History load: remember the newest state epoch so an
            // older queued event flushed after the restart cannot
            // resurrect state, but mark nothing connected/working.
            if (e.epoch > 0 && e.epoch <= now / 1000L + 60
                    && ("command_start".equals(e.type)
                        || "command_end".equals(e.type)
                        || "connect_end".equals(e.type)
                        || "disconnect_end".equals(e.type)))
                lastStateEpoch = Math.max(lastStateEpoch, e.epoch);
            if (e.ts != null && e.ts.compareTo(lastStateTs) > 0)
                lastStateTs = e.ts;
            return;
        }
        // Live state transitions. The reconnection block never
        // suppresses these: blockedAll only gates the wrapper's
        // connect/pair/tcpip/reconnect path and is lifted only by
        // an explicit allow_connect, never by these events.
        if ("disconnect_end".equals(e.type)
                || (e.type != null && e.type.startsWith("disconnect"))) {
            boolean staleDisconnect = e.epoch > 0 && connected
                && lastSeenMs > 0 && e.epoch * 1000L < lastSeenMs - 45000;
            if (!staleDisconnect && newerThanState) {
                connected = false;
                activeIds.clear(); executing = 0; saveActive();
                if (e.ts != null) lastStateTs = e.ts;
                if (e.epoch > 0)
                    lastStateEpoch = Math.max(lastStateEpoch, e.epoch);
            }
        } else if (recent && newerThanState
                && (("connect_end".equals(e.type) && e.exit == 0
                        && e.output != null
                        && e.output.contains("connected to"))
                    || "command_start".equals(e.type)
                    || "command_end".equals(e.type))) {
            markConnected(now);
            if (e.ts != null) lastStateTs = e.ts;
            if (e.epoch > 0)
                lastStateEpoch = Math.max(lastStateEpoch, e.epoch);
        }
        if (notify) notifyListeners(e);
    }
    // Listener notifications are coalesced: a burst of events (spool
    // flush after an outage) collapses into one dispatch per 200 ms
    // window instead of one full UI refill per event. Presence never
    // notifies at all (handled in add()), so the 15 s heartbeat does
    // not rebuild the list; the status timer covers the dot.
    private final java.util.concurrent.ScheduledExecutorService notifyExecutor =
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "store-notify"); t.setDaemon(true); return t;
        });
    private Event pendingNotify;
    private boolean notifyScheduled;
    private void notifyListeners(Event e) {
        if (e != null && "presence".equals(e.type)) return;
        synchronized (this) {
            pendingNotify = e;
            if (notifyScheduled) return;
            notifyScheduled = true;
        }
        notifyExecutor.schedule(() -> {
            Event ev;
            synchronized (Store.this) {
                ev = pendingNotify; pendingNotify = null;
                notifyScheduled = false;
            }
            for (Listener l : listeners) {
                try { l.onEvent(ev); } catch (Throwable ignored) {}
            }
        }, 200, java.util.concurrent.TimeUnit.MILLISECONDS);
    }
    private void saveActive() {
        try {
            org.json.JSONArray a = new org.json.JSONArray();
            for (java.util.Map.Entry<String,Long> en : activeIds.entrySet()) {
                org.json.JSONObject o = new org.json.JSONObject();
                o.put("id", en.getKey()); o.put("ts", en.getValue()); a.put(o);
            }
            ctx.getSharedPreferences("cfg", Context.MODE_PRIVATE).edit()
                .putString("active_ids", a.toString()).apply();
        } catch (Exception ignored) {}
    }
    /** Working timeout: a command_start whose command_end never
     *  arrives (client killed, response lost) stops marking Working
     *  after 10 minutes. Pruning runs on every read and on every
     *  event type -- presence alone must not keep a stale Working
     *  alive forever. */
    public synchronized int executingCount() {
        long now = System.currentTimeMillis();
        boolean changed = activeIds.entrySet()
            .removeIf(en -> now - en.getValue() > 10 * 60 * 1000);
        executing = activeIds.size();
        if (changed) saveActive();
        return executing;
    }
    public synchronized void clearActive() { activeIds.clear(); executing = 0; saveActive(); }
    /** Clears history and large outputs; returns false when the
     *  deletion could not be verified, so the UI does not claim a
     *  wipe that left data behind. */
    public boolean clearHistory() {
        synchronized (addLock) { synchronized (ioLock) { synchronized (this) {
            return clearHistoryLocked();
        } } }
    }
    private boolean clearHistoryLocked() {
        // seenIds (hashes only) are deliberately kept across clear and
        // restart: a redelivered old event must not resurrect cleared
        // history or lift the block.
        boolean ok = true;
        try (FileOutputStream fos = new FileOutputStream(jsonl(), false)) {
            fos.getFD().sync();
        } catch (Exception ex) { ok = false; }
        if (jsonl().length() != 0) ok = false;
        File dir = new File(ctx.getFilesDir(), "outputs");
        File[] fs = dir.listFiles();
        if (fs != null) for (File f : fs)
            if (!f.delete() && f.exists()) ok = false;
        fs = dir.listFiles();
        if (fs != null && fs.length != 0) ok = false;
        syncDir(ctx.getFilesDir());
        if (dir.isDirectory()) syncDir(dir);
        // Active ids are security-relevant state here: commit + verify,
        // not apply().
        activeIds.clear(); executing = 0;
        ok = ctx.getSharedPreferences("cfg", Context.MODE_PRIVATE).edit()
            .putString("active_ids", "[]").commit() && ok;
        ok = "[]".equals(ctx.getSharedPreferences("cfg", Context.MODE_PRIVATE)
            .getString("active_ids", "")) && ok;
        if (ok) { events.clear(); eventsApproxBytes = 0; cacheClear(); }
        Event cleared = new Event(); cleared.type = "clear"; notifyListeners(cleared);
        return ok;
    }
    /** Privacy wipe behind "Clear log": history and large outputs,
     *  sent agent identity and manual name, agent IP and block state
     *  (the reconnection block is lifted), hidden clients and active
     *  command ids are deleted, the token is regenerated (revoking
     *  the old one), root features and the agent-identity permission
     *  are turned back off. Display preferences (theme, accent,
     *  language, text size, blur) are kept; they identify nobody.
     *  Seen-id hashes are kept (see clearHistory) so cleared events
     *  cannot be replayed back. Every step is committed and read
     *  back; returns false when any part could not be verified. */
    public boolean clearAllPrivateData() {
        synchronized (addLock) {
            boolean ok = clearHistory();
            ok = resetIdentity() && ok;
            String oldToken = Token.get(ctx);
            boolean prefsOk = ctx.getSharedPreferences("adbmonitor", 0).edit()
                .remove("agentIp").remove("blockedAll").remove("blockedAtMs")
                .commit();
            prefsOk = ctx.getSharedPreferences("cfg", 0).edit()
                .remove("agent_name").remove("hidden_clients")
                .remove("identity_requested_pending")
                .putBoolean("root_enabled", false)
                .putBoolean("allow_agent_identity", false).commit() && prefsOk;
            // Verify by reading back before changing in-memory state.
            android.content.SharedPreferences mon =
                ctx.getSharedPreferences("adbmonitor", 0);
            android.content.SharedPreferences cfg =
                ctx.getSharedPreferences("cfg", 0);
            prefsOk = prefsOk
                && !mon.contains("agentIp") && !mon.getBoolean("blockedAll", false)
                && !cfg.contains("agent_name") && !cfg.contains("hidden_clients")
                && !cfg.getBoolean("root_enabled", true)
                && !cfg.getBoolean("allow_agent_identity", true)
                && cfg.getString("sent_agent_name", "").isEmpty();
            if (prefsOk) {
                synchronized (this) {
                    agentIp = ""; blockedAll = false; blockedAt = 0;
                    connected = false; lastSeenMs = 0;
                }
            }
            String fresh = Token.regenerate(ctx);
            ok = prefsOk && fresh != null && !fresh.equals(oldToken)
                && fresh.equals(Token.get(ctx)) && ok;
            return ok;
        }
    }
    public String fullOutput(Event e) {
        if (e.outputRef == null) return e.output == null ? "" : e.output;
        if (!isSafeOutputRef(e.outputRef)) return loc(R.string.invalid_output_path);
        String cached = cacheGet(e.outputRef);
        if (cached != null) return cached;
        try {
            File dir = new File(ctx.getFilesDir(), "outputs");
            File f = new File(dir, e.outputRef);
            if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator))
                return loc(R.string.invalid_output_path);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (FileInputStream fis = new FileInputStream(f)) {
                byte[] b = new byte[8192]; int n;
                while ((n = fis.read(b)) > 0) {
                    int room = (int) Math.min(n, 8L * 1024 * 1024 - bos.size());
                    if (room <= 0) break;
                    bos.write(b, 0, room);
                    if (room < n) break;
                }
            }
            String result = new String(bos.toByteArray(), StandardCharsets.UTF_8);
            if (isBinaryGarbage(result)) return loc(R.string.binary_output_omitted);
            if (utf8Bytes(result) <= MAX_CACHE_CHARS) cachePut(e.outputRef, result);
            return result;
        } catch (Exception ex) { return loc(R.string.could_not_read_output, e.outputRef); }
    }
}
