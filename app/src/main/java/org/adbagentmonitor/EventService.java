// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.app.*;
import android.content.*;
import android.os.*;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;

/** Foreground service that receives agent events over a local socket.
 *
 * Foreground-service type: dataSync. The service's job is continuously
 * receiving agent event data and writing it to local storage, which is
 * the dataSync use case. connectedDevice does not fit (no companion
 * device connection is managed) and specialUse would require a Play
 * declaration plus API 34, while this app supports API 26+.
 *
 * Android 15 caps dataSync foreground services at 6 hours per 24 hours
 * and then calls onTimeout(). On timeout the service shuts down cleanly
 * (sockets closed, pool stopped, foreground state removed) and posts a
 * notification; tapping it reopens the app, which restarts the service
 * from the user interaction. Opening the app manually also reactivates
 * it (MainActivity starts the service on create/resume).
 *
 * Listening sockets are bound only to 127.0.0.1 and to CGNAT
 * (100.64.0.0/10) addresses that belong to an active VPN interface --
 * the address range private mesh VPNs assign. Ordinary Wi-Fi/LAN and
 * mobile-data addresses are never bound, even if the carrier assigns a
 * CGNAT address, and non-CGNAT VPN addresses (typical commercial VPN
 * tunnels) are not bound either. Android does not expose which app owns
 * a VPN interface, so a commercial VPN that happens to assign a CGNAT
 * address on its tunnel cannot be distinguished from a mesh VPN; the
 * bearer token and the source allowlist below are the remaining guards.
 * Accepted peers must also be loopback or CGNAT.
 *
 * Protocol: every response is a JSON body carrying the explicit
 * verdict the client acts on -- {"ok":..., "blocked":bool,
 * "identityReset":bool, "identityRequested":bool} plus "allowConnect" ("accepted", "duplicate",
 * "duplicate_blocked", "rejected_stale", "rejected_future") and/or
 * "identity" ("accepted", "ignored_opt_out", "rejected_invalid")
 * when relevant. Permanent event rejections are HTTP 400/409/413/422
 * (the client quarantines that one event and moves on); transient
 * failures are 429/503/500 (the client retries with backoff). The
 * Unauthenticated answers never reveal the real block or
 * identity-reset state: they carry generic false values so the
 * protocol shape is stable without leaking state to a peer that
 * has not proven the token. Once an agent CGNAT address is known,
 * direct CGNAT peers are restricted to that address (loopback,
 * the local forwarder path, always remains available and can
 * update the known address after an authenticated presence).
 * reconnection block does not reject events: authenticated recent
 * command/presence/identity/heartbeat events are accepted and
 * confirmed with HTTP 200 and "blocked":true while the block stays
 * on; only an explicit allow_connect lifts it, and only the
 * wrapper's connect/pair/tcpip/reconnect gate enforces it. HTTP 423
 * is now only the GET /blocked answer while blocked (older servers
 * also used it to reject events; the client still treats a 423 event
 * answer as authoritative and keeps the event queued). A bare status
 * code is never the confirmation. */
public class EventService extends Service {
    @Override protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(LocaleHelper.wrap(base));
    }
    /** Strings in the language currently picked in the app. Resolved
     *  fresh on every start/timeout: attachBaseContext runs only when
     *  the service is created, so a language change while the FGS is
     *  already running would otherwise leave its notification (and
     *  channel name) in the old language. */
    private Context localized() {
        return LocaleHelper.wrap(getBaseContext());
    }
    // 8 slots with at most 4 per peer: one slow/hostile peer cannot
    // occupy every slot and starve the legitimate client on another
    // address (loopback forwarder vs CGNAT), and a legitimate burst
    // (flush + presence + identity + gate) fits within the per-peer cap.
    private static final int MAX_SLOTS = 8;
    private static final int MAX_SLOTS_PER_PEER = 4;
    // Pre-auth header reading is bounded separately and does not hold a
    // main slot: a loopback slowloris can fill pre-auth threads for at
    // most the header deadline, but cannot starve authenticated work.
    private static final int MAX_PREAUTH = 32;
    private static final int MAX_HEADER_BYTES = 8192;
    private static final int MAX_HEADER_LINES = 32;
    private static final long MAX_BODY_BYTES = 4L * 1024 * 1024;
    private static final long HEADER_DEADLINE_MS = 5000;
    private static final long TOTAL_DEADLINE_MS = 15000;
    private static final int SOCKET_TIMEOUT_MS = 5000;
    private static final int MAX_ATTEMPTS_PER_MINUTE = 600;
    private static final int MAX_AUTH_FAILURES_PER_MINUTE = 20;
    private final List<ServerSocket> servers = Collections.synchronizedList(new ArrayList<>());
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());
    private final Map<String,Integer> activeByPeer = new HashMap<>();
    private final Object lifecycleLock = new Object();
    private volatile boolean running;
    private volatile boolean timedOut;
    private volatile int timeoutStartId = -1;
    /** Incremented on every shutdown; serve/accept loops of an older
     *  generation exit instead of racing a restarted server (the
     *  double-serve race after onTimeout -> onStartCommand). */
    private volatile int serveGeneration;
    private Thread serveThread;
    private final Semaphore slots = new Semaphore(MAX_SLOTS);
    private final Semaphore preAuthSlots = new Semaphore(MAX_PREAUTH);
    private volatile ExecutorService pool = Executors.newFixedThreadPool(MAX_SLOTS + MAX_PREAUTH);
    /** Per-source attempt/auth-failure timestamps for rate limiting. */
    private final Map<String, ArrayDeque<Long>> attempts =
        Collections.synchronizedMap(new LinkedHashMap<String, ArrayDeque<Long>>(64, 0.75f, true) {
            protected boolean removeEldestEntry(Map.Entry<String, ArrayDeque<Long>> e) {
                return size() > 256;
            }
        });
    private final Map<String, ArrayDeque<Long>> authFailures =
        Collections.synchronizedMap(new LinkedHashMap<String, ArrayDeque<Long>>(64, 0.75f, true) {
            protected boolean removeEldestEntry(Map.Entry<String, ArrayDeque<Long>> e) {
                return size() > 256;
            }
        });

    @Override public IBinder onBind(Intent i) { return null; }

    private PendingIntent openAppIntent() {
        Intent open = new Intent(this, MainActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(this, 0, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        // FGS quota (Android 15 dataSync, 6 h/24 h in background):
        // a sticky restart (null intent) shortly after onTimeout
        // must not resurrect the server and burn quota / crash-loop.
        // An explicit start from the UI is a user interaction and
        // clears the timeout stamp. startForeground is still called
        // first in the guard path, as the platform requires.
        boolean userStart = intent != null
            && intent.getBooleanExtra("user_start", false);
        long lastTimeout = getSharedPreferences("cfg", MODE_PRIVATE)
            .getLong("fgs_timeout_at_ms", 0);
        boolean quotaGuard = !userStart && intent == null && lastTimeout > 0
            && System.currentTimeMillis() - lastTimeout < 6L * 60 * 60 * 1000;
        if (userStart) getSharedPreferences("cfg", MODE_PRIVATE).edit()
            .remove("fgs_timeout_at_ms").apply();
        timedOut = false;
        Context loc = localized();
        String ch = "adb_connection";
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        // Recreating the channel with the same id updates its name to
        // the current language.
        nm.createNotificationChannel(new NotificationChannel(ch,
            loc.getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW));
        Notification n = new Notification.Builder(this, ch)
            .setContentTitle(loc.getString(R.string.app_name))
            .setContentText(loc.getString(R.string.notification_listening))
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(openAppIntent())
            .setCategory(Notification.CATEGORY_SERVICE)
            .build();
        try {
            if (android.os.Build.VERSION.SDK_INT >= 29)
                startForeground(1, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            else startForeground(1, n);
        } catch (Throwable quotaOrState) {
            // Quota exhausted / start not allowed: stop cleanly
            // instead of crashing; reopening the app retries.
            shutdownServer();
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (quotaGuard) {
            shutdownServer();
            try { stopForeground(STOP_FOREGROUND_REMOVE); } catch (Throwable ignored) {}
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        Token.get(this);
        Store.get(this);
        synchronized (lifecycleLock) {
            if (pool.isShutdown()) pool = Executors.newFixedThreadPool(MAX_SLOTS + MAX_PREAUTH);
            if (!running || serveThread == null || !serveThread.isAlive()) {
                running = true;
                final int gen = serveGeneration;
                serveThread = new Thread(() -> serve(gen), "event-server");
                serveThread.start();
            }
        }
        return START_STICKY;
    }

    /** Android 15 dataSync timeout: stop cleanly and offer reactivation. */
    @Override public void onTimeout(int startId) { handleTimeout(startId); }
    @Override public void onTimeout(int startId, int fgsType) { handleTimeout(startId); }

    private void handleTimeout(int startId) {
        if (timedOut) return;
        timedOut = true;
        timeoutStartId = startId;
        getSharedPreferences("cfg", MODE_PRIVATE).edit()
            .putLong("fgs_timeout_at_ms", System.currentTimeMillis()).commit();
        shutdownServer();
        try { stopForeground(STOP_FOREGROUND_REMOVE); } catch (Throwable ignored) {}
        try {
            Context loc = localized();
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            // Recreate the channel: it may have been deleted while
            // the service ran, and the reactivation notice must show.
            nm.createNotificationChannel(new NotificationChannel("adb_connection",
                loc.getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW));
            Notification n = new Notification.Builder(this, "adb_connection")
                .setContentTitle(loc.getString(R.string.service_stopped))
                .setContentText(loc.getString(R.string.service_stopped_tap))
                .setSmallIcon(R.drawable.ic_notification)
                .setContentIntent(openAppIntent())
                .setAutoCancel(true)
                .build();
            nm.notify(2, n);
        } catch (Throwable ignored) {}
        stopSelf(timeoutStartId);
    }

    private void shutdownServer() {
        synchronized (lifecycleLock) {
            running = false;
            serveGeneration++;
            if (serveThread != null) serveThread.interrupt();
        }
        synchronized (servers) { for (ServerSocket ss : servers) try { ss.close(); } catch (Throwable ignored) {} servers.clear(); }
        synchronized (activeSockets) { for (Socket s : activeSockets) try { s.close(); } catch (Throwable ignored) {} activeSockets.clear(); }
        ExecutorService oldPool;
        synchronized (lifecycleLock) { oldPool = pool; }
        oldPool.shutdownNow();
    }

    static boolean isCgnat(InetAddress a) {
        if (a == null) return false;
        byte[] b = a.getAddress();
        return b.length == 4 && (b[0] & 0xFF) == 100 && (b[1] & 0xC0) == 64;
    }

    static boolean isCgnatText(String ip) {
        if (ip == null) return false;
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            return a == 100 && (b & 0xC0) == 64;
        } catch (Exception e) { return false; }
    }

    static boolean isUla(InetAddress a) {
        if (a == null) return false;
        byte[] b = a.getAddress();
        return b.length == 16 && (b[0] & 0xFE) == 0xFC;
    }
    static boolean isUlaText(String ip) {
        if (ip == null || !ip.contains(":")) return false;
        try { return isUla(InetAddress.getByName(ip)); }
        catch (Exception e) { return false; }
    }
    private List<InetAddress> bindAddresses() {
        List<InetAddress> out = new ArrayList<>();
        try { out.add(InetAddress.getByName("127.0.0.1")); } catch (Throwable ignored) {}
        try { out.add(InetAddress.getByName("::1")); } catch (Throwable ignored) {}
        try {
            // Only CGNAT addresses on an active VPN interface. No fallback
            // scan of network interfaces: that would also bind Wi-Fi or
            // mobile-data CGNAT addresses, which must never listen.
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null) for (android.net.Network n : cm.getAllNetworks()) {
                android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                android.net.LinkProperties lp = cm.getLinkProperties(n);
                if (caps == null || lp == null
                        || !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) continue;
                for (android.net.LinkAddress la : lp.getLinkAddresses()) {
                    InetAddress a = la.getAddress();
                    if (a != null && (isCgnat(a) || isUla(a)) && !out.contains(a)) out.add(a);
                }
            }
        } catch (Throwable ignored) {}
        return out;
    }
    private final Map<String,ServerSocket> boundMap = Collections.synchronizedMap(new HashMap<>());
    private void serve(int gen) {
        while (running && gen == serveGeneration) {
            Set<String> current = new HashSet<>();
            for (InetAddress a : bindAddresses()) {
                if (!running || gen != serveGeneration) return;
                String key = a.getHostAddress();
                current.add(key);
                synchronized (boundMap) {
                    ServerSocket existing = boundMap.get(key);
                    if (existing != null && !existing.isClosed()) continue;
                    if (existing != null) { boundMap.remove(key); servers.remove(existing); }
                    try {
                        ServerSocket ss = new ServerSocket(5556, 32, a);
                        servers.add(ss); boundMap.put(key, ss);
                        new Thread(() -> acceptLoop(ss, key, gen), "event-accept").start();
                    } catch (Throwable ignored) {}
                }
            }
            synchronized (boundMap) {
                for (String key : new ArrayList<>(boundMap.keySet())) {
                    if (!current.contains(key)) {
                        ServerSocket ss = boundMap.remove(key);
                        servers.remove(ss);
                        try { ss.close(); } catch (Throwable ignored) {}
                    }
                }
            }
            try { Thread.sleep(5000); } catch (Throwable ignored) {}
        }
    }
    private boolean rateLimited(Map<String, ArrayDeque<Long>> map, String key, int max, boolean record) {
        long now = System.currentTimeMillis();
        synchronized (map) {
            ArrayDeque<Long> q = map.get(key);
            if (q == null) { q = new ArrayDeque<>(); map.put(key, q); }
            while (!q.isEmpty() && now - q.peekFirst() > 60000) q.pollFirst();
            if (q.size() >= max) return true;
            if (record) q.addLast(now);
            return false;
        }
    }
    private boolean acquireSlot(String peerKey) {
        if (!slots.tryAcquire()) return false;
        synchronized (activeByPeer) {
            int n = activeByPeer.getOrDefault(peerKey, 0);
            if (n >= MAX_SLOTS_PER_PEER) { slots.release(); return false; }
            activeByPeer.put(peerKey, n + 1);
        }
        return true;
    }
    private void releaseSlot(String peerKey) {
        synchronized (activeByPeer) {
            int n = activeByPeer.getOrDefault(peerKey, 0);
            if (n <= 1) activeByPeer.remove(peerKey);
            else activeByPeer.put(peerKey, n - 1);
        }
        slots.release();
    }
    private void acceptLoop(ServerSocket ss, String key, int gen) {
        try {
            while (running && gen == serveGeneration && !ss.isClosed()) {
                Socket s = ss.accept();
                InetAddress peer = s.getInetAddress();
                // Source allowlist: loopback or CGNAT only, regardless of
                // which interface the connection arrived on.
                if (peer == null || (!peer.isLoopbackAddress() && !isCgnat(peer) && !isUla(peer))) {
                    try { s.close(); } catch (Throwable ignored) {}
                    continue;
                }
                String peerKey = peer.getHostAddress();
                int scope = peerKey.indexOf('%');
                if (scope >= 0) peerKey = peerKey.substring(0, scope);
                // Restricted peer: once the agent's CGNAT address is
                // known, a direct CGNAT peer must be that address.
                // Loopback (local forwarder) stays allowed and is
                // how a changed agent address is relearned. A known
                // non-CGNAT agent address cannot be matched on this
                // route, so the token remains the guard there.
                if (!peer.isLoopbackAddress()) {
                    String known = Store.normalizeIp(Store.get(this).agentIp);
                    if (known != null && (isCgnatText(known) || isUlaText(known))
                            && !known.equals(Store.normalizeIp(peerKey))) {
                        respond(s, 403, null, false);
                        try { s.close(); } catch (Throwable ignored) {}
                        continue;
                    }
                }
                // Attempts are recorded, but exceeding the rate does not
                // by itself reject the connection: authentication is
                // checked first in handle(), and a correct token always
                // gets through (an attacker sharing the peer address
                // cannot lock the legitimate client out). Only failed
                // authentication is rate-limited/locked out.
                boolean attemptsExceeded =
                    rateLimited(attempts, peerKey, MAX_ATTEMPTS_PER_MINUTE, true);
                if (!preAuthSlots.tryAcquire()) {
                    // Explicit transient refusal, not a silent close the
                    // client would read as a network failure.
                    respond(s, 503, null, false);
                    try { s.close(); } catch (Throwable ignored) {}
                    continue;
                }
                try {
                    activeSockets.add(s);
                    final boolean[] slotState = new boolean[]{true, false};
                    final String peerKeyF = peerKey;
                    pool.execute(() -> {
                        try { handle(s, peerKeyF, attemptsExceeded, slotState); }
                        finally {
                            activeSockets.remove(s);
                            if (slotState[1]) releaseSlot(peerKeyF);
                            if (slotState[0]) preAuthSlots.release();
                        }
                    });
                } catch (Throwable t) {
                    activeSockets.remove(s);
                    preAuthSlots.release();
                    try { s.close(); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {
        } finally {
            synchronized (boundMap) { if (boundMap.get(key) == ss) boundMap.remove(key); }
            servers.remove(ss);
            try { ss.close(); } catch (Throwable ignored) {}
        }
    }
    /** Returns true when auth is correct (clearing the failure history
     *  for this peer). A wrong token is recorded; whether that becomes
     *  401 or 429 is decided by the caller from the failure count. */
    private boolean authOk(String auth, String peerKey) {
        boolean ok = MessageDigest.isEqual(("Bearer " + Token.get(this)).getBytes(StandardCharsets.UTF_8),
                auth.getBytes(StandardCharsets.UTF_8));
        if (ok) authFailures.remove(peerKey);
        else rateLimited(authFailures, peerKey, MAX_AUTH_FAILURES_PER_MINUTE, true);
        return ok;
    }
    private boolean authLockedOut(String peerKey, boolean attemptsExceeded) {
        return attemptsExceeded
            || rateLimited(authFailures, peerKey, MAX_AUTH_FAILURES_PER_MINUTE, false);
    }
    private boolean acquireMainSlot(String peerKey, boolean[] slotState) {
        if (slotState[0]) { preAuthSlots.release(); slotState[0] = false; }
        if (!acquireSlot(peerKey)) return false;
        slotState[1] = true;
        return true;
    }
    private void handle(Socket s, String peerKey, boolean attemptsExceeded,
                        boolean[] slotState) {
        long start = System.currentTimeMillis();
        long headerDeadline = start + HEADER_DEADLINE_MS;
        long deadline = start + TOTAL_DEADLINE_MS;
        try {
            // Buffer the socket stream so the byte-at-a-time header
            // scan below is served from memory instead of one read
            // syscall per byte. The same buffered stream is then
            // used for the body, so any body bytes the buffer
            // already pulled from the socket are not lost. Header
            // size/deadline checks still run per byte, exactly as
            // before: buffering changes only where bytes wait.
            InputStream in = new BufferedInputStream(
                s.getInputStream(), MAX_HEADER_BYTES);
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int matched = 0; int b; boolean complete = false;
            // Slowloris bound: the socket timeout is the time left
            // to the absolute header deadline before every blocking
            // read, so a peer dripping one byte at a time cannot
            // stretch the header phase past HEADER_DEADLINE_MS or
            // hold a slot. setSoTimeout is only called when the
            // buffer is empty and the next read can actually block
            // on the network; bytes already buffered are served
            // from memory without a setsockopt syscall per byte.
            // The deadline check itself still runs per byte.
            while (true) {
                long remaining = headerDeadline - System.currentTimeMillis();
                if (remaining <= 0) { respond(s, 408, null, false); return; }
                if (in.available() == 0)
                    s.setSoTimeout((int) Math.min(SOCKET_TIMEOUT_MS, remaining));
                try { b = in.read(); }
                catch (SocketTimeoutException slow) {
                    respond(s, 408, null, false); return;
                }
                if (b == -1) break;
                head.write(b);
                if (head.size() > MAX_HEADER_BYTES) { respond(s, 431, null, false); return; }
                if (b == "\r\n\r\n".charAt(matched)) { matched++; if (matched == 4) { complete = true; break; } }
                else matched = (b == '\r') ? 1 : 0;
            }
            if (!complete) {
                if (head.size() > 0) respond(s, 400, null, false);
                return;
            }
            String headers = new String(head.toByteArray(), StandardCharsets.UTF_8);
            String[] lines = headers.split("\r\n");
            if (lines.length > MAX_HEADER_LINES) { respond(s, 431, null, false); return; }
            if (lines.length > 0 && lines[0].equals("GET /blocked HTTP/1.1")) {
                String auth = ""; int authCount = 0;
                for (int i = 1; i < lines.length; i++)
                    if (lines[i].toLowerCase(Locale.ROOT).startsWith("authorization:")) { authCount++; auth = lines[i].substring(14).trim(); }
                if (authCount != 1 || !authOk(auth, peerKey)) {
                    respond(s, authLockedOut(peerKey, attemptsExceeded) ? 429 : 401, null, false);
                    return;
                }
                if (!acquireMainSlot(peerKey, slotState)) { respond(s, 503, null, true); return; }
                respond(s, Store.get(this).blockedAll ? 423 : 200, null, true); return;
            }
            if (lines.length == 0 || !lines[0].equals("POST /event HTTP/1.1")) { respond(s, 405, null, false); return; }
            long len = -1; String auth = ""; boolean bad = false; int authCount = 0;
            boolean jsonType = false; int typeCount = 0; int hostCount = 0;
            for (int i = 1; i < lines.length; i++) {
                String line = lines[i];
                if (line.isEmpty()) continue;
                int colon = line.indexOf(':');
                if (colon <= 0) { bad = true; continue; }
                String low = line.toLowerCase(Locale.ROOT);
                if (low.startsWith("content-length:")) {
                    if (len >= 0) bad = true;
                    try { len = Long.parseLong(line.substring(15).trim()); } catch (Exception e) { bad = true; }
                }
                if (low.startsWith("transfer-encoding:")) bad = true;
                if (low.startsWith("content-type:")) {
                    typeCount++;
                    String value = line.substring(13).trim().toLowerCase(Locale.ROOT);
                    jsonType = value.equals("application/json")
                        || value.startsWith("application/json;");
                }
                if (low.startsWith("authorization:")) { authCount++; auth = line.substring(14).trim(); }
                if (low.startsWith("host:")) hostCount++;
            }
            if (authCount != 1 || typeCount != 1 || !jsonType || hostCount != 1) bad = true;
            // Authenticate before reading the body. A correct token is
            // never locked out by earlier failures from this peer.
            if (!authOk(auth, peerKey)) {
                respond(s, authLockedOut(peerKey, attemptsExceeded) ? 429 : 401, null, false);
                return;
            }
            if (!acquireMainSlot(peerKey, slotState)) { respond(s, 503, null, true); return; }
            if (bad || len < 0) { respond(s, 400, null, true); return; }
            if (len > MAX_BODY_BYTES) { respond(s, 413, null, true); return; }
            byte[] body = new byte[(int) len]; int off = 0;
            while (off < len) {
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) { respond(s, 408, null, true); return; }
                // Same rule as the header loop: only arm the socket
                // timeout when the next read can block on the
                // network, not for bytes already in the buffer.
                if (in.available() == 0)
                    s.setSoTimeout((int) Math.min(SOCKET_TIMEOUT_MS, remaining));
                int n;
                try { n = in.read(body, off, (int) len - off); }
                catch (SocketTimeoutException slow) {
                    respond(s, 408, null, true); return;
                }
                if (n < 0) break; off += n;
            }
            if (off < len) { respond(s, 400, null, true); return; }
            JSONObject event;
            try {
                event = new JSONObject(new String(body, 0, off, StandardCharsets.UTF_8));
            } catch (Exception invalidJson) {
                respond(s, 400, null, true); return;
            }
            Store store = Store.get(this);
            String type = event.optString("type");
            // No 423 rejection here: while blockedAll, authenticated
            // events are still accepted/confirmed (respond() reports
            // "blocked":true from the store) and recent live events
            // mark connected/working. The block is a reconnection
            // gate, lifted only by an explicit allow_connect.
            Store.AddResult result;
            try {
                result = store.add(event, peerKey);
            } catch (IllegalArgumentException invalid) {
                // Permanent rejection: client quarantines this one
                // event and the queue moves on.
                respond(s, 400, null, true); return;
            } catch (Exception storeError) {
                // Transient (I/O, persistence): explicit 500 so the
                // client retries with backoff instead of hanging on a
                // silently closed socket.
                respond(s, 500, null, true); return;
            }
            JSONObject extra = new JSONObject();
            try {
                extra.put("status", result.status);
                extra.put("duplicate", result.duplicate);
                if (result.allowConnect != null) extra.put("allowConnect", result.allowConnect);
                if (result.identity != null) extra.put("identity", result.identity);
                if ("presence".equals(type)) extra.put("agentIpAccepted", result.agentIpAccepted);
            } catch (Exception ignored) {}
            int code = 200;
            if ("rejected_stale".equals(result.allowConnect)
                    || "rejected_future".equals(result.allowConnect)
                    || "duplicate_blocked".equals(result.allowConnect)) code = 409;
            else if ("identity".equals(type)
                    && "rejected_stale".equals(result.identity)) code = 409;
            else if ("identity".equals(type)
                    && "rejected_invalid".equals(result.identity)) code = 422;
            respond(s, code, extra, true);
        } catch (Throwable ignored) {
        } finally { try { s.close(); } catch (Throwable ignored) {} }
    }
    private void respond(Socket s, int code, JSONObject extra,
                         boolean authenticated) {
        try {
            JSONObject body = new JSONObject();
            body.put("ok", code >= 200 && code < 300);
            if (!authenticated) {
                // Never reveal block/identity-reset state before
                // auth: generic values keep the protocol shape.
                body.put("blocked", false);
                body.put("identityReset", false);
                body.put("identityRequested", false);
            } else try {
                Store store = Store.get(this);
                body.put("blocked", store.blockedAll);
                body.put("identityReset", store.identityResetPending());
                body.put("identityRequested", store.identityRequested());
            } catch (Throwable ignored) {
                body.put("blocked", code == 423);
                body.put("identityReset", false);
                body.put("identityRequested", false);
            }
            if (extra != null) {
                java.util.Iterator<String> keys = extra.keys();
                while (keys.hasNext()) {
                    String k = keys.next();
                    body.put(k, extra.opt(k));
                }
            }
            byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
            String reason;
            switch (code) {
                case 200: reason = "OK"; break;
                case 400: reason = "Bad Request"; break;
                case 401: reason = "Unauthorized"; break;
                case 403: reason = "Forbidden"; break;
                case 405: reason = "Method Not Allowed"; break;
                case 408: reason = "Request Timeout"; break;
                case 409: reason = "Conflict"; break;
                case 413: reason = "Payload Too Large"; break;
                case 422: reason = "Unprocessable Entity"; break;
                case 423: reason = "Locked"; break;
                case 429: reason = "Too Many Requests"; break;
                case 431: reason = "Request Header Fields Too Large"; break;
                case 500: reason = "Internal Server Error"; break;
                case 503: reason = "Service Unavailable"; break;
                default: reason = "X"; break;
            }
            StringBuilder head = new StringBuilder();
            head.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n");
            head.append("Content-Type: application/json\r\n");
            head.append("Content-Length: ").append(payload.length).append("\r\n");
            if (code == 429 || code == 503) head.append("Retry-After: 5\r\n");
            head.append("Connection: close\r\n\r\n");
            s.setSoTimeout(2000);
            OutputStream out = s.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.UTF_8));
            out.write(payload);
            out.flush();
        } catch (Throwable ignored) {}
    }
    @Override public void onDestroy() {
        shutdownServer();
        super.onDestroy();
    }
}
