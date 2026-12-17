// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
package org.adbagentmonitor;
import android.system.*;
import java.io.FileDescriptor;
import java.net.*;
import java.nio.*;
public class SockDestroy {
  // Usage: SockDestroy <dstIp> <dstPort> <localIp> <localPort>
  // The IPs are literal IPv4, IPv6 or IPv4-mapped IPv6 (::ffff:a.b.c.d).
  // If either is IPv6 (including mapped), both are sent as AF_INET6 and the
  // IPv4 one is converted to ::ffff:a.b.c.d; if both are plain IPv4, they
  // are sent as AF_INET. Source and destination therefore always match the
  // family ss reports for the socket.
  private static byte[] parseLiteral(String ip) throws Exception {
    if (ip == null || ip.isEmpty()) throw new IllegalArgumentException("empty ip");
    if (ip.indexOf(':') < 0) {
      String[] parts = ip.split("\\.", -1);
      if (parts.length != 4) throw new IllegalArgumentException("invalid ipv4: " + ip);
      byte[] b = new byte[4];
      for (int i = 0; i < 4; i++) {
        if (!parts[i].matches("[0-9]{1,3}")) throw new IllegalArgumentException("invalid ipv4: " + ip);
        int v = Integer.parseInt(parts[i]);
        if (v > 255) throw new IllegalArgumentException("invalid ipv4: " + ip);
        b[i] = (byte) v;
      }
      return b;
    }
    if (!ip.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException("invalid ipv6: " + ip);
    byte[] b = InetAddress.getByName(ip).getAddress();
    // Android collapses ::ffff:a.b.c.d to 4 bytes; ss reports the socket
    // as AF_INET6, so expand it back to the mapped 16-byte form.
    if (b.length == 4) return toMapped(b);
    if (b.length != 16) throw new IllegalArgumentException("invalid ipv6: " + ip);
    return b;
  }
  private static byte[] toMapped(byte[] b) {
    if (b.length == 16) return b;
    byte[] m = new byte[16];
    m[10] = (byte) 0xFF; m[11] = (byte) 0xFF;
    System.arraycopy(b, 0, m, 12, 4);
    return m;
  }
  private static int parsePort(String s) {
    try {
      int p = Integer.parseInt(s);
      return (p >= 1 && p <= 65535) ? p : -1;
    } catch (Exception e) { return -1; }
  }
  public static void main(String[] a) throws Exception {
    if (a.length != 4) { System.out.println("usage: SockDestroy <dstIp> <dstPort> <localIp> <localPort>"); System.exit(64); }
    int dport = parsePort(a[1]);
    int sport = parsePort(a[3]);
    if (dport < 0 || sport < 0) { System.out.println("invalid port"); System.exit(64); }
    byte[] dstRaw, srcRaw;
    try {
      dstRaw = parseLiteral(a[0]);
      srcRaw = parseLiteral(a[2]);
    } catch (Exception e) { System.out.println("invalid ip: " + e.getMessage()); System.exit(64); return; }
    boolean v6 = dstRaw.length == 16 || srcRaw.length == 16;
    byte[] dst = v6 ? toMapped(dstRaw) : dstRaw;
    byte[] src = v6 ? toMapped(srcRaw) : srcRaw;
    FileDescriptor fd = Os.socket(16, 3, 4);
    int exitCode;
    try {
      ByteBuffer b = ByteBuffer.allocate(72).order(ByteOrder.nativeOrder());
      b.putInt(72); b.putShort((short)21); b.putShort((short)5); b.putInt(1); b.putInt(0);
      b.put((byte)(v6 ? 10 : 2)); b.put((byte)6); b.put((byte)0); b.put((byte)0);
      b.putInt(0xFFFFFFFF);
      b.putShort(Short.reverseBytes((short)sport));
      b.putShort(Short.reverseBytes((short)dport));
      byte[] srcField = new byte[16]; System.arraycopy(src, 0, srcField, 0, src.length); b.put(srcField);
      byte[] dstField = new byte[16]; System.arraycopy(dst, 0, dstField, 0, dst.length); b.put(dstField);
      b.putInt(0); b.putInt(0xFFFFFFFF); b.putInt(0xFFFFFFFF);
      b.flip();
      Os.sendto(fd, b, 0, null, 0);
      ByteBuffer r = ByteBuffer.allocate(4096);
      // Wait for the reply with poll() (API 21+), not
      // Os.setsockoptTimeval/StructTimeval: those are API 29+ and
      // would crash this helper on API 26-28 (minSdk 26), where the
      // destroy request above has already been sent and only the
      // verification reply is at stake.
      try {
        StructPollfd pfd = new StructPollfd();
        pfd.fd = fd;
        pfd.events = (short) OsConstants.POLLIN;
        int ready = Os.poll(new StructPollfd[]{pfd}, 2000);
        if (ready <= 0 || (pfd.revents & OsConstants.POLLIN) == 0)
          throw new java.io.IOException("poll timeout, revents=" + pfd.revents);
        int n = Os.recvfrom(fd, r, 0, null);
        if (n < 20) { System.out.println("short reply: " + n); exitCode = 3; }
        else {
          r.flip();
          int type = r.getShort(4) & 0xFFFF; int err = r.getInt(16);
          System.out.println("type=" + type + " err=" + err);
          exitCode = err == 0 ? 0 : 2;
        }
      } catch (Exception e) { System.out.println("no reply: " + e); exitCode = 3; }
    } finally {
      try { Os.close(fd); } catch (Exception ignored) {}
    }
    System.exit(exitCode);
  }
}
