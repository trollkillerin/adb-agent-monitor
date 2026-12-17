// SPDX-FileCopyrightText: 2026 trollkillerin
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Native SOCK_DESTROY helper: the C twin of SockDestroy.java.
 *
 * Usage: libsockdestroy.so <dstIp> <dstPort> <localIp> <localPort>
 *
 * It is packaged as lib/<abi>/libsockdestroy.so and executed
 * directly (extractNativeLibs=true) as root from the disconnect
 * paths, so destroying a socket no longer has to start an ART VM
 * through app_process. MainActivity falls back to the Java helper
 * when this binary is missing or cannot be executed (shell exit
 * 126/127); the ss verification afterwards is unchanged either
 * way, so a helper failure can never become a false success.
 *
 * Semantics intentionally match SockDestroy.java exactly: literal
 * IPv4, IPv6 or IPv4-mapped IPv6 (::ffff:a.b.c.d) addresses only,
 * AF_INET6 with the IPv4 side expanded to mapped form when either
 * side is IPv6, a 72-byte SOCK_DIAG_BY_FAMILY/SOCK_DESTROY netlink
 * request, a 2000 ms poll for the reply, and exit codes 0 (kernel
 * accepted), 2 (kernel error reply), 3 (no/short reply) and 64
 * (usage/invalid argument). No dependencies beyond libc/bionic.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Parse a literal IP into out (4 or 16 bytes); returns the length
 * or -1. Mirrors SockDestroy.parseLiteral: dotted IPv4 is parsed
 * strictly by hand (1-3 digits per octet, no signs, no spaces),
 * IPv6 must consist only of [0-9a-fA-F:.] and parse via inet_pton,
 * which keeps ::ffff:a.b.c.d in its 16-byte mapped form. */
static int parse_literal(const char *ip, unsigned char out[16]) {
    if (ip == NULL || ip[0] == '\0') return -1;
    if (strchr(ip, ':') == NULL) {
        const char *p = ip;
        for (int i = 0; i < 4; i++) {
            int digits = 0;
            int value = 0;
            while (*p >= '0' && *p <= '9') {
                value = value * 10 + (*p - '0');
                digits++;
                p++;
                if (digits > 3) return -1;
            }
            if (digits == 0 || value > 255) return -1;
            out[i] = (unsigned char)value;
            if (i < 3) {
                if (*p != '.') return -1;
                p++;
            } else if (*p != '\0') {
                return -1;
            }
        }
        return 4;
    }
    for (const char *p = ip; *p != '\0'; p++) {
        char c = *p;
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
            || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
        if (!ok) return -1;
    }
    if (inet_pton(AF_INET6, ip, out) != 1) return -1;
    return 16;
}

static void to_mapped(const unsigned char *in, int len,
                      unsigned char out[16]) {
    if (len == 16) {
        memcpy(out, in, 16);
        return;
    }
    memset(out, 0, 16);
    out[10] = 0xFF;
    out[11] = 0xFF;
    memcpy(out + 12, in, 4);
}

/* Integer.parseInt-compatible enough: optional leading '+', then
 * digits only, whole string, range 1..65535. */
static int parse_port(const char *s) {
    if (s == NULL || s[0] == '\0') return -1;
    const char *p = s;
    if (*p == '+') p++;
    if (*p == '\0') return -1;
    long value = 0;
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
        value = value * 10 + (*p - '0');
        if (value > 65535) return -1;
    }
    return value >= 1 ? (int)value : -1;
}

static void put_u16(unsigned char *buf, size_t off, uint16_t v) {
    memcpy(buf + off, &v, sizeof(v));
}

static void put_u32(unsigned char *buf, size_t off, uint32_t v) {
    memcpy(buf + off, &v, sizeof(v));
}

int main(int argc, char **argv) {
    if (argc != 5) {
        printf("usage: SockDestroy <dstIp> <dstPort> "
               "<localIp> <localPort>\n");
        return 64;
    }
    int dport = parse_port(argv[2]);
    int sport = parse_port(argv[4]);
    if (dport < 0 || sport < 0) {
        printf("invalid port\n");
        return 64;
    }
    unsigned char dst_raw[16], src_raw[16];
    int dst_len = parse_literal(argv[1], dst_raw);
    if (dst_len < 0) {
        printf("invalid ip: invalid %s: %s\n",
               strchr(argv[1], ':') ? "ipv6" : "ipv4", argv[1]);
        return 64;
    }
    int src_len = parse_literal(argv[3], src_raw);
    if (src_len < 0) {
        printf("invalid ip: invalid %s: %s\n",
               strchr(argv[3], ':') ? "ipv6" : "ipv4", argv[3]);
        return 64;
    }
    int v6 = dst_len == 16 || src_len == 16;
    unsigned char dst[16], src[16];
    if (v6) {
        to_mapped(dst_raw, dst_len, dst);
        to_mapped(src_raw, src_len, src);
    } else {
        memset(dst, 0, sizeof(dst));
        memset(src, 0, sizeof(src));
        memcpy(dst, dst_raw, 4);
        memcpy(src, src_raw, 4);
    }

    /* NETLINK_SOCK_DIAG (4), SOCK_RAW (3), NETLINK (16): the same
     * constants SockDestroy.java passes to Os.socket. */
    int fd = socket(16, 3, 4);
    if (fd < 0) {
        printf("no reply: socket: %s\n", strerror(errno));
        return 3;
    }

    /* nlmsghdr + inet_diag_req_v2, byte-identical to the Java
     * helper: len 72, type SOCK_DESTROY (21), flags
     * NLM_F_REQUEST|NLM_F_ACK (5), seq 1, family, IPPROTO_TCP,
     * states all, then the sockid with big-endian ports. */
    unsigned char req[72];
    memset(req, 0, sizeof(req));
    put_u32(req, 0, 72);
    put_u16(req, 4, 21);
    put_u16(req, 6, 5);
    put_u32(req, 8, 1);
    put_u32(req, 12, 0);
    req[16] = (unsigned char)(v6 ? AF_INET6 : AF_INET);
    req[17] = 6; /* IPPROTO_TCP */
    put_u32(req, 20, 0xFFFFFFFFu); /* idiag_states */
    put_u16(req, 24, htons((uint16_t)sport));
    put_u16(req, 26, htons((uint16_t)dport));
    memcpy(req + 28, src, 16);
    memcpy(req + 44, dst, 16);
    put_u32(req, 60, 0);           /* idiag_if */
    put_u32(req, 64, 0xFFFFFFFFu); /* idiag_cookie[0] */
    put_u32(req, 68, 0xFFFFFFFFu); /* idiag_cookie[1] */

    int exit_code;
    if (send(fd, req, sizeof(req), 0) < 0) {
        printf("no reply: send: %s\n", strerror(errno));
        close(fd);
        return 3;
    }
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int ready = poll(&pfd, 1, 2000);
    if (ready <= 0 || (pfd.revents & POLLIN) == 0) {
        printf("no reply: poll timeout, revents=%d\n", pfd.revents);
        exit_code = 3;
    } else {
        unsigned char reply[4096];
        ssize_t n = recv(fd, reply, sizeof(reply), 0);
        if (n < 20) {
            printf("short reply: %d\n", (int)n);
            exit_code = 3;
        } else {
            uint16_t type;
            int32_t err;
            memcpy(&type, reply + 4, sizeof(type));
            memcpy(&err, reply + 16, sizeof(err));
            printf("type=%u err=%d\n", type, err);
            exit_code = err == 0 ? 0 : 2;
        }
    }
    close(fd);
    return exit_code;
}
