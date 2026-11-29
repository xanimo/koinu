/* koinu.dog - p2p peer connection and handshake
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr */

#include "peer.h"
#include "proto.h"
#include "msg.h"
#include "socks5.h"
#include "rng.h"
#include "mem.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RBUF_INIT 8192
#define RBUF_MAX  (KW_MSG_HDR + KW_MSG_MAX_PAYLOAD)

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

static int ensure_cap(uint8_t **buf, size_t *cap, size_t need)
{
    if (need <= *cap) return 1;
    if (need > RBUF_MAX) return 0;
    size_t nc = *cap ? *cap : RBUF_INIT;
    while (nc < need) nc *= 2;
    if (nc > RBUF_MAX) nc = RBUF_MAX;
    uint8_t *nb = (uint8_t *)realloc(*buf, nc);
    if (!nb) return 0;
    *buf = nb; *cap = nc;
    return 1;
}

int kw_peer_from_fd(kw_peer *p, uint32_t magic, int fd)
{
    memset(p, 0, sizeof *p);
    p->fd = fd;
    p->magic = magic;
#ifdef SO_NOSIGPIPE
    /* The BSD and macOS half of what MSG_NOSIGNAL does in write_all. Best
       effort: a socket that refuses it still writes, it just keeps the default
       signal, which is what every platform did before. */
    { int on = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on); }
#endif
    p->rbuf = (uint8_t *)malloc(RBUF_INIT);
    if (!p->rbuf) return 0;
    p->rcap = RBUF_INIT;
    return 1;
}

/* O_NONBLOCK on or off, 1 on success. */
static int set_nonblock(int fd, int on)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return 0;
    fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, fl) == 0;
}

int kw_peer_connect(kw_peer *p, const kw_chainparams *cp,
                    const char *host, int port, int timeout_sec)
{
    /* HOST:PORT overrides (port), so several peers can be named on one command
       line without them all having to sit on the same one. Without it two nodes
       on one machine cannot both be reached, which is what kept the multi-peer
       paths from having an integration test. */
    char hbuf[64];
    const char *colon = strrchr(host, ':');
    if (colon && colon != host && strchr(host, ':') == colon) {
        size_t hl = (size_t)(colon - host);
        if (hl >= sizeof hbuf) return 0;
        memcpy(hbuf, host, hl);
        hbuf[hl] = '\0';
        int v = atoi(colon + 1);
        if (v > 0 && v < 65536) { port = v; host = hbuf; }
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    /* (timeout_sec) covers the connect as well as the reads it was only ever
       applied to. SO_RCVTIMEO and SO_SNDTIMEO were set after connect() had
       returned, and a blocking connect to an address that neither answers nor
       refuses waits out the kernel's own retries: a machine switched off, or a
       link that drops packets, held one request for 133 seconds. Non-blocking,
       then poll, then back to blocking, so every caller keeps the socket it had. */
    if (!set_nonblock(fd, 1)) { close(fd); return 0; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (errno != EINPROGRESS) { close(fd); return 0; }
        struct pollfd pf = { fd, POLLOUT, 0 };
        int pr = poll(&pf, 1, timeout_sec > 0 ? timeout_sec * 1000 : -1);
        if (pr <= 0) { close(fd); return 0; }       /* timed out, or the poll failed */
        int err = 0;
        socklen_t el = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
            close(fd);
            return 0;
        }
    }
    if (!set_nonblock(fd, 0)) { close(fd); return 0; }

    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    struct timeval tv = { timeout_sec, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    if (!kw_peer_from_fd(p, cp->magic, fd)) { close(fd); return 0; }
    p->cp = cp;
    return 1;
}

int kw_peer_connect_socks5(kw_peer *p, const kw_chainparams *cp,
                           const char *host, int port, int timeout_sec,
                           const char *proxy_host, int proxy_port)
{
    int fd = kw_socks5_connect(proxy_host, proxy_port, host, port, timeout_sec);
    if (fd < 0) return 0;
    if (!kw_peer_from_fd(p, cp->magic, fd)) { close(fd); return 0; }
    p->cp = cp;
    return 1;
}

/* A peer that hangs up mid-write raises SIGPIPE, whose default action is to
   kill the process. kwd installed a handler for it and nothing else did, so kw,
   kwui and any program linking this library died on a peer disconnecting, with
   no message and exit 141. A library has no business ending its host's process,
   and a handler is the host's to install or not: suppressed at the send instead,
   where the write already reports EPIPE and every caller already handles a
   failed send. Linux takes the flag, BSD and macOS take the socket option (set
   in kw_peer_from_fd), and a platform with neither falls back to what it did. */
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static int write_all(int fd, const uint8_t *b, size_t n)
{
    while (n) {
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR) continue; return 0; }
        if (w == 0) return 0;
        b += w; n -= (size_t)w;
    }
    return 1;
}

int kw_peer_send(kw_peer *p, const char *cmd, const uint8_t *payload, size_t plen)
{
    uint8_t stackbuf[KW_MSG_HDR + 512];
    uint8_t *buf = stackbuf;
    size_t need = KW_MSG_HDR + plen;
    if (need > sizeof stackbuf) { buf = (uint8_t *)malloc(need); if (!buf) return 0; }

    size_t n = kw_msg_serialize(p->magic, cmd, payload, plen, buf, need);
    int ok = n && write_all(p->fd, buf, n);
    if (buf != stackbuf) free(buf);
    return ok;
}

int kw_peer_pong(kw_peer *p, const uint8_t *payload, size_t plen)
{
    /* Only the nonce goes back, whatever arrived. A pong was the whole of the
       ping's payload, a peer may announce KW_MSG_MAX_PAYLOAD of it, and write_all
       loops for as long as each send moves a byte with no deadline of its own, so
       one 32 MiB ping from a node that then read slowly held the writer for as
       long as the reading lasted: 374 seconds at 81 KB a second on kwd's idle
       path, and about six hours at 1.5 KB a second inside a sync. */
    return kw_peer_send(p, "pong", payload, plen > KW_PING_NONCE ? KW_PING_NONCE : plen);
}

/* seconds since (t0) on the monotonic clock */
static long since_ms(const struct timespec *t0)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (now.tv_sec - t0->tv_sec) * 1000 + (now.tv_nsec - t0->tv_nsec) / 1000000;
}

int kw_peer_recv(kw_peer *p, char cmd[13], const uint8_t **payload, size_t *plen)
{
    return kw_peer_recv_within(p, cmd, payload, plen, 0);
}

int kw_peer_recv_within(kw_peer *p, char cmd[13], const uint8_t **payload,
                        size_t *plen, long budget_ms)
{
    /* One exchange, one deadline, and a count of what was swallowed on the way.
       A feefilter is taken here and the loop continues without returning, so a
       peer sending one every 100ms kept this function busy for as long as it
       liked: the read timeout never fired because bytes kept arriving, and the
       callers' skip counters never saw a message. */
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int swallowed = 0;

    for (;;) {
        const uint8_t *pl = NULL; size_t pn = 0;
        int c = kw_msg_parse(p->magic, p->rbuf, p->rlen, cmd, &pl, &pn);
        if (c < 0) return -1;
        if (c > 0) {
            if (!ensure_cap(&p->msg, &p->mcap, pn ? pn : 1)) return -1;
            memcpy(p->msg, pl, pn);
            memmove(p->rbuf, p->rbuf + c, p->rlen - (size_t)c);
            p->rlen -= (size_t)c;
            /* capture the peer's fee floor transparently; the caller never sees it */
            if (!strcmp(cmd, "feefilter") && pn >= 8) {
                /* assembled unsigned: the top byte shifted into a signed 64-bit
                   sign bit is undefined, not a wrap, and any peer can send
                   0x80 there. The value is then whatever the optimiser made of
                   it, and under a halt-on-error sanitizer build it is a crash a
                   peer chooses. */
                uint64_t fr = 0;
                for (int i = 0; i < 8; i++) fr |= (uint64_t)p->msg[i] << (8 * i);
                p->peer_feerate = fr > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)fr;
                if (++swallowed > KW_PEER_MAX_SKIP) return -1;
                if (budget_ms > 0 && since_ms(&t0) >= budget_ms) { p->timed_out = 1; return 0; }
                if (since_ms(&t0) > KW_PEER_EXCHANGE_SECONDS * 1000L) { p->timed_out = 1; return -1; }
                continue;
            }
            if (payload) *payload = p->msg;
            if (plen) *plen = pn;
            return 1;
        }
        /* A caller's budget ends this with the message half-read and kept, which
           is not a failure: the drain asks again on its next pass. Checked
           before the exchange deadline because it is the shorter of the two. */
        if (budget_ms > 0 && since_ms(&t0) >= budget_ms) { p->timed_out = 1; return 0; }
        /* and a peer dribbling a byte per timeout window keeps the reads
           succeeding without ever completing a message.

           timed_out is set on the way out even though this returns -1: a caller
           that drops a peer for not answering in time could not tell this from a
           framing error, so a node that kept a message going ran every sync to
           the full KW_PEER_EXCHANGE_SECONDS and was kept and paid for again.
           Measured at 120 seconds per request. */
        if (since_ms(&t0) > KW_PEER_EXCHANGE_SECONDS * 1000L) { p->timed_out = 1; return -1; }

        /* need more: grow to the announced frame size, or by a chunk */
        if (p->rlen >= KW_MSG_HDR) {
            uint32_t l = get_le32(p->rbuf + 16);
            if (l <= KW_MSG_MAX_PAYLOAD && !ensure_cap(&p->rbuf, &p->rcap, KW_MSG_HDR + l)) return -1;
        }
        if (p->rlen == p->rcap && !ensure_cap(&p->rbuf, &p->rcap, p->rcap * 2)) return -1;

        /* With a budget, the wait for bytes is the budget's and not the
           socket's. SO_RCVTIMEO is the fifteen seconds a peer was dialled with,
           and the deadline above is only looked at between reads, so a peer that
           said nothing at all still held the caller for that timeout: 15.5
           seconds per request where the caller had allowed 2.5. */
        if (budget_ms > 0) {
            long left = budget_ms - since_ms(&t0);
            if (left <= 0) { p->timed_out = 1; return 0; }
            struct pollfd pf = { p->fd, POLLIN, 0 };
            int pr = poll(&pf, 1, (int)left);
            if (pr == 0) { p->timed_out = 1; return 0; }
            if (pr < 0) { if (errno == EINTR) continue; p->timed_out = 0; return 0; }
        }
        ssize_t n = read(p->fd, p->rbuf + p->rlen, p->rcap - p->rlen);
        if (n == 0) { p->timed_out = 0; return 0; }                   /* hung up */
        if (n < 0) {
            if (errno == EINTR) continue;
            p->timed_out = (errno == EAGAIN || errno == EWOULDBLOCK);
            return 0;
        }
        p->rlen += (size_t)n;
    }
}

int kw_peer_wait(kw_peer *p, const char *want, const uint8_t **payload, size_t *plen)
{
    return kw_peer_wait_within(p, want, payload, plen, 0);
}

int kw_peer_wait_within(kw_peer *p, const char *want, const uint8_t **payload,
                        size_t *plen, long budget_ms)
{
    char cmd[13];
    const uint8_t *pl = NULL;
    size_t pn = 0;
    int skipped = 0;
    /* The count alone bounds this at 257 times whatever one recv may take, which
       at kw's fifteen-second socket timeout is about an hour, where peer.h says
       one exchange is KW_PEER_EXCHANGE_SECONDS. Each recv holds that deadline for
       itself; the wait holds one for the whole wait. */
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long left = budget_ms > 0 ? budget_ms : 0;
    while (kw_peer_recv_within(p, cmd, &pl, &pn, left) == 1) {
        if (!strcmp(cmd, want)) {
            if (payload) *payload = pl;
            if (plen) *plen = pn;
            return 1;
        }
        if (!strcmp(cmd, "ping")) kw_peer_pong(p, pl, pn);
        if (++skipped > KW_PEER_MAX_SKIP) return 0;
        if (budget_ms > 0) {
            left = budget_ms - since_ms(&t0);
            if (left <= 0) return 0;
        }
        if (since_ms(&t0) > KW_PEER_EXCHANGE_SECONDS * 1000L) return 0;
    }
    return 0;
}

int kw_peer_handshake(kw_peer *p, int32_t start_height)
{
    kw_msg_version v;
    memset(&v, 0, sizeof v);
    v.version = KW_PROTOCOL_VERSION;
    v.services = 0;
    v.timestamp = (int64_t)time(NULL);
    kw_netaddr_ipv4(v.recv_ip, 0, 0, 0, 0);
    kw_netaddr_ipv4(v.from_ip, 0, 0, 0, 0);
    uint8_t nb[8];
    if (!kw_random_bytes(nb, sizeof nb)) return 0;
    for (int i = 0; i < 8; i++) v.nonce |= (uint64_t)nb[i] << (8 * i);
    v.user_agent = KW_USER_AGENT;
    v.start_height = start_height;
    v.relay = p->relay ? 1 : 0;        /* no tx relay unless the caller asked:
                                          a light client filters, and a broadcast
                                          needs the node willing to serve it back */

    uint8_t body[256];
    size_t bl = kw_msg_version_build(&v, body, sizeof body);
    if (!bl || !kw_peer_send(p, "version", body, bl)) return 0;

    int got_version = 0, got_verack = 0, skipped = 0;
    while (!got_verack) {
        char cmd[13]; const uint8_t *pl = NULL; size_t pn = 0;
        if (kw_peer_recv(p, cmd, &pl, &pn) != 1) return 0;
        if (++skipped > KW_PEER_MAX_SKIP) return 0;

        if (!strcmp(cmd, "version")) {
            kw_msg_version pv; char ua[256];
            if (kw_msg_version_parse(pl, pn, &pv, ua, sizeof ua)) {
                p->peer_version = pv.version;
                p->peer_height = pv.start_height;
                p->peer_services = pv.services;
            }
            got_version = 1;
            if (!kw_peer_send(p, "verack", NULL, 0)) return 0;
        } else if (!strcmp(cmd, "verack")) {
            got_verack = 1;
        } else if (!strcmp(cmd, "ping")) {
            kw_peer_pong(p, pl, pn);
        }
        /* sendheaders, sendcmpct, feefilter, addr, etc: ignored during setup */
    }
    return got_version && got_verack;
}

void kw_peer_close(kw_peer *p)
{
    if (p->fd >= 0) close(p->fd);
    free(p->rbuf);
    free(p->msg);
    memset(p, 0, sizeof *p);
    p->fd = -1;
}
