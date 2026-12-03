/* koinu.dog - kwd, a resident outpoint-confirmation daemon
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * Loads the header chain once, keeps it and the peer connection resident, and
 * answers outpoint queries over a unix socket. A cold kw outpoint reloads the
 * whole header chain per call (seconds on mainnet); kwd pays that once at
 * startup so a query fits an inline budget. One request per connection:
 *
 *   outpoint <address|spkhex> <txid:vout> <since>\n
 *
 * reply: "<rc> <text>\n", rc 0 unspent, 3 spent, 4 not seen, 5 unspent but an
 *   immature coinbase, 1 error.
 *
 *   cfheaders <from> <count>\n
 *   cffilters <from> <count>\n
 *
 * reply: "0 <from> <n>\n" then n lines of "<height> <filter header>\n" or
 *   "<height> <filter hex>\n", or
 *   "<rc> <text>\n" on refusal. The filter-header chain this node verified,
 *   handed out so a light client can check filters it got from somewhere else
 *   against a second source. Nothing here is private: a filter is the same for
 *   every wallet, which is what makes it shareable at all, and the asker
 *   reveals a height range rather than an address. */

#include "chainparams.h"
#include "log.h"
#include "base58.h"
#include "hex.h"
#include "peer.h"
#include "sync.h"
#include "mem.h"
#include "headers.h"
#include "cf.h"
#include "cfstore.h"
#include "cf.h"
#include "chainsel.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* What kw_net_verbose was, on the side that decides rather than a global in
   the library: the sink below consults it for a trace and prints an error
   either way. */
static int want_trace;

static volatile sig_atomic_t stop = 0;

/* The first signal asks, the second insists. Startup syncs the headers and the
   filters before it ever reaches the accept loop, and neither of those looks at
   (stop), so a kill during startup was noted and then ignored for as long as the
   sync took. test_kwd left twenty-five daemons running on this machine that way,
   each one outliving the directory it was given. */
static void on_sig(int s)
{
    (void)s;
    if (stop) _exit(1);
    stop = 1;
}

/* How long one client gets. The accept loop is single threaded and answers one
   request per connection, so a client that connects and says nothing holds every
   other caller behind it. Both bounds are needed: the per-read timeout catches
   silence, the deadline catches a client dribbling a byte at a time to keep
   resetting it. */
#define KWD_READ_SECONDS    5
#define KWD_REQUEST_SECONDS 10

/* Resident connections, one per --node. Every request weighs the chains they serve
   and keeps the heaviest, so a peer withholding a confirmation has to be agreed
   with by all of them rather than believed on its own. One --node is the old
   behaviour and compares nothing.

   The parameters are kept rather than consumed at startup because a connection
   that dies would otherwise leave every later request answering "header sync
   failed" until someone restarted the daemon. */
#define KWD_MAX_PEERS 3

static struct {
    const kw_chainparams *cp;
    const char *node[KWD_MAX_PEERS];
    int nnode;
    int port, tor;
} dial;

/* The receive timeout a peer is dialled with, and what drain_peer puts back
   after borrowing the socket for a short one. Named rather than repeated, since
   restoring a different number from the one it was dialled with would change
   every exchange that follows. */
#define KWD_PEER_SECONDS 15

/* What an idle redial may spend reaching a node, and how often one node may be
   tried. The loop that redials is the loop that accepts clients, so a dial there
   is paid by whoever asks next: short, and seldom. The socket gets
   KWD_PEER_SECONDS back for its reads as soon as it is up, since that is what
   every exchange after it was written for. */
#define KWD_REDIAL_SECONDS  1
/* And through a proxy, where the budget is the whole of a socks connect on a
   stream tor gives a circuit of its own. One second meant a dropped node came
   back only if tor was quick: four attempts in a hundred seconds kept none
   against a proxy answering in 1.5s, where one attempt was enough at 0.3s. */
#define KWD_REDIAL_TOR_SECONDS 10
#define KWD_REDIAL_EVERY_MS 30000
/* A node that answers a handshake and nothing after it is dropped by the sync,
   dialled again when the interval is up, and costs another request the header
   timeout. Measured as 6 of 34 questions over three seconds. So the interval
   doubles for each consecutive failure, which leaves a node that is merely
   restarting to come back inside a minute and stops one that is broken from
   costing a request every half minute. */
#define KWD_REDIAL_MAX_MS   480000

/* What one request may spend keeping the chain current. KW_PEER_EXCHANGE_SECONDS
   bounds assembling one message and nothing bounded the call, so a peer that
   kept a message going without ending it cost 120 seconds a request where
   payment-channel allows its backend three. The peers share this rather than
   each getting it, and a sync that runs out keeps the headers it appended and
   answers from them, since a late chain is still a chain and a refused request
   is not an answer at all. */
#define KWD_SYNC_BUDGET_MS 2500

/* When the request being served runs out of budget, on the monotonic clock. One
   clock for the whole request rather than one per ask: the header sync and the
   second peer's filter agreement are both waits a request pays, and giving each
   its own 2500 would let one request spend 5000, which is over the budget it was
   set to respect. */
static long kwd_now_ms(void);

static long g_req_until;

/* What is left of it, or 0 outside a request, which the library reads as no
   budget and the paths below never ask for. */
static long req_left_ms(void)
{
    if (!g_req_until) return 0;
    long left = g_req_until - kwd_now_ms();
    return left > 0 ? left : 1;      /* never 0: that would mean "no budget" */
}

static int peer_dial_within(kw_peer *p, const char *host, int connect_sec)
{
    int ok = dial.tor ? kw_peer_connect_socks5(p, dial.cp, host, dial.port,
                                               connect_sec, "127.0.0.1", 9050)
                      : kw_peer_connect(p, dial.cp, host, dial.port, connect_sec);
    if (!ok) return 0;
    /* The handshake is inside the budget too, and the long timeout goes back
       only once the peer is up. A node that completes connections and answers
       nothing, which is what a stopped process does, would otherwise take the
       connect's second and then fifteen more in the version exchange, and on
       the idle path that is the loop that accepts clients. */
    if (!kw_peer_handshake(p, 0)) { kw_peer_close(p); return 0; }
    if (connect_sec != KWD_PEER_SECONDS) {
        struct timeval tv = { KWD_PEER_SECONDS, 0 };
        setsockopt(p->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(p->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    return 1;
}

static int peer_dial(kw_peer *p, const char *host)
{
    return peer_dial_within(p, host, KWD_PEER_SECONDS);
}

static kw_peer g_peer[KWD_MAX_PEERS];
static int     g_alive[KWD_MAX_PEERS];
static int     g_filters;            /* the peers serve bip158 and the cache is built */
/* The height of the first filter in the cache. 1 for a cache built from the
   start of the chain, which is what a node with the whole thing has. A node
   holding only a slice says so with --filters-base, and then it can serve that
   slice: the data does not have to start at genesis to be worth passing on, and
   a phone will never hold a cache that does. */
static uint32_t g_cfbase = 1;

/* The highest height whose filter chain is settled: anything at or below it is
   either pinned by a compiled-in anchor or agreed by a second peer. Above it one
   peer's word decides, which is not something to serve as though it were
   checked, so requests are clamped here. 0 until the first sync sets it. */
static uint32_t g_cfsettled;
/* The tip settle_filters last ran against. It ran once, from main, and nothing
   moved the line afterwards, so every block mined while kwd was up sat above it
   and was fetched whole on every query that reached it: a hundred blocks after
   startup a query fetched a hundred, five hundred after it fetched five
   hundred, and restarting put the line back at the tip. A caller giving the
   backend a few seconds eventually stops getting an answer at all. */
static uint32_t g_settled_at;
/* The highest height two peers have agreed on, and the filter header they
   agreed about. An agreement is about one header, so it survives the tip moving
   and does not survive that header changing: a reorg below it makes it an
   agreement about a chain neither peer is on any more.

   Kept because settle_filters used to begin each run by dropping the line to
   the anchor and raise it again only if the second peer answered in that same
   call. A node asked for the filter header of a block it has not seen yet hangs
   up, which reads as no answer, so a second peer one block behind for a second
   cost every query until the next block the whole span above the anchor,
   fetched whole. Before the line was allowed to move at all it could not fall;
   making it follow the chain let it fall too. */
static uint32_t g_agreed_h;
static uint8_t  g_agreed_hdr[32];
/* A miss is worth retrying on the next request rather than at the next block,
   since what it usually means is that the other peer was a moment behind. */
static int      g_agree_retry;

/* The filter path indexes a header store and a filter cache against each other,
   so it takes a store whose first entry is the cache's base height. This store
   always starts at height 1, which is the same thing only when the cache does
   too: with --filters-base above 1 every filter was checked against the block
   at the wrong height, the walk-back decided the chain had moved under all of
   them, and the slice was dropped whole. This hands over the part that lines
   up. Shallow on purpose, since it borrows the array: never freed, never
   appended to. */
static kw_headerstore cf_view(const kw_headerstore *s, uint32_t base)
{
    kw_headerstore v = *s;
    size_t off = base > 1 ? (size_t)(base - 1) : 0;
    if (off >= v.count) { v.h = NULL; v.count = 0; v.cap = 0; return v; }
    v.h += off;
    v.count -= off;
    v.cap = v.count;
    return v;
}

/* The first connection still standing, which is what the filter and block queries
   use. They need a peer, not a particular one. */
static kw_peer *first_live(void)
{
    for (int i = 0; i < dial.nnode; i++) if (g_alive[i]) return &g_peer[i];
    return NULL;
}

/* Whether two sockets lead to the same machine, which is not the same question
   as whether they are the same socket. --node X --node X opens two connections
   to one host, and so does giving its name once and its address once. The port
   is left out: two ports on one machine is still one machine.

   Unknown counts as same. getpeername failing, an address family this does not
   know, and every connection through one socks proxy all land here, and the
   safe answer to "is this a second opinion" is no. Under --tor that means no
   agreement is ever claimed, which is correct rather than unfortunate: the
   proxy is the only address this process can see. */
static int same_endpoint(int a, int b)
{
    struct sockaddr_storage sa, sb;
    socklen_t la = sizeof sa, lb = sizeof sb;

    if (getpeername(a, (struct sockaddr *)&sa, &la) != 0 ||
        getpeername(b, (struct sockaddr *)&sb, &lb) != 0) return 1;
    if (sa.ss_family != sb.ss_family) return 0;
    if (sa.ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)&sa;
        const struct sockaddr_in *y = (const struct sockaddr_in *)&sb;
        return x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (sa.ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)&sa;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)&sb;
        return memcmp(&x->sin6_addr, &y->sin6_addr, sizeof x->sin6_addr) == 0;
    }
    return 1;
}

/* Another live connection to a different machine, which is what makes an
   agreement an agreement. One node answering twice agrees with itself every
   time: given --node X --node X this moved the settled height to the tip and
   served 15000 blocks above the newest anchor on the strength of it. */
static kw_peer *other_live(const kw_peer *not_this)
{
    for (int i = 0; i < dial.nnode; i++) {
        if (!g_alive[i] || &g_peer[i] == not_this) continue;
        if (same_endpoint(g_peer[i].fd, not_this->fd)) continue;
        return &g_peer[i];
    }
    return NULL;
}

/* The newest compiled-in anchor at or below (tip), or 0 where this network pins
   none. Everything at or below it is settled by this binary. */
static uint32_t newest_anchor(const kw_chainparams *cp, uint32_t tip)
{
    uint32_t best = 0;
    for (size_t i = 0; i < cp->ncfcheckpoints; i++) {
        uint32_t h = cp->cfcheckpoints[i].height;
        if (h <= tip && h > best) best = h;
    }
    return best;
}

/* What of the filter cache can be served as checked. The anchor settles its own
   height and everything under it. For the span above, one peer's word is all
   there is unless a second agrees, and a filter header is the head of a hash
   chain over every filter beneath it, so one header at the tip settles the lot.
   Refusing to serve the tail is the cost: resolving it from blocks instead is
   every block since the release, which is not a fallback, it is a download. */

static int drop_if_mute(int i);
static void redial_back_off(int i);
static void redial_served(int i);
static void settle_filters(const kw_chainparams *cp, const kw_headerstore *cfs,
                           const char *filters_path, kw_peer *from)
{
    uint32_t tip = g_cfbase + (uint32_t)(cfs->count ? cfs->count - 1 : 0);
    g_cfsettled = tip;
    g_settled_at = tip;

    /* Only mainnet pins filter anchors. On a network that pins none there is no
       height this clamp could settle anything against, so clamping to the newest
       one would mean clamping to zero and serving nothing at all, which is how
       regtest found this. Nothing is checked on such a network either way. */
    if (!cp->ncfcheckpoints || !cfs->count) return;

    uint32_t anchored = newest_anchor(cp, tip);
    if (tip <= anchored) return;

    /* The floor is the anchor, or a height two peers have already agreed on if
       this chain still gives the header they agreed about. Checked rather than
       remembered: an agreement about a header is worth nothing once the chain
       at that height is a different one. */
    uint32_t floor_h = anchored;
    if (g_agreed_h > anchored && g_agreed_h <= tip) {
        uint8_t now[32];
        if (kw_cfstore_headers_anchored(cp, filters_path, g_cfbase, g_agreed_h,
                                        now, 1) == 1 &&
            memcmp(now, g_agreed_hdr, 32) == 0) {
            floor_h = g_agreed_h;
        } else {
            /* The chain moved under it. Nothing is carried forward. */
            g_agreed_h = 0;
        }
    }
    g_cfsettled = floor_h;
    g_agree_retry = 0;

    kw_peer *q = other_live(from);
    if (!q) {
        fprintf(stderr, "kwd: one filter peer, so heights above %u are unchecked and "
                        "not served;\n     give --node twice to have them compared\n",
                floor_h);
        return;
    }
    if (tip <= floor_h) return;          /* already agreed this far */

    /* "did this peer answer the filter ask", not "has it ever timed out", for
       the reason kwd_sync clears it before the headers. */
    q->timed_out = 0;
    int agreed = kw_cfstore_agree_within(cp, q, cfs, filters_path, g_cfbase, tip,
                                         req_left_ms());
    if (q->timed_out) {
        /* It answered the headers and then not this. Dropped for the same reason
           the header path drops one, or the next request pays the timeout again
           and every request after the next block did. */
        for (int i = 0; i < dial.nnode; i++)
            if (&g_peer[i] == q) { drop_if_mute(i); break; }
    }
    if (agreed == 1) {
        uint8_t hdr[32];
        g_cfsettled = tip;
        if (kw_cfstore_headers_anchored(cp, filters_path, g_cfbase, tip, hdr, 1) == 1) {
            g_agreed_h = tip;
            memcpy(g_agreed_hdr, hdr, 32);
        }
        return;
    }
    /* Keep what was earned and ask again next request. A peer that has not seen
       the block yet hangs up rather than disagreeing, and the two are reported
       the same way here, so neither is treated as a reason to give back ground. */
    g_agree_retry = 1;
    fprintf(stderr, agreed == 0
            ? "kwd: two peers disagree on the filters above %u, serving only to there\n"
            : "kwd: the second peer could not answer for the filters above %u, "
              "serving only to there\n", floor_h);
}

/* Drop peer (i) when it ran out a timeout rather than answering. Used after the
   headers and again after the filters: timed_out was read straight after the
   header sync only, so a node that answered getheaders and then nothing was
   never dropped, and with a filter anchor what it was asked next was its
   agreement about the filters, which cost every request after the next block
   fifteen seconds for as long as it kept it up. Returns 1 when it dropped one. */
static int drop_if_mute(int i)
{
    if (!g_alive[i] || !g_peer[i].timed_out) return 0;
    fprintf(stderr, "kwd: %s:%d did not answer in time, dropped; the idle loop "
                    "will dial it again\n", dial.node[i], dial.port);
    kw_peer_close(&g_peer[i]);
    g_alive[i] = 0;
    redial_back_off(i);
    return 1;
}

/* Every live peer's chain, weighed, with the work of everything above the newest
   anchor checked. Anything that dropped since the last request is dialled again
   first. Returns headers appended, or -1 when no peer served a chain that
   verified.

   The work check is the point: until this, kwd answered whether an outpoint was
   confirmed without checking that the chain it answered from had any work behind
   it, which is the one question a payment backend exists to answer. */
static long kwd_sync(kw_headerstore *s, const kw_chainparams *cp)
{
    uint32_t pow_from = 1;
    if (cp->ncheckpoints) pow_from = cp->checkpoints[cp->ncheckpoints - 1].height + 1;

    kw_peer *live[KWD_MAX_PEERS];
    int idx[KWD_MAX_PEERS];
    int n = 0;
    for (int i = 0; i < dial.nnode; i++) {
        if (!g_alive[i]) continue;
        idx[n] = i;
        live[n++] = &g_peer[i];
    }
    /* Dialling is the idle loop's job, so that a request pays for a connect only
       when it has no peer at all. A bounded connect still costs the timeout, and
       a request is the wrong place to spend it. */
    if (!n) {
        for (int i = 0; i < dial.nnode; i++) {
            if (!peer_dial(&g_peer[i], dial.node[i])) continue;
            g_alive[i] = 1;
            fprintf(stderr, "kwd: connected to %s:%d\n", dial.node[i], dial.port);
            idx[n] = i;
            live[n++] = &g_peer[i];
        }
    }
    if (!n) return -1;

    /* timed_out is sticky: nothing clears it on a message that arrives, and the
       drain's short read timeout sets it on every healthy peer on nearly every
       idle tick. Read as it stood it meant "has ever timed out", which dropped
       good nodes a tick after they were dialled. Cleared here so that below it
       means "did not answer during this sync". */
    for (int k = 0; k < n; k++) live[k]->timed_out = 0;

    kw_chainsel_result r;
    long nh = kw_sync_headers_best_within(live, n, s, cp, pow_from, &r, req_left_ms());
    if (r.bad_height)
        fprintf(stderr, "kwd: header %u does not prove its work; that chain was not "
                        "used\n", r.bad_height);
    if (nh < 0) {
        /* whatever went wrong, the connections are suspect: dial again next time */
        for (int i = 0; i < dial.nnode; i++) { if (g_alive[i]) kw_peer_close(&g_peer[i]); g_alive[i] = 0; }
        return -1;
    }
    /* A peer that ran out its read timeout here is one that is connected and not
       answering: a stopped process, a stalled disk, a suspended machine. It was
       left connected and asked again on every request, and each one waited out
       the timeout it was dialled with before being answered from the others, so
       a kwd given a second node for a second opinion stopped answering inside
       anyone's budget whenever either node hung. Dropped here and dialled again
       by the idle loop.

       timed_out and not "served nothing usable": a peer that simply agrees with
       our tip serves no chain either, and that is the ordinary case. */
    for (int k = 0; k < n; k++)
        if (!drop_if_mute(idx[k])) redial_served(idx[k]);
    if (want_trace)
        fprintf(stderr, "kwd: %llu header(s) work-checked from %u, %d of %d peers "
                        "served a chain\n",
                (unsigned long long)r.pow_checked, pow_from, r.ncandidates, n);
    return nh;
}

static const kw_chainparams *chain_for(int net)
{
    if (net == 1) return &KW_DOGE_TESTNET;
    if (net == 2) return &KW_DOGE_REGTEST;
    return &KW_DOGE_MAINNET;
}

/* address or hex to scriptPubKey; returns length or 0 */
/* digits only, no trailing text, inside (hi) */
static int parse_u32(const char *v, uint32_t hi, uint32_t *out)
{
    if (!v || !*v) return 0;
    unsigned long long n = 0;
    for (const char *p = v; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        n = n * 10 + (unsigned long long)(*p - '0');
        if (n > (unsigned long long)hi) return 0;
    }
    *out = (uint32_t)n;
    return 1;
}

static size_t to_spk(const kw_chainparams *cp, const char *s, uint8_t out[64])
{
    uint8_t pay[64]; size_t n = 0;
    if (kw_base58check_decode(s, pay, sizeof pay, &n) && n == 21) {
        if (pay[0] == cp->p2pkh) { out[0]=0x76;out[1]=0xa9;out[2]=0x14; memcpy(out+3,pay+1,20); out[23]=0x88;out[24]=0xac; return 25; }
        if (pay[0] == cp->p2sh)  { out[0]=0xa9;out[1]=0x14; memcpy(out+2,pay+1,20); out[22]=0x87; return 23; }
        return 0;
    }
    size_t hl = strlen(s);
    if (hl >= 2 && hl <= 128 && hl % 2 == 0 && kw_hex_decode(s, hl, out, hl / 2)) return hl / 2;
    return 0;
}

/* One clock per reply, started at its first byte. SO_SNDTIMEO bounds a single
   write, and a reader taking a byte at a time kept every write succeeding. */
#define KWD_REPLY_MS 10000
static long g_reply_until;

static int write_all(int fd, const char *b, size_t n)
{
    if (!g_reply_until) g_reply_until = kwd_now_ms() + KWD_REPLY_MS;
    while (n) {
        struct pollfd pf = { fd, POLLOUT, 0 };
        long left = g_reply_until - kwd_now_ms();
        if (left <= 0) return 0;
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0) { if (errno == EINTR) continue; return 0; }
        if (pr == 0) return 0;
        ssize_t w = send(fd, b, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return 0; }
        if (w == 0) return 0;
        b += w; n -= (size_t)w;
    }
    return 1;
}

/* Handle one request line already read into (line). Writes the reply to (fd). */
/* At most this many headers in one reply: 2000 * 65 bytes of hex is a 130 KB
   answer, which is a sensible ceiling for a single-threaded accept loop that
   answers one client at a time. A caller wanting more asks again from where it
   stopped. */
#define KWD_CFHEADERS_MAX 2000

/* Filters are variable length and a wide range is megabytes, so this writes
   each as it reads rather than buffering the range, and stops at the first
   short write: a client that hung up should cost this loop one filter, not the
   whole span. The count is lower than cfheaders' because each line here is a
   filter rather than 32 bytes. */
#define KWD_CFFILTERS_MAX 500

struct cff_sink { int fd; long wrote; int broken; };

static int cff_one(void *ctx, uint32_t height, const uint8_t *filter, size_t flen)
{
    struct cff_sink *o = (struct cff_sink *)ctx;
    char head[32];
    int k = snprintf(head, sizeof head, "%u ", height);
    if (k <= 0 || !write_all(o->fd, head, (size_t)k)) { o->broken = 1; return 0; }

    /* hex through a fixed block, so a filter costs a write per 2 KiB and not
       one per byte */
    char blk[4096];
    size_t bn = 0;
    for (size_t i = 0; i < flen; i++) {
        static const char x[] = "0123456789abcdef";
        blk[bn++] = x[filter[i] >> 4];
        blk[bn++] = x[filter[i] & 15];
        if (bn == sizeof blk || i + 1 == flen) {
            if (!write_all(o->fd, blk, bn)) { o->broken = 1; return 0; }
            bn = 0;
        }
    }
    if (!write_all(o->fd, "\n", 1)) { o->broken = 1; return 0; }
    o->wrote++;
    return 1;
}

/* How long the accept loop waits before looking at its peers again. Short
   enough that a node's ping is answered inside the twenty minutes dogecoind
   allows, long enough that an idle daemon is not spinning. */
#define KWD_IDLE_POLL_MS 2000

/* How many messages one drain takes before going back to the loop. A peer
   sending without pause must not hold the accept loop, which serves one request
   at a time, so this is bounded for the same reason KW_SYNC_MAX_SKIP is. */
#define KWD_DRAIN_MAX 64

/* And how long one may take, which the count above does not bound at all.
   kw_peer_recv returns when a whole message is in, so a peer that sent half a
   ping and stopped held this for the socket timeout, and one dribbling a byte
   held it for KW_PEER_EXCHANGE_SECONDS. Measured at 14 seconds and 119 seconds,
   both of them blocking requests that needed no peer: a client asking for a
   cached filter header waited behind a peer that had sent nothing complete.

   A drain is opportunistic. It reads what has arrived and comes back, so the
   socket gets a short timeout for its duration and an incomplete message is
   left in the peer's buffer for the next pass rather than waited on. The bytes
   already read are kept, so a slow peer still makes progress a pass at a time
   instead of being dropped for being slow. */
#define KWD_DRAIN_MS      1000
#define KWD_DRAIN_READ_MS  100

/* Milliseconds on the monotonic clock, and since (t0). */
static long kwd_now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static long drain_elapsed_ms(const struct timespec *t0)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - t0->tv_sec) * 1000L + (now.tv_nsec - t0->tv_nsec) / 1000000L;
}

/* One dead node, dialled again on a quiet tick. At most one per tick and at most
   one attempt per node per KWD_REDIAL_EVERY_MS, so a node that stays down costs
   the idle loop a bounded connect now and then rather than one every tick. */
static long g_redial_at[KWD_MAX_PEERS];
static long g_redial_wait[KWD_MAX_PEERS];
static int  g_redial_fails[KWD_MAX_PEERS];

static void redial_one_dead(void)
{
    long now = kwd_now_ms();
    int budget = dial.tor ? KWD_REDIAL_TOR_SECONDS : KWD_REDIAL_SECONDS;
    for (int i = 0; i < dial.nnode; i++) {
        long wait = g_redial_wait[i] ? g_redial_wait[i] : KWD_REDIAL_EVERY_MS;
        if (g_alive[i]) continue;
        if (g_redial_at[i] && now - g_redial_at[i] < wait) continue;
        g_redial_at[i] = now;
        if (!peer_dial_within(&g_peer[i], dial.node[i], budget)) {
            if (++g_redial_fails[i] > 1) {
                g_redial_wait[i] = wait * 2 > KWD_REDIAL_MAX_MS ? KWD_REDIAL_MAX_MS : wait * 2;
            }
            return;
        }
        g_alive[i] = 1;
        /* The counters are not cleared here. A node that completes a handshake
           and then answers nothing is dialled successfully every time, so
           clearing them on a dial reset the backoff for exactly the node it was
           written for and the interval never grew past the first step. They are
           cleared where a peer has served a sync without running out a timeout,
           which is the only evidence that it is worth dialling. */
        fprintf(stderr, "kwd: connected to %s:%d\n", dial.node[i], dial.port);
        return;
    }
}

/* It answered a sync without running out a timeout, which is the only evidence
   that dialling it is worth doing promptly. */
static void redial_served(int i)
{
    g_redial_fails[i] = 0;
    g_redial_wait[i] = 0;
}

/* A node dropped by the sync rather than by a failed dial: it answered a
   handshake and then nothing, so backing off on the dial alone would not slow it
   down. Counted the same way. */
static void redial_back_off(int i)
{
    long wait = g_redial_wait[i] ? g_redial_wait[i] : KWD_REDIAL_EVERY_MS;
    if (++g_redial_fails[i] > 1)
        g_redial_wait[i] = wait * 2 > KWD_REDIAL_MAX_MS ? KWD_REDIAL_MAX_MS : wait * 2;
}

/* Read what peer (i) has said since the last request and throw it away.
   kw_peer_recv answers a ping on the way past, which is the half of this that
   keeps the connection alive; dropping the announcements is the half that keeps
   the next header sync from walking past its skip limit.

   A peer that has gone is marked dead rather than redialled here: kwd_sync
   redials at the start of the next request, where a failure can be reported to
   somebody. */
static void drain_peer(int i)
{
    char cmd[13];
    const uint8_t *pl = NULL;
    size_t pn = 0;
    struct timeval quick = { 0, KWD_DRAIN_READ_MS * 1000 };
    struct timeval slow  = { KWD_PEER_SECONDS, 0 };
    struct timespec t0;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    setsockopt(g_peer[i].fd, SOL_SOCKET, SO_RCVTIMEO, &quick, sizeof quick);
    /* And the write. A pong to a peer that has stopped reading blocks until the
       socket's send timeout, which is the fifteen seconds the peer was dialled
       with, and a peer sending pings faster than that paid it on every drain. */
    setsockopt(g_peer[i].fd, SOL_SOCKET, SO_SNDTIMEO, &quick, sizeof quick);

    for (int n = 0; n < KWD_DRAIN_MAX; n++) {
        struct pollfd one = { g_peer[i].fd, POLLIN, 0 };
        if (poll(&one, 1, 0) <= 0) break;

        /* What is left of the drain's second, spent on assembling one message.
           The read timeout bounds one read and not the assembly, so a message
           whose bytes arrive closer together than KWD_DRAIN_READ_MS kept every
           read succeeding and held this loop for KW_PEER_EXCHANGE_SECONDS: 116
           seconds measured, in front of a request that needs no peer. */
        long left = KWD_DRAIN_MS - drain_elapsed_ms(&t0);
        if (left <= 0) break;

        /* 1 is a message, 0 is a hangup or a timeout, -1 is a protocol error.
           Only 1 is worth continuing on, and testing for zero alone took the
           error as a message. */
        int r = kw_peer_recv_within(&g_peer[i], cmd, &pl, &pn, left);
        if (r == 0 && g_peer[i].timed_out) break;   /* part of a message; later */
        if (r != 1) {
            kw_peer_close(&g_peer[i]);
            g_alive[i] = 0;
            return;
        }
        /* kw_peer_recv hands a ping to its caller rather than answering it;
           kw_peer_wait is where that is done during an exchange. Answering is
           the whole point here, so it is done here. Dropping the ping instead,
           which is what the first version of this did, reads every message and
           still lets the node hang up at twenty minutes.

           A pong that cannot be written is a peer that is not reading, and the
           write may have left part of a message on the wire, so the connection
           goes rather than being used again. Not looking at this is what made
           the blocked send cost thirty seconds a request instead of once. */
        if (!strcmp(cmd, "ping") && !kw_peer_pong(&g_peer[i], pl, pn)) {
            kw_peer_close(&g_peer[i]);
            g_alive[i] = 0;
            return;
        }

        if (drain_elapsed_ms(&t0) >= KWD_DRAIN_MS) break;
    }
    setsockopt(g_peer[i].fd, SOL_SOCKET, SO_RCVTIMEO, &slow, sizeof slow);
    setsockopt(g_peer[i].fd, SOL_SOCKET, SO_SNDTIMEO, &slow, sizeof slow);
}

/* Move the line as the chain does. settle_filters asks a second peer for one
   filter header, which is one small round trip, so it is paid only when the tip
   has moved since the last time it was asked. Nothing to re-ask on a tip that
   has not changed, and the answer would be the same.

   The filters have to be synced first: kw_cfstore_agree walks the local cache
   to the height it compares, and a cache that stops short cannot answer for a
   height above it. */
static void resettle_if_moved(const kw_chainparams *cp, const kw_headerstore *cfs,
                              const char *filters_path, kw_peer *from)
{
    uint32_t tip = g_cfbase + (uint32_t)(cfs->count ? cfs->count - 1 : 0);
    if (tip == g_settled_at && !g_agree_retry) return;
    settle_filters(cp, cfs, filters_path, from);
}

/* "cffilters <from> <count>" -> "0 <from> <n>\n" then n lines of
   "<height> <filter hex>". The bytes are what the peers served and what this
   node verified against its filter-header chain, so a client can check them
   against cfheaders from somewhere else. */
static void serve_cffilters(const char *filters_path, const char *a, const char *b, int fd)
{
    char reply[128];
    uint32_t from = 0, count = 0;

    if (!g_filters) { write_all(fd, "2 no filters here\n", 18); return; }
    if (!a || !b || !parse_u32(a, UINT32_MAX, &from) ||
        !parse_u32(b, KWD_CFFILTERS_MAX, &count) || count == 0 || from == 0) {
        write_all(fd, "1 bad request\n", 14); return;
    }

    /* How many are actually there, so the count line is true before any filter
       is written. A reply that promised n and delivered fewer would be
       indistinguishable from a truncated connection. */
    long have = kw_cfstore_count(filters_path);
    if (have < 0) { write_all(fd, "2 no filters here\n", 18); return; }
    uint32_t base = g_cfbase;
    if (from < base || (long)(from - base) >= have) {
        write_all(fd, "4 none in that range\n", 21); return;
    }
    /* Same bound as the headers. A filter served above what is settled is a
       filter only one peer vouches for, and a client that checks it against the
       header chain this node serves would find them consistent with each other
       and with nothing else. */
    if (!kw_cfstore_clamp(from, count, g_cfsettled, &count)) {
        write_all(fd, "4 none in that range\n", 21); return;
    }
    long avail = have - (long)(from - base);
    long n = (long)count < avail ? (long)count : avail;

    int k = snprintf(reply, sizeof reply, "0 %u %ld\n", from, n);
    if (k <= 0 || !write_all(fd, reply, (size_t)k)) return;

    struct cff_sink sink = { fd, 0, 0 };
    kw_cfstore_each(filters_path, base, from, (size_t)n, cff_one, &sink);
}

/* "cfheaders FROM COUNT" -> "0 FROM COUNT" then COUNT lines of "height hash",
   the hash big-endian as everything else on this socket prints it. The filters
   kwd caches start at height 1, and the chain they hang from is the verified
   base in the sidecar rather than anything this process invents. */
static void serve_cfheaders(const kw_chainparams *cp, const char *filters_path,
                            const char *a, const char *b, int fd)
{
    char reply[128];
    uint32_t from = 0, count = 0;

    if (!g_filters) { write_all(fd, "2 no filters here\n", 18); return; }
    if (!a || !b || !parse_u32(a, UINT32_MAX, &from) ||
        !parse_u32(b, KWD_CFHEADERS_MAX, &count) || count == 0 || from == 0) {
        write_all(fd, "1 bad request\n", 14); return;
    }
    /* Not past what a second peer or an anchor settles. Serving the tail would
       pass one peer's word on as this node's answer, and a client cannot tell
       the two apart once it is on the wire. */
    if (!kw_cfstore_clamp(from, count, g_cfsettled, &count)) {
        write_all(fd, "4 none in that range\n", 21); return;
    }

    uint8_t *out = (uint8_t *)malloc((size_t)count * 32);
    if (!out) { write_all(fd, "5 out of memory\n", 16); return; }

    /* Rooted at the nearest anchor rather than the sidecar: the published cache
       carries a v1 sidecar with no base, so asking for one refused to serve a
       cache this node holds and has verified. */
    long n = kw_cfstore_headers_anchored(cp, filters_path, g_cfbase, from, out, count);
    /* A read failure is not an empty range. Folding the two together reported a
       store this node cannot walk as a range it simply does not hold, which is a
       success-shaped answer to a question that failed. */
    if (n < 0) { free(out); write_all(fd, "1 filter store unreadable\n", 26); return; }
    if (n == 0) { free(out); write_all(fd, "4 none in that range\n", 21); return; }

    int k = snprintf(reply, sizeof reply, "0 %u %ld\n", from, n);
    if (k > 0 && write_all(fd, reply, (size_t)k)) {
        for (long i = 0; i < n; i++) {
            uint8_t disp[32];
            char hex[65];
            for (int j = 0; j < 32; j++) disp[j] = out[i * 32 + 31 - j];
            kw_hex_encode(disp, 32, hex, sizeof hex);
            k = snprintf(reply, sizeof reply, "%u %s\n", from + (uint32_t)i, hex);
            if (k <= 0 || !write_all(fd, reply, (size_t)k)) break;
        }
    }
    free(out);
}

static void handle(const kw_chainparams *cp, kw_headerstore *s,
                   const char *filters_path, const char *line, int fd)
{
    g_reply_until = 0;              /* each request's reply has its own clock */
    g_req_until = kwd_now_ms() + KWD_SYNC_BUDGET_MS;
    char reply[256];
    char buf[512]; snprintf(buf, sizeof buf, "%s", line);
    /* every field, not just the last, is split on the line ending too: the request
       arrives with its newline, so a trailing "\n" used to sit inside whichever
       token came last and the numeric parsers have to see digits only */
    char *cmd = strtok(buf, " \t\r\n");
    char *watch = strtok(NULL, " \t\r\n");
    char *op = strtok(NULL, " \t\r\n");
    char *sh = strtok(NULL, " \t\r\n");
    if (!cmd) { write_all(fd, "1 bad request\n", 14); return; }

    /* cfheaders FROM COUNT: the filter-header chain this node has verified, so
       a light client can check filters it got from anywhere else against a
       source that is not the one that served them. Public data, so serving it
       costs this node no privacy and the asker reveals only a height range.
       The two arguments land in (watch) and (op), which is what strtok gave
       them; they are positional, not named. */
    if (!strcmp(cmd, "cfheaders")) {
        serve_cfheaders(cp, filters_path, watch, op, fd);
        return;
    }
    if (!strcmp(cmd, "cffilters")) {
        serve_cffilters(filters_path, watch, op, fd);
        return;
    }

    if (strcmp(cmd, "outpoint") || !watch || !op) {
        write_all(fd, "1 bad request\n", 14); return;
    }

    uint8_t spk[64]; size_t spklen = to_spk(cp, watch, spk);
    /* One spelling per outpoint: exactly one colon, a 64-character lowercase
       txid, and a vout with no leading zero and nothing after it. strtok folded
       "txid::0" to vout 0 and ignored everything past a second colon, and "00"
       read as 0, so a backend keying on the string it sent could credit one
       payment once per spelling. */
    const char *colon = strchr(op, ':');
    uint8_t txdisp[32], txint[32];
    uint32_t vout = 0;
    if (!spklen || !colon || colon - op != 64 || strchr(colon + 1, ':') ||
        (colon[1] == '0' && colon[2]) || !kw_hex_decode(op, 64, txdisp, 32) ||
        !parse_u32(colon + 1, UINT32_MAX, &vout)) {
        write_all(fd, "1 bad outpoint\n", 15); return;
    }
    for (const char *q = op; q < colon; q++)
        if (!((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f'))) {
            write_all(fd, "1 bad outpoint\n", 15); return;
        }
    for (int i = 0; i < 32; i++) txint[i] = txdisp[31 - i];
    /* No since field used to mean 0, which is "every block since genesis" on the
       unfiltered path and the whole filter cache on the other. The only client
       always sends it, so a request without one is a mistake rather than a
       request for the chain. */
    if (!sh) { write_all(fd, "1 outpoint needs a since height\n", 32); return; }
    uint32_t su = 0;
    if (!parse_u32(sh, INT32_MAX, &su)) { write_all(fd, "1 bad since height\n", 19); return; }
    long since = (long)su;

    /* keep the resident chain current, then answer from the caches */
    long nh = kwd_sync(s, cp);
    if (nh < 0) { write_all(fd, "1 header sync failed\n", 21); return; }
    kw_peer *p = first_live();
    if (!p) { write_all(fd, "1 no peer\n", 10); return; }

    /* Without filters the range is fetched whole. kw_query_outpoint_range refuses
       a span past KW_CF_MAX_UNFILTERED_SPAN, which is what stops a local client
       tying up this single-threaded loop for millions of round trips: the request
       deadline covers reading the line, not the work behind it. */
    kw_outpoint_result r;
    kw_headerstore sv = cf_view(s, g_cfbase);
    /* Before the query rather than inside it: the query syncs filters as a side
       effect of answering, and the line it is handed has to be the one that sync
       justifies. */
    if (g_filters) {
        if (kw_cfstore_sync(p, &sv, filters_path, g_cfbase) < 0) {
            write_all(fd, "1 filter sync failed\n", 21); return;
        }
        resettle_if_moved(cp, &sv, filters_path, p);
    }
    if (kw_query_outpoint_settled(p, &sv, g_filters ? filters_path : NULL, g_cfbase,
                                  g_filters ? g_cfsettled : UINT32_MAX,
                                  spk, spklen, txint, vout, (uint32_t)since, &r) != 1) {
        write_all(fd, "1 scan failed\n", 14); return;
    }
    int n;
    if (r.status == 1)      n = snprintf(reply, sizeof reply, "3 spent at height %ld depth %ld\n", r.height, r.tipheight - r.height + 1);
    else if (r.status == 0) {
        long depth = r.tipheight - r.height + 1;
        int immature = r.coinbase &&
                       (uint32_t)depth < kw_coinbase_maturity(cp, (uint32_t)r.height);
        n = snprintf(reply, sizeof reply, "%d unspent%s height %ld depth %ld value %llu koinu%s\n",
                     immature ? 5 : 0, immature ? " but immature" : "", r.height, depth,
                     (unsigned long long)r.value, r.coinbase ? " (coinbase)" : "");
    }
    else                    n = snprintf(reply, sizeof reply, "4 not seen since %ld\n", since);
    if (n > 0) write_all(fd, reply, (size_t)n);
}




/* Where this program's diagnostics go. The library prints nothing of its own
   accord, so without this nothing would be seen; with it the wording is what it
   was before. An error carries the program's name, which the library does not
   know, and a trace carries its own subsystem tag, so both read exactly as they
   used to. (want_trace) is what kw_net_verbose was, moved to the side that
   decides rather than living in the library as a global. */
static void log_to_stderr(void *ctx, kw_log_level level, const char *line)
{
    (void)ctx;
    if (level == KW_LOG_TRACE) {
        if (want_trace) fprintf(stderr, "%s\n", line);
    } else {
        fprintf(stderr, "kwd: %s\n", line);
    }
}

int main(int argc, char **argv)
{
    kw_log_set(log_to_stderr, NULL);          /* before anything can log */
    kw_no_core_dumps();
    int net = 0, tor = 0, port = -1, nnode = 0;
    const char *node[KWD_MAX_PEERS] = { 0 };
    const char *sock = NULL, *headers_path = NULL, *filters_path = NULL;
    for (int i = 1, seen = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--testnet")) net = 1;
        else if (!strcmp(argv[i], "--regtest")) net = 2;
        else if (!strcmp(argv[i], "--tor")) tor = 1;
        else if (!strcmp(argv[i], "--node")) {
            const char *v = (++i < argc) ? argv[i] : NULL;
            /* more than three is refused rather than dropped: a daemon quietly
               weighing fewer chains than it was given is the wrong failure */
            if (v && nnode == KWD_MAX_PEERS) {
                fprintf(stderr, "kwd: at most %d --node\n", KWD_MAX_PEERS);
                return 2;
            }
            if (v) node[nnode++] = v;
        }
        else if (!strcmp(argv[i], "--port")) {
            const char *v = (++i < argc) ? argv[i] : NULL;
            char *end = NULL;
            long n = v ? strtol(v, &end, 10) : -1;
            if (!v || end == v || *end || n < 1 || n > 65535) {
                fprintf(stderr, "kwd: --port wants 1..65535\n"); return 2;
            }
            port = (int)n;
        }
        else if (!strcmp(argv[i], "--socket")) sock = (++i < argc) ? argv[i] : NULL;
        else if (!strcmp(argv[i], "--headers")) headers_path = (++i < argc) ? argv[i] : NULL;
        else if (!strcmp(argv[i], "--filters")) filters_path = (++i < argc) ? argv[i] : NULL;
        else if (!strcmp(argv[i], "--filters-base")) {
            uint32_t u = 0;
            if (++i >= argc || !parse_u32(argv[i], INT32_MAX, &u) || u == 0) {
                fprintf(stderr, "kwd: --filters-base needs a height of 1 or more\n");
                return 2;
            }
            g_cfbase = u;
        }
        else if (argv[i][0] != '-' && seen++ == 0 && nnode < KWD_MAX_PEERS) node[nnode++] = argv[i];
    }
    if (!nnode || !sock || !filters_path) {
        fprintf(stderr, "usage: kwd [--regtest|--testnet] --node HOST [--node HOST ...]\n"
                        "           [--port N] [--tor] --socket PATH --filters PATH\n"
                        "           [--filters-base HEIGHT]  (the cache holds a slice,\n"
                        "                                     not the chain from genesis)\n"
                        "           [--headers PATH]\n"
                        "\n"
                        "Several --node weigh the chains they serve and keep the one with\n"
                        "the most work. One compares nothing.\n");
        return 2;
    }
    const kw_chainparams *cp = chain_for(net);
    if (port < 0) port = cp->p2p_port;

    /* sigaction with no SA_RESTART, which is what signal() gives on glibc: with
       the handler restarting it, accept() never returned EINTR, so a daemon
       waiting for a connection took the signal, set (stop) and then went back to
       waiting. test_kwd's kill left one running every time it ran. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_sig;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);
    }
    signal(SIGPIPE, SIG_IGN);
    want_trace = 1;

    dial.cp = cp; dial.port = port; dial.tor = tor; dial.nnode = nnode;
    for (int i = 0; i < nnode; i++) dial.node[i] = node[i];

    /* Before the dial: checking a mainnet cache is seconds, and a node drops a
       connection left idle that long often enough to fail the first sync. */
    kw_headerstore s;
    kw_headerstore_init(&s);
    if (headers_path && !kw_headerstore_load(&s, headers_path)) {
        fprintf(stderr, "kwd: header cache corrupt, starting fresh\n");
        kw_headerstore_free(&s); kw_headerstore_init(&s);
    }
    /* The same check kw runs on a cache it loads, and for the same reason: a
       cached chain is only this chain if it carries the blocks this release
       pins. kwd was taking the file's word for it. */
    {
        uint32_t bad = 0;
        if (s.count && !kw_sync_anchors_ok(&s, cp, &bad)) {
            fprintf(stderr, "kwd: header cache does not check out at height %u: it is "
                            "not the block this release pins there, or not the block its "
                            "own record says it is. Starting fresh\n", bad);
            kw_headerstore_free(&s); kw_headerstore_init(&s);
        }
    }
    /* One has to answer; the rest are optional, since a peer being down is not a
       reason to refuse to run, only a reason to compare fewer chains. */
    int up = 0;
    for (int i = 0; i < nnode; i++) {
        if (peer_dial(&g_peer[i], node[i])) { g_alive[i] = 1; up++; }
        else fprintf(stderr, "kwd: connect to %s:%d failed\n", node[i], port);
    }
    if (!up) { fprintf(stderr, "kwd: no peer answered\n"); return 1; }
    if (nnode == 1)
        fprintf(stderr, "kwd: one peer, so nothing compares its chain against "
                        "another's by work\n");

    long nh = kwd_sync(&s, cp);
    if (stop) goto done;
    if (nh < 0) { fprintf(stderr, "kwd: header sync failed\n"); goto done; }
    if (headers_path) kw_headerstore_save(&s, headers_path);
    {
        /* Filters make a query cost the blocks that match rather than the blocks
           in the range. No peer on the public network serves them, so refusing to
           start without them meant refusing to start at all. Runs either way and
           says which. */
        kw_peer *fp = first_live();
        kw_headerstore cfs = cf_view(&s, g_cfbase);
        if (!fp) { fprintf(stderr, "kwd: no peer\n"); goto done; }
        if (g_cfbase > 1 && cfs.count == 0) {
            fprintf(stderr, "kwd: --filters-base %u is past the chain tip\n", g_cfbase);
            goto done;
        }
        if (fp->peer_services && !(fp->peer_services & KW_NODE_COMPACT_FILTERS)) {
            fprintf(stderr, "kwd: peer serves no compact filters, answering from blocks; "
                            "a request costs every block since its --since\n");
        } else if (kw_cfstore_sync(fp, &cfs, filters_path, g_cfbase) < 0) {
            fprintf(stderr, "kwd: filter sync failed\n"); goto done;
        } else {
            g_filters = 1;
            settle_filters(cp, &cfs, filters_path, fp);
        }
        if (stop) goto done;
    }

    if (strlen(sock) >= sizeof ((struct sockaddr_un *)0)->sun_path) {
        fprintf(stderr, "kwd: socket path too long (max %zu)\n", sizeof ((struct sockaddr_un *)0)->sun_path - 1); goto done;
    }
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ls < 0) { fprintf(stderr, "kwd: socket failed\n"); goto done; }
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock);
    unlink(sock);
    /* bind creates the node at whatever the umask allows, so chmod alone leaves a
       window where any local user can connect. The umask is what closes it. */
    mode_t old_umask = umask(0177);
    int bound = bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 8) == 0;
    umask(old_umask);
    if (!bound) {
        fprintf(stderr, "kwd: bind/listen failed\n"); close(ls); goto done;
    }
    chmod(sock, 0600);                       /* belt and braces: some systems ignore the umask here */
    fprintf(stderr, "kwd: ready, tip %zu, listening on %s\n", s.count, sock);

    while (!stop) {
        /* Wait on the peers as well as on the socket. Blocking in accept() meant
           nothing was read from a node between requests, and two things followed
           from that. Announcements piled up, so the next sync walked past
           KW_SYNC_MAX_SKIP messages that were not the headers it asked for and
           failed; and dogecoind drops a peer it has heard nothing from for
           twenty minutes, which includes a ping this daemon never answered. The
           caller saw one failed answer and a second identical question
           succeeding after a redial.

           kw_peer_recv answers a ping itself, so draining is both halves of the
           fix: the queue stays short and the connection stays up. */
        struct pollfd pfd[1 + KWD_MAX_PEERS];
        int peer_of[KWD_MAX_PEERS];
        nfds_t np = 0;
        pfd[np].fd = ls; pfd[np].events = POLLIN; np++;
        for (int i = 0; i < dial.nnode; i++) {
            if (!g_alive[i] || g_peer[i].fd < 0) continue;
            peer_of[np - 1] = i;
            pfd[np].fd = g_peer[i].fd; pfd[np].events = POLLIN; np++;
        }

        /* On any tick a redial is due, not only on a quiet one. Gated on the
           poll timing out, a kwd asked something every second never got its node
           back at all: 89 questions over 90 seconds and no redial, where six
           seconds of quiet was enough. bob answers every caller whose opening
           parses, so anyone who can reach his port could hold it there. */
        redial_one_dead();

        int pr = poll(pfd, np, KWD_IDLE_POLL_MS);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;

        for (nfds_t k = 1; k < np; k++) {
            if (!(pfd[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            drain_peer(peer_of[k - 1]);
        }
        if (!(pfd[0].revents & POLLIN)) continue;

        int fd = accept(ls, NULL, NULL);
        if (fd < 0) { if (errno == EINTR) continue; break; }
        struct timeval tv = { KWD_READ_SECONDS, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        g_reply_until = 0;

        char line[512]; size_t n = 0;
        int complete = 0;
        while (n < sizeof line - 1) {
            ssize_t r = read(fd, line + n, sizeof line - 1 - n);
            if (r <= 0) break;
            n += (size_t)r;
            if (memchr(line, '\n', n)) { complete = 1; break; }
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec - t0.tv_sec >= KWD_REQUEST_SECONDS) break;
        }
        line[n] = '\0';
        if (complete) handle(cp, &s, filters_path, line, fd);
        else if (n) write_all(fd, "1 request truncated or too slow\n", 32);
        close(fd);
    }

    close(ls);
    unlink(sock);
done:
    kw_headerstore_free(&s);
    for (int i = 0; i < dial.nnode; i++) if (g_alive[i]) kw_peer_close(&g_peer[i]);
    return 0;
}
