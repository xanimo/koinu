/* koinu.dog - choosing between the chains peers serve
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr */

#include <time.h>
#include "chainsel.h"
#include "log.h"
#include "sync.h"
#include "hex.h"
#include "msg.h"
#include "pow.h"
#include "powq.h"
#include "auxpow.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* How many headers above the newest anchor this is willing to weigh. Each
   candidate holds the contested tail, so this is what bounds the memory. A
   release whose anchors are this far behind the chain should be updated rather
   than have every peer's fork buffered. */
#define KW_CHAINSEL_MAX_TAIL 200000

/* --node takes at most eight, which is what the median below has to hold. More
   peers than this are still weighed; only the heights past it are not sorted. */
#define KW_CHAINSEL_MAX_PEERS 8

/* The height in (s) whose hash is (h), or 0. Searched from the tip, which is
   where a fork point almost always is. */
static uint32_t height_of(const kw_headerstore *s, const uint8_t h[32])
{
    for (size_t i = s->count; i-- > 0; )
        if (memcmp(s->h[i].hash, h, 32) == 0) return (uint32_t)(i + 1);
    return 0;
}

/* The newest anchor at or below (s)'s tip, or 0 when there is none. Below this
   height a compiled-in hash names the chain, so nothing here may roll back past
   it and no fork below it is worth weighing. */
static uint32_t anchor_floor(const kw_headerstore *s, const kw_chainparams *cp)
{
    uint32_t floor = 0;
    for (size_t i = 0; i < cp->ncheckpoints; i++) {
        uint32_t h = cp->checkpoints[i].height;
        if (h && h <= s->count && h > floor) floor = h;
    }
    return floor;
}

/* Put (s) back to (floor) plus (tail), which is what it held before a candidate
   rolled it back. Returns 1, or 0 if a header will not re-link, which cannot
   happen for a tail this code saved and means the store is no longer usable. */
static int restore(kw_headerstore *s, uint32_t floor,
                   const kw_block_header *tail, size_t ntail)
{
    kw_headerstore_truncate(s, floor);
    for (size_t i = 0; i < ntail; i++)
        if (!kw_headerstore_append(s, &tail[i])) return 0;
    return 1;
}

/* Ask (p) where its chain leaves ours. Sends a locator and reads one headers
   message: the height of the first returned header's parent is the fork point.

   That parent is genesis on a first run, and a store never holds genesis, so
   looking for it among the headers finds nothing. Forking from genesis is height
   0, not an error: it is the one block every chain agrees on. Without this an
   empty store dropped every peer that had anything to serve, which is what a
   wallet with no cache always has.

   Returns 1 with (*at) set, 0 when the peer has nothing after our tip, or -1 on a
   wire error or a parent neither the store nor genesis accounts for. */
static int fork_point(kw_peer *p, const kw_headerstore *s, const kw_chainparams *cp,
                      uint32_t *at, long budget_ms)
{
    *at = 0;
    uint8_t loc[KW_SYNC_LOCATOR_MAX][32];
    size_t nloc = kw_sync_locator(s, cp, loc, KW_SYNC_LOCATOR_MAX);
    if (!nloc) return -1;

    uint8_t body[16 + KW_SYNC_LOCATOR_MAX * 32 + 32];
    size_t bn = kw_msg_getheaders_build(KW_PROTOCOL_VERSION, loc, nloc, NULL,
                                        body, sizeof body);
    if (!bn || !kw_peer_send(p, "getheaders", body, bn)) return -1;

    const uint8_t *pl = NULL; size_t pn = 0;
    if (!kw_peer_wait_within(p, "headers", &pl, &pn, budget_ms)) return -1;

    /* The whole message has to be parsed to read the first header: the parser
       refuses a batch that exceeds the cap rather than filling what fits. */
    kw_block_header *batch = (kw_block_header *)malloc(KW_MAX_HEADERS * sizeof *batch);
    if (!batch) return -1;
    size_t nout = 0;
    if (kw_msg_headers_parse(pl, pn, batch, KW_MAX_HEADERS, &nout) != 1) { free(batch); return -1; }
    if (nout == 0) { free(batch); return 0; }    /* nothing after our tip */

    uint8_t prev[32];
    memcpy(prev, kw_block_header_prev(&batch[0]), 32);
    free(batch);

    uint32_t h = height_of(s, prev);
    if (h) { *at = h; return 1; }

    uint8_t gen[32], disp[32];
    if (kw_hex_decode(cp->genesis, 64, disp, 32)) {
        for (int i = 0; i < 32; i++) gen[i] = disp[31 - i];
        if (memcmp(prev, gen, 32) == 0) { *at = 0; return 1; }   /* from the start */
    }
    return -1;                                   /* builds on a block we do not have */
}

long kw_sync_headers_best(kw_peer *const *peers, int npeers,
                          kw_headerstore *s, const kw_chainparams *cp,
                          uint32_t pow_from, kw_chainsel_result *out)
{
    return kw_sync_headers_best_within(peers, npeers, s, cp, pow_from, out, 0);
}

/* Milliseconds on the monotonic clock since (t0). */
static long chainsel_since_ms(const struct timespec *t0)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (now.tv_sec - t0->tv_sec) * 1000L + (now.tv_nsec - t0->tv_nsec) / 1000000L;
}

long kw_sync_headers_best_within(kw_peer *const *peers, int npeers,
                                 kw_headerstore *s, const kw_chainparams *cp,
                                 uint32_t pow_from, kw_chainsel_result *out,
                                 long budget_ms)
{
    /* Shared across the peers, so the caller's wait does not multiply by how
       many nodes it named. */
    struct timespec b0;
    clock_gettime(CLOCK_MONOTONIC, &b0);
    kw_chainsel_result r;
    memset(&r, 0, sizeof r);
    r.winner = -1;
    r.npeers = npeers;
    if (out) *out = r;
    if (!peers || npeers < 1 || !s || !cp) return -1;

    /* One peer is the old behaviour: there is nothing to compare, so do not
       pretend to. The caller says so; this just does the sync. */
    r.pow_from = pow_from;
    if (out) *out = r;

    if (npeers == 1) {
        /* The pool's verdict lands after the headers are appended, so a failure
           used to leave whatever the peer sent in the store. kw exits and never
           saves, but kwd holds its store for the life of the process: the next
           request syncs onto those headers, the peer says there is nothing after
           that tip, and the query is answered from headers whose work was never
           checked. The multi-peer path below restores a candidate's rollback for
           the same reason. */
        size_t before = s->count;
        /* Truncating back to (before) only shortens, and a sync that followed a
           fork leaves the store shorter than it started: the tail it replaced
           would then be gone with nothing to put back. The tail above the newest
           anchor is saved here for that, the way the multi-peer path saves a
           candidate's. */
        uint32_t floor1 = anchor_floor(s, cp);
        size_t ntail = before > floor1 ? before - floor1 : 0;
        kw_block_header *tail = NULL;
        if (ntail) {
            tail = (kw_block_header *)malloc(ntail * sizeof *tail);
            if (!tail) return -1;
            memcpy(tail, s->h + floor1, ntail * sizeof *tail);
        }
        kw_powq *q = kw_powq_start(0, 4096, cp->auxpow_chain_id, cp->strict_chain_id);
        if (!q) { free(tail); return -1; }
        r.threads = kw_powq_threads(q);
        long n = kw_sync_headers_within(peers[0], s, cp, q, pow_from,
                                        budget_ms > 0 ? budget_ms : 0);
        uint64_t checked = 0;
        int ok = kw_powq_finish(q, &checked, &r.bad_height);
        r.pow_checked += checked;
        if (n < 0 || !ok) {
            kw_headerstore_truncate(s, (uint32_t)floor1);
            for (size_t i = 0; i < ntail; i++)
                if (!kw_headerstore_append(s, &tail[i])) break;
            free(tail);
            if (out) *out = r;
            return -1;
        }
        free(tail);
        r.ncandidates = 1; r.winner = 0; r.appended = n;
        r.fork_height = (uint32_t)s->count - (uint32_t)n;
        if (out) *out = r;
        return n;
    }

    uint32_t floor = anchor_floor(s, cp);

    /* Work is summed from (floor), so every header that contributes to the
       comparison has to have had its hash checked against its target. Otherwise
       the comparison is between claims: kw_sync_bits_ok forces nBits to the value
       the retarget rule derives, but the timestamps feeding that rule are the
       attacker's, and under DigiShield a run of minimum-timespan headers drives
       the claimed target down about an eighth per block. Unchecked, that is free
       chainwork. Checked, the claim costs what it says it costs.

       The caller passes pow_from for its own reasons and nothing made the two
       ranges line up, so they are lined up here rather than documented and hoped
       for. Lowering it only ever checks more. */
    if (pow_from > floor + 1) pow_from = floor + 1;
    r.pow_from = pow_from;

    /* The bound belongs on what the comparison will hold, not only on what the
       cache already holds. With an empty store ntail is 0, so it never fired
       while every peer served the whole chain, each candidate was held in memory
       and hashed in full, and the winner was copied again. A peer's advertised
       height is what says how far that is before a byte is fetched. */
    /* The median of what the peers advertise, not the highest. A height is a
       claim in a version message, and taking the highest let one peer claiming
       2^31 push the span past the cap and collapse the comparison to peers[0],
       which may be that peer: a lying peer could switch off the comparison the
       threat model rests on. A median moves only when most of them agree. */
    size_t span = s->count - floor;
    {
        uint32_t h[KW_CHAINSEL_MAX_PEERS];
        int nh = 0;
        for (int i = 0; i < npeers && nh < KW_CHAINSEL_MAX_PEERS; i++) {
            if (!peers[i] || peers[i]->peer_height <= 0) continue;
            h[nh++] = (uint32_t)peers[i]->peer_height;
        }
        for (int i = 1; i < nh; i++) {            /* a handful of values, so insertion */
            uint32_t v = h[i]; int j = i;
            while (j > 0 && h[j - 1] > v) { h[j] = h[j - 1]; j--; }
            h[j] = v;
        }
        if (nh) {
            /* the lower median, so two peers take the smaller: with only two
               there is nothing to outvote a liar with */
            uint32_t med = h[(nh - 1) / 2];
            if (med > floor && (size_t)(med - floor) > span) span = med - floor;
        }
    }

    size_t ntail = s->count - floor;
    if (span > KW_CHAINSEL_MAX_TAIL) {
        kw_logf(KW_LOG_ERROR, "%zu headers above the newest anchor, too many to weigh "
                        "several peers' chains; using one", span);
        kw_peer *const one[1] = { peers[0] };
        return kw_sync_headers_best_within(one, 1, s, cp, pow_from, out, budget_ms);
    }

    /* The chain already held is the first candidate: a peer has to beat the cache,
       not merely differ from it. Its tail is saved because weighing a peer's chain
       means rolling back to the fork and the store has to come back. */
    kw_block_header *save = NULL;
    if (ntail) {
        save = (kw_block_header *)malloc(ntail * sizeof *save);
        if (!save) return -1;
        memcpy(save, s->h + floor, ntail * sizeof *save);
    }

    kw_u256 best_work;
    kw_u256_zero(&best_work);
    if (!kw_sync_chainwork(s, floor, (uint32_t)s->count, &best_work)) { free(save); return -1; }

    kw_block_header *best = NULL;
    size_t nbest = ntail;
    uint32_t best_fork = floor;
    int winner = -1;

    for (int i = 0; i < npeers; i++) {
        if (!peers[i]) continue;
        if (!restore(s, floor, save, ntail)) { free(save); free(best); return -1; }

        /* What is left of the caller's clock, and nothing asked of a peer
           reached after it is gone. Computed before the first thing that waits:
           fork_point waits in kw_peer_wait, which is where the 120 seconds a
           peer could hold a request actually sat. */
        long left = budget_ms > 0 ? budget_ms - chainsel_since_ms(&b0) : 0;
        if (budget_ms > 0 && left <= 0) {
            kw_logf(KW_LOG_TRACE, "[chain] the caller's %ld ms are spent; %d peer(s) not asked",
                    budget_ms, npeers - i);
            break;
        }
        /* An equal share of what is left for each peer not yet asked. Handing
           the whole of it to whoever came first let one peer spend it and the
           rest go unasked, with the stale tip returned as agreed on. */
        long share_end = 0;
        if (budget_ms > 0) {
            int waiting = 0;
            for (int k = i; k < npeers; k++) if (peers[k]) waiting++;
            left /= waiting;
            if (left < 1) left = 1;
            share_end = chainsel_since_ms(&b0) + left;
        }

        uint32_t at = 0;
        int fp = fork_point(peers[i], s, cp, &at, left);
        if (fp < 0) {
            kw_logf(KW_LOG_TRACE, "[chain] peer %d served nothing usable", i);
            continue;
        }
        if (fp == 0) {                            /* agrees with our tip */
            r.ncandidates++;
            continue;
        }
        if (at < floor) {
            /* A fork below an anchor contradicts a hash compiled into the release,
               which no amount of work outweighs. */
            kw_logf(KW_LOG_ERROR, "a peer's chain forks at %u, below the %u this release "
                            "pins; ignoring it", at, floor);
            continue;
        }

        kw_headerstore_truncate(s, (size_t)at);
        kw_powq *q = kw_powq_start(0, 4096, cp->auxpow_chain_id, cp->strict_chain_id);
        if (!q) { free(save); free(best); return -1; }
        r.threads = kw_powq_threads(q);
        /* 0 means no budget to the callee, so a share that is already gone is
           never passed down as one: a reply in its last millisecond ran the
           sync with no clock at all. */
        long sync_ms = budget_ms > 0 ? share_end - chainsel_since_ms(&b0) : 0;
        long n = budget_ms > 0 && sync_ms <= 0
                     ? 0 : kw_sync_headers_within(peers[i], s, cp, q, pow_from, sync_ms);
        uint64_t checked = 0;
        uint32_t bad = 0;
        int powok = kw_powq_finish(q, &checked, &bad);
        r.pow_checked += checked;
        /* A share that ran out with nothing appended is a peer that said
           nothing, not one that agreed. */
        if (n == 0 && powok && budget_ms > 0 && chainsel_since_ms(&b0) >= share_end) {
            kw_logf(KW_LOG_TRACE, "[chain] peer %d spent its share and served nothing", i);
            continue;
        }
        if (n < 0 || !powok) {
            /* Its own pool, so one peer's bad header does not condemn another's
               chain. Recorded and dropped. */
            if (!powok) r.bad_height = bad;
            kw_logf(KW_LOG_TRACE, "[chain] peer %d dropped%s", i,
                        powok ? "" : ": a header does not prove its work");
            continue;
        }

        r.ncandidates++;
        kw_u256 w;
        kw_u256_zero(&w);
        if (!kw_sync_chainwork(s, floor, (uint32_t)s->count, &w)) continue;
        if (kw_u256_cmp(&w, &best_work) <= 0) continue;   /* ties keep what we had */

        size_t nn = s->count - floor;
        kw_block_header *keep = (kw_block_header *)malloc(nn ? nn * sizeof *keep : 1);
        if (!keep) { free(save); free(best); return -1; }
        memcpy(keep, s->h + floor, nn * sizeof *keep);
        free(best);
        best = keep; nbest = nn; best_work = w; best_fork = at; winner = i;
    }

    /* Whatever won, the store ends up holding it. */
    const kw_block_header *apply = best ? best : save;
    size_t napply = best ? nbest : ntail;
    if (!restore(s, floor, apply, napply)) { free(save); free(best); return -1; }

    r.winner = winner;
    r.fork_height = winner < 0 ? (uint32_t)s->count : best_fork;
    r.appended = winner < 0 ? 0 : (long)(s->count - best_fork);
    if (out) *out = r;

    free(save);
    free(best);
    if (!r.ncandidates) return -1;
    return r.appended;
}
