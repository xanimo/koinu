/* koinu.dog - on-disk BIP158 filter cache
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr */

#include "cfstore.h"
#include "log.h"
#include "cf.h"
#include "sync.h"
#include "sha2.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

static const char KW_CF_MAGIC[4] = { 'K', 'W', 'F', '1' };
static const char KW_FH_MAGIC[4]  = { 'K', 'W', 'F', 'H' };   /* v1: no chain base */
static const char KW_FH_MAGIC2[4] = { 'K', 'W', 'F', 'I' };

/* The verified filter-header tip in <path>.fh: tag, entry count (8 LE), the
   filter header after that many entries. Binds a later delta sync to the chain
   already verified, so the peer cannot quietly rewrite cached history. */
static int fh_load(const char *path, long *count, uint8_t hdr[32], uint8_t base[32], int *has_base)
{
    char fp[4200]; snprintf(fp, sizeof fp, "%s.fh", path);
    FILE *f = fopen(fp, "rb");
    if (!f) return 0;
    uint8_t buf[4 + 8 + 32 + 32];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (n < 4 + 8 + 32) return 0;
    int v2 = memcmp(buf, KW_FH_MAGIC2, 4) == 0;
    if (!v2 && memcmp(buf, KW_FH_MAGIC, 4) != 0) return 0;
    if (v2 && n != sizeof buf) return 0;
    /* Accumulated unsigned: the eighth byte shifts into a signed long's sign bit,
       which is undefined rather than wrapping. Range-checked before it narrows. */
    uint64_t u = 0;
    for (int i = 0; i < 8; i++) u |= (uint64_t)buf[4 + i] << (8 * i);
    if (u > (uint64_t)LONG_MAX) return 0;
    *count = (long)u;
    memcpy(hdr, buf + 12, 32);
    if (has_base) *has_base = v2;
    if (v2 && base) memcpy(base, buf + 44, 32);
    return 1;
}

/* The base is the filter header of the block before the first cached filter.
   Written since the first sync is the only moment it is known, and without it a
   cache that has to drop a reorganised tail cannot re-derive what its new tip's
   verified header is, which left deleting the whole file as the only answer. */
/* Through a temp file and renamed, with both the file and its directory fsynced.
   Written in place, a crash between the truncate and this left a cache with no
   sidecar covering it, which is the hard "delete both and sync again" refusal:
   the rename makes the sidecar either the old one or the new one. */
static int fh_save(const char *path, long count, const uint8_t hdr[32], const uint8_t base[32])
{
    char fp[4200], tp[4300];
    snprintf(fp, sizeof fp, "%s.fh", path);
    snprintf(tp, sizeof tp, "%s.fh.tmp", path);

    int fd = open(tp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); unlink(tp); return 0; }

    uint8_t buf[4 + 8 + 32 + 32];
    memcpy(buf, KW_FH_MAGIC2, 4);
    for (int i = 0; i < 8; i++) buf[4 + i] = (uint8_t)((uint64_t)count >> (8 * i));
    memcpy(buf + 12, hdr, 32);
    memcpy(buf + 44, base, 32);
    int ok = fwrite(buf, 1, sizeof buf, f) == sizeof buf;
    if (ok && fflush(f) != 0) ok = 0;
    if (ok && fsync(fileno(f)) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    if (ok && rename(tp, fp) != 0) ok = 0;
    if (!ok) { unlink(tp); return 0; }

    char dir[4200];
    snprintf(dir, sizeof dir, "%s", fp);
    char *slash = strrchr(dir, '/');
    const char *d = ".";
    if (slash) { *slash = '\0'; d = dir[0] ? dir : "/"; }
    int dfd = open(d, O_RDONLY);
    if (dfd >= 0) { fsync(dfd); close(dfd); }
    return 1;
}

static int  ensure_index(const char *path);
static long index_count(const char *path);
static long index_offset(const char *path, size_t idx);

static int wr_varint(FILE *f, uint64_t v)
{
    uint8_t b[9]; size_t n = 0;
    if (v < 0xfd) b[n++] = (uint8_t)v;
    else if (v <= 0xffff) { b[n++] = 0xfd; b[n++] = (uint8_t)v; b[n++] = (uint8_t)(v >> 8); }
    else if (v <= 0xffffffff) { b[n++] = 0xfe; for (int i = 0; i < 4; i++) b[n++] = (uint8_t)(v >> (8 * i)); }
    else { b[n++] = 0xff; for (int i = 0; i < 8; i++) b[n++] = (uint8_t)(v >> (8 * i)); }
    return fwrite(b, 1, n, f) == n;
}

/* A basic filter is a byte or two per element and a block is bounded, so nothing
   legitimate comes near this. It exists because the length is read out of the cache:
   cast to long an unbounded value can go negative and seek backwards, which turns the
   rewrite loop below into one that never ends. */
#define KW_CFSTORE_MAX_FILTER (4u << 20)

static int rd_varint(FILE *f, uint64_t *out)
{
    int c = fgetc(f);
    if (c == EOF) return 0;
    if (c < 0xfd) { *out = (uint64_t)c; return 1; }
    int n = c == 0xfd ? 2 : c == 0xfe ? 4 : 8;
    uint64_t v = 0;
    for (int i = 0; i < n; i++) { int b = fgetc(f); if (b == EOF) return 0; v |= (uint64_t)b << (8 * i); }
    *out = v;
    return 1;
}

int kw_cfstore_append(const char *path, const uint8_t block_hash[32],
                      const uint8_t *filter, size_t flen)
{
    /* What no reader will take back is not written: one such record made
       every later open of the cache fail. */
    if (flen > KW_CFSTORE_MAX_FILTER) return 0;
    FILE *f = fopen(path, "ab");
    if (!f) return 0;
    int ok = 1;
    if (ftell(f) == 0) ok = fwrite(KW_CF_MAGIC, 1, 4, f) == 4;   /* new file: tag it */
    if (ok) ok = fwrite(block_hash, 1, 32, f) == 32;
    if (ok) ok = wr_varint(f, flen);
    if (ok && flen) ok = fwrite(filter, 1, flen, f) == flen;
    if (fclose(f) != 0) ok = 0;
    return ok;
}

long kw_cfstore_count(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char m[4];
    if (fread(m, 1, 4, f) != 4 || memcmp(m, KW_CF_MAGIC, 4) != 0) { fclose(f); return -1; }
    long size = -1;
    if (fseek(f, 0, SEEK_END) == 0) size = ftell(f);
    if (size < 4 || fseek(f, 4, SEEK_SET) != 0) { fclose(f); return -1; }
    long n = 0;
    for (;;) {
        uint8_t h[32];
        size_t r = fread(h, 1, 32, f);
        if (r == 0) break;
        if (r != 32) { fclose(f); return -1; }
        uint64_t fl;
        if (!rd_varint(f, &fl) || fl > KW_CFSTORE_MAX_FILTER ||
            fseek(f, (long)fl, SEEK_CUR) != 0) { fclose(f); return -1; }
        /* seeking past the end succeeds, so a record whose filter is short was
           counted as a whole one and the sync then appended after the torn
           bytes, which made every later match fail */
        long end = ftell(f);
        if (end < 0 || end > size) { fclose(f); return -1; }
        n++;
    }
    fclose(f);
    return n;
}

/* Push the cache to disk. The sidecar says "these many records are verified", so
   it must not reach the disk describing records that have not: a crash between
   the two leaves a cache whose tail is short of what the sidecar promises, and
   the next sync then appends after torn bytes. */
static int cache_sync_to_disk(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    int ok = fsync(fd) == 0;
    close(fd);
    return ok;
}

/* The size of the cache file, or -1. Every offset the index hands back is
   checked against it: the index is a file like any other, and an entry claiming
   an offset past the end used to be passed to truncate(), which grows a file
   rather than refusing. A 64 MiB entry made a 64 MiB cache of zeros, and the
   index rebuild then walked it; a fuzzer reached 279 GB that way. */
static long cache_size(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    long n = -1;
    if (fseek(f, 0, SEEK_END) == 0) n = ftell(f);
    fclose(f);
    return n;
}

/* An offset from the index, refused unless it lands inside the cache. */
static long cache_offset(const char *path, size_t idx)
{
    long at = index_offset(path, idx);
    long size = cache_size(path);
    if (at < 4 || size < 4 || at > size) return -1;
    return at;
}

/* The block hash of cached entry (idx), through the height index. */
static int cache_hash_at(const char *path, size_t idx, uint8_t out[32])
{
    long at = cache_offset(path, idx);
    if (at < 4) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    int ok = fseek(f, at, SEEK_SET) == 0 && fread(out, 1, 32, f) == 32;
    fclose(f);
    return ok;
}

/* Drop every cached entry from (keep) on, and the index with it. */
static int cache_truncate(const char *path, size_t keep)
{
    long at = keep ? cache_offset(path, keep) : 4;
    if (at < 4) return 0;
    if (truncate(path, (off_t)at) != 0) return 0;
    char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);
    remove(ip);
    return keep == 0 || ensure_index(path);
}

/* Re-derive the verified filter-header chain over the first (n) cached entries,
   starting from (base). Reads the kept filters; no network. */
static int chain_over(const char *path, size_t n, const uint8_t base[32], uint8_t out[32])
{
    uint8_t cur[32];
    memcpy(cur, base, 32);
    if (n == 0) { memcpy(out, cur, 32); return 1; }

    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    if (fseek(f, 4, SEEK_SET) != 0) { fclose(f); return 0; }
    int ok = 1;
    for (size_t i = 0; i < n && ok; i++) {
        uint8_t h[32];
        uint64_t fl;
        if (fread(h, 1, 32, f) != 32 || !rd_varint(f, &fl) ||
            fl > KW_CFSTORE_MAX_FILTER) { ok = 0; break; }
        uint8_t *filt = (uint8_t *)malloc((size_t)fl ? (size_t)fl : 1);
        if (!filt) { ok = 0; break; }
        if (fread(filt, 1, (size_t)fl, f) != (size_t)fl) { free(filt); ok = 0; break; }
        uint8_t fhash[32];
        kw_hash256(filt, (size_t)fl, fhash);
        free(filt);
        kw_cf_header_step(fhash, cur, cur);
    }
    fclose(f);
    if (ok) memcpy(out, cur, 32);
    return ok;
}

/* A sync that failed before its first sidecar was written removes what it
   appended, so the next run starts clean instead of finding an unbacked cache. */
static long sync_fail(const char *path, int fresh)
{
    if (fresh) {
        char ip[4200];
        snprintf(ip, sizeof ip, "%s.idx", path);
        remove(path);
        remove(ip);
    }
    return -1;
}

/* The offset just past the first (n) whole records, read from the cache and
   not the index, or -1 if it does not hold that many. */
static long walk_offset(const char *path, size_t n)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    long at = -1;
    if (fseek(f, 4, SEEK_SET) == 0) {
        size_t i = 0;
        for (; i < n; i++) {
            uint8_t h[32];
            uint64_t fl;
            if (fread(h, 1, 32, f) != 32 || !rd_varint(f, &fl) ||
                fl > KW_CFSTORE_MAX_FILTER || fseek(f, (long)fl, SEEK_CUR) != 0) break;
        }
        if (i == n) {
            at = ftell(f);
            /* fseek past the end succeeds, so the size is what says it is there */
            if (at >= 0 && (fseek(f, 0, SEEK_END) != 0 || ftell(f) < at)) at = -1;
        }
    }
    fclose(f);
    return at;
}

long kw_cfstore_sync(kw_peer *p, const kw_headerstore *s, const char *path,
                     uint32_t base_height)
{
    if (p && p->peer_services && !(p->peer_services & KW_NODE_COMPACT_FILTERS))
        kw_logf(KW_LOG_ERROR, "this peer does not serve compact filters (services %#llx); "
                        "use --spv, or a node with filters enabled",
                (unsigned long long)p->peer_services);

    /* count via the index (O(1)) rather than streaming the whole cache */
    long have;
    FILE *tf = fopen(path, "rb");
    if (!tf) have = 0;                                       /* no cache yet */
    else {
        fclose(tf);
        if (!ensure_index(path)) {
            /* A record cut short by a kill mid-append fails the index build.
               The sidecar says how many whole records were verified, so the
               cache is cut back to those and indexed again. */
            long keep = 0, at;
            uint8_t th[32], tb[32]; int thas = 0;
            char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);
            if (!fh_load(path, &keep, th, tb, &thas) || keep <= 0 ||
                (at = walk_offset(path, (size_t)keep)) < 4 ||
                truncate(path, (off_t)at) != 0)
                return -1;                                  /* present but corrupt */
            remove(ip);
            kw_logf(KW_LOG_ERROR, "dropped a torn record past the verified tip of %s", path);
            if (!ensure_index(path)) return -1;
        }
        have = index_count(path);
    }
    /* A cache longer than the header store is what a reorg onto a heavier but
       shorter chain leaves behind, and refusing it here meant scan, outpoint and
       kwd all failed until the chain grew past the old cache. The walk-back below
       is what resolves it: it finds the last entry that still agrees and drops
       the rest, which is the same thing it does for a fork at equal length. */
    if (have < 0) return -1;

    /* Resume the verified filter-header chain. Cached filters on their own prove
       nothing: the sidecar is what ties them to a chain this wallet checked, so a
       cache with no sidecar is refused rather than adopted, and a cache reaching
       past the sidecar has the unbacked tail dropped. Re-adopting either from the
       peer would hand back the trust-on-first-use the sidecar exists to end. */
    uint8_t chain[32], cbase[32]; int have_chain = 0, have_base = 0;
    long fhc = 0;
    if (have > 0) {
        if (!fh_load(path, &fhc, chain, cbase, &have_base) || fhc < 0 || fhc > have) {
            /* The index is derived, so it goes here rather than being left for the
               user to trip over: deleting the cache and .fh on this advice while
               keeping .idx left a stale index over new content. */
            char ip[4200];
            snprintf(ip, sizeof ip, "%s.idx", path);
            remove(ip);
            kw_logf(KW_LOG_ERROR, "%s.fh is missing or does not match %s, so those filters "
                            "cannot be tied to a verified chain; delete %s and %s.fh and "
                            "sync again (the .idx index is rebuilt, and has been removed)",
                    path, path, path, path);
            return -1;
        }
        if (fhc < have) {
            long at = cache_offset(path, (size_t)fhc);
            char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);
            if (at < 4 || truncate(path, (off_t)at) != 0) {
                kw_logf(KW_LOG_ERROR, "cannot drop the unverified tail of %s", path);
                return -1;
            }
            remove(ip);                                  /* rebuilt against the new size */
            kw_logf(KW_LOG_ERROR, "dropped %ld filters past the verified tip of %s",
                    have - fhc, path);
            have = fhc;
            if (have > 0 && !ensure_index(path)) return -1;
        }
        have_chain = have > 0;
    }

    /* A reorg replaces blocks this cache already holds, and the filters it holds
       for them are filters for blocks that are no longer the chain. Nothing
       compared the two, so a matching count returned early here and every later
       match failed on the hash mismatch instead: scan, outpoint and kwd stayed
       broken until someone deleted the file by hand. Walk back from the tip to
       the last entry that still agrees with the headers, drop the rest, and let
       the fetch below refill it. */
    if (have > 0) {
        size_t agree = (size_t)have < s->count ? (size_t)have : s->count;
        while (agree > 0) {
            uint8_t h[32];
            if (!cache_hash_at(path, agree - 1, h)) return -1;
            if (memcmp(h, s->h[agree - 1].hash, 32) == 0) break;
            agree--;
        }
        if (agree < (size_t)have) {
            /* The new tip's verified filter header has to be re-derived over what
               is kept, which needs the chain base. A cache written before the
               sidecar carried one cannot do that, so it goes and is refetched. */
            if (!have_base) {
                char ip[4200], fp[4200];
                snprintf(ip, sizeof ip, "%s.idx", path);
                snprintf(fp, sizeof fp, "%s.fh", path);
                remove(path); remove(ip); remove(fp);
                kw_logf(KW_LOG_ERROR, "the chain moved under %s and it predates the "
                                "chain base, so it is being rebuilt", path);
                have = 0; have_chain = 0; fhc = 0;
            } else {
                /* The sidecar goes first, for the height being kept, and the
                   cache is cut after it. The other order left a window where the
                   sidecar vouched for more than the cache held, which is the one
                   state the load refuses outright: delete both and sync again.
                   This way a crash leaves a cache longer than its sidecar, and
                   the load drops the unbacked tail and refetches it.

                   chain_over only reads the first (agree) entries, so it does
                   not need the cut to have happened yet. */
                uint8_t newtip[32];
                if (!chain_over(path, agree, cbase, newtip) ||
                    !fh_save(path, (long)agree, newtip, cbase) ||
                    !cache_truncate(path, agree) ||
                    !cache_sync_to_disk(path)) {
                    kw_logf(KW_LOG_ERROR, "cannot roll %s back to height %u",
                            path, base_height + (uint32_t)agree);
                    return -1;
                }
                kw_logf(KW_LOG_ERROR, "the chain moved, dropped %ld filters from %s "
                                "above height %u",
                        have - (long)agree, path, base_height + (uint32_t)agree);
                have = (long)agree;
                fhc = (long)agree;
                memcpy(chain, newtip, 32);
                have_chain = have > 0;
            }
        }
    }

    if ((size_t)have == s->count) return (long)s->count;
    /* Past here a peer is needed. A caller that has none gets an error rather
       than a dereference, which is what a rollback turned into: the cache was
       short by the blocks it had just dropped. */
    if (!p) return -1;

    uint8_t (*fh)[32] = (uint8_t (*)[32])malloc(1000 * 32);
    if (!fh) return -1;

    /* Nothing cached and no sidecar yet: what a failed first chunk leaves is
       filters nothing vouches for, which the next run refuses to open. */
    int fresh = have == 0;
    const size_t CHUNK = 1000;
    for (size_t s0 = (size_t)have; s0 < s->count; s0 += CHUNK) {
        size_t s1 = s0 + CHUNK;
        if (s1 > s->count) s1 = s->count;

        uint8_t prev[32];
        if (!kw_cf_fetch_headers(p, s, base_height, s0, s1, prev, fh)) { free(fh); return sync_fail(path, fresh); }
        /* the chain before the first cached filter, knowable only here */
        if (s0 == 0 && !have_base) { memcpy(cbase, prev, 32); have_base = 1; }
        if (have_chain && memcmp(prev, chain, 32) != 0) {
            kw_logf(KW_LOG_TRACE, "[cf] filter-header chain broke at height %u",
                                        base_height + (uint32_t)s0);
            free(fh); return sync_fail(path, fresh);
        }
        /* prev is the chain at the block before this range, so an anchor there
           is checked before a single filter of the range is trusted */
        if (s0 > 0 && !kw_cf_anchor_ok(p->cp, base_height + (uint32_t)s0 - 1, prev)) { free(fh); return sync_fail(path, fresh); }
        memcpy(chain, prev, 32); have_chain = 1;

        uint8_t body[37];
        size_t bn = kw_msg_getcfilters_build(KW_CF_TYPE_BASIC, base_height + (uint32_t)s0,
                                             s->h[s1 - 1].hash, body, sizeof body);
        if (!bn || !kw_peer_send(p, "getcfilters", body, bn)) { free(fh); return sync_fail(path, fresh); }

        for (size_t k = s0; k < s1; k++) {
            const uint8_t *pl = NULL; size_t pn = 0;
            if (!kw_peer_wait(p, "cfilter", &pl, &pn)) { free(fh); return sync_fail(path, fresh); }

            uint8_t type, bh[32]; const uint8_t *filt; size_t flen;
            if (!kw_msg_cfilter_parse(pl, pn, &type, bh, &filt, &flen)) { free(fh); return sync_fail(path, fresh); }
            if (type != KW_CF_TYPE_BASIC || memcmp(bh, s->h[k].hash, 32) != 0) { free(fh); return sync_fail(path, fresh); }

            uint8_t fhash[32];
            kw_hash256(filt, flen, fhash);
            if (memcmp(fhash, fh[k - s0], 32) != 0) {
                kw_logf(KW_LOG_TRACE, "[cf] filter commitment mismatch at height %u",
                                            base_height + (uint32_t)k);
                free(fh); return sync_fail(path, fresh);
            }
            kw_cf_header_step(fhash, chain, chain);
            if (!kw_cf_anchor_ok(p->cp, base_height + (uint32_t)k, chain)) { free(fh); return sync_fail(path, fresh); }

            if (!kw_cfstore_append(path, bh, filt, flen)) { free(fh); return sync_fail(path, fresh); }
        }
        /* the filters first, then the sidecar that vouches for them */
        if (!cache_sync_to_disk(path) || !fh_save(path, (long)s1, chain, cbase)) {
            free(fh); return sync_fail(path, fresh);
        }
        fresh = 0;
        kw_logf(KW_LOG_TRACE, "[cf] cached %zu/%zu filters", s1, s->count);
    }
    free(fh);
    return (long)s->count;
}

/* Write entry offsets to (of), starting at cache position (from) and updating
   the 8-byte header to (csize) at the end. (cf) is positioned at (from). */
static int index_write_from(FILE *cf, FILE *of, long from, long csize)
{
    int ok = 1;
    long pos = from;
    for (;;) {
        uint8_t h[32];
        size_t r = fread(h, 1, 32, cf);
        if (r == 0) break;
        if (r != 32) { ok = 0; break; }
        uint64_t fl;
        /* fl comes off the cache. Cast to long it could go negative and seek
           backwards, and the loop that follows would rewrite the index forever. */
        if (!rd_varint(cf, &fl) || fl > KW_CFSTORE_MAX_FILTER ||
            fseek(cf, (long)fl, SEEK_CUR) != 0) { ok = 0; break; }
        /* A seek past the end succeeds, so a record whose filter is short was
           indexed as a whole one: the next sync then appended after the torn
           bytes and every match failed from there on. */
        long end = ftell(cf);
        if (end < 0 || end > csize) { ok = 0; break; }
        uint8_t ob[8];
        for (int i = 0; i < 8; i++) ob[i] = (uint8_t)((uint64_t)pos >> (8 * i));
        if (fwrite(ob, 1, 8, of) != 8) { ok = 0; break; }
        pos = ftell(cf);
    }
    if (ok) {
        uint8_t hd[8];
        for (int i = 0; i < 8; i++) hd[i] = (uint8_t)((uint64_t)csize >> (8 * i));
        if (fseek(of, 0, SEEK_SET) != 0 || fwrite(hd, 1, 8, of) != 8) ok = 0;
    }
    return ok;
}

/* Build or extend the <path>.idx height index: an 8-byte cache size then a
   uint64 file offset per entry. Current when the stored size equals the cache's;
   since the cache is append-only, a grown cache only needs its new tail indexed
   rather than a full rebuild. Returns 1/0. */
static int ensure_index(const char *path)
{
    char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);

    FILE *cf = fopen(path, "rb");
    if (!cf) return 0;
    if (fseek(cf, 0, SEEK_END) != 0) { fclose(cf); return 0; }
    long csize = ftell(cf);

    long stored = -1;
    FILE *xf = fopen(ip, "rb");
    if (xf) {
        uint8_t hd[8];
        if (fread(hd, 1, 8, xf) == 8) {
            uint64_t u = 0;
            for (int i = 0; i < 8; i++) u |= (uint64_t)hd[i] << (8 * i);
            stored = u > (uint64_t)LONG_MAX ? -1 : (long)u;      /* same sign-bit trap */
        }
        fclose(xf);
    }
    if (stored == csize) { fclose(cf); return 1; }                 /* current */

    /* append-only: extend from the previously indexed end */
    if (stored > 4 && stored < csize) {
        FILE *of = fopen(ip, "r+b");
        if (of && fseek(cf, stored, SEEK_SET) == 0 && fseek(of, 0, SEEK_END) == 0) {
            int ok = index_write_from(cf, of, stored, csize);
            if (fclose(of) != 0) ok = 0;
            fclose(cf);
            if (ok) return 1;
            cf = fopen(path, "rb");                                /* extend failed: fall to rebuild */
            if (!cf) return 0;
        } else if (of) fclose(of);
    }

    /* full rebuild */
    if (fseek(cf, 0, SEEK_SET) != 0) { fclose(cf); return 0; }
    char m[4];
    if (fread(m, 1, 4, cf) != 4 || memcmp(m, KW_CF_MAGIC, 4) != 0) { fclose(cf); return 0; }
    FILE *of = fopen(ip, "wb");
    if (!of) { fclose(cf); return 0; }
    uint8_t hd0[8] = {0};
    int ok = fwrite(hd0, 1, 8, of) == 8;                           /* placeholder header */
    if (ok) ok = index_write_from(cf, of, 4, csize);
    if (fclose(of) != 0) ok = 0;
    fclose(cf);
    return ok;
}

/* Read the file offset of entry (idx) from the index; -1 if unavailable. */
static long index_offset(const char *path, size_t idx)
{
    char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);
    /* Range-checked before it narrows, for the reason fh_load is: on a 32-bit
       long the seek target and the stored offset both truncate. */
    if ((uint64_t)idx > ((uint64_t)LONG_MAX - 8) / 8) return -1;
    FILE *xf = fopen(ip, "rb");
    if (!xf) return -1;
    long r = -1;
    if (fseek(xf, (long)(8 + idx * 8), SEEK_SET) == 0) {
        uint8_t ob[8];
        if (fread(ob, 1, 8, xf) == 8) {
            uint64_t v = 0;
            for (int i = 0; i < 8; i++) v |= (uint64_t)ob[i] << (8 * i);
            if (v <= (uint64_t)LONG_MAX) r = (long)v;
        }
    }
    fclose(xf);
    return r;
}

static long index_count(const char *path)
{
    char ip[4200]; snprintf(ip, sizeof ip, "%s.idx", path);
    FILE *xf = fopen(ip, "rb");
    if (!xf) return -1;
    long sz = (fseek(xf, 0, SEEK_END) == 0) ? ftell(xf) : -1;
    fclose(xf);
    return sz < 8 ? -1 : (sz - 8) / 8;
}

/* The highest filter-header anchor at or below (h), as internal byte order.
   The table stores display order, which is how every other hash a user types or
   reads is written. Returns its height, or 0 if none sits at or below. */
static uint32_t anchor_below(const kw_chainparams *cp, uint32_t h, uint8_t out[32])
{
    uint32_t best = 0;
    const char *hex = NULL;
    if (!cp) return 0;
    for (size_t i = 0; i < cp->ncfcheckpoints; i++) {
        uint32_t ah = cp->cfcheckpoints[i].height;
        if (ah <= h && ah >= best) { best = ah; hex = cp->cfcheckpoints[i].header; }
    }
    if (!best || !hex) return 0;
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        if (sscanf(hex + 2 * (31 - i), "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return best;
}

/* Chaining state for the anchored walk. The walk starts at the anchor's
   successor and the caller's range usually starts later, so the headers before
   (from) are computed and dropped: each one is what the next is built on. */
struct anchor_walk {
    uint8_t  cur[32];
    uint32_t from;
    uint8_t *out;
    size_t   cap, wrote;
};

static int anchor_one(void *vc, uint32_t height, const uint8_t *filter, size_t flen)
{
    struct anchor_walk *c = (struct anchor_walk *)vc;
    uint8_t fhash[32];
    kw_hash256(filter, flen, fhash);
    kw_cf_header_step(fhash, c->cur, c->cur);
    if (height >= c->from && c->wrote < c->cap) {
        memcpy(c->out + c->wrote * 32, c->cur, 32);
        c->wrote++;
    }
    return c->wrote < c->cap;
}

long kw_cfstore_headers_anchored(const kw_chainparams *cp, const char *path,
                                 uint32_t base_height, uint32_t from_height,
                                 uint8_t *out, size_t cap)
{
    uint8_t root[32];
    uint32_t ah;
    struct anchor_walk c;
    size_t want;

    /* Checked here rather than left to kw_cfstore_headers, because the anchored
       branch writes the root itself. */
    if (!out || cap == 0) return -1;

    ah = anchor_below(cp, from_height, root);

    if (!ah || ah < base_height) {
        /* no anchor under this range: the sidecar's base is all there is, and a
           v1 sidecar does not carry one */
        uint8_t base[32];
        if (!kw_cfstore_base(path, base)) return -1;
        /* The sidecar's base is by definition the filter header of the block
           before the first cached filter, so it is the one answer for that
           height and a cache holding a slice cannot contain it. Checking the
           slice's first filter needs the header beneath it, which left the one
           range a sliced cache exists to serve as the one it could not. */
        if (base_height > 0 && from_height + 1 == base_height) {
            long n;
            memcpy(out, base, 32);
            if (cap == 1) return 1;
            n = kw_cfstore_headers(path, base_height, base_height, base, out + 32, cap - 1);
            if (n < 0) return -1;
            return n + 1;
        }
        return kw_cfstore_headers(path, base_height, from_height, base, out, cap);
    }

    /* An anchor above this store's tip would be handed back as a header for a
       filter the store does not hold. Counted through the index, which is a
       file length, rather than kw_cfstore_count, which walks every record: a
       reply about one header must not cost a pass over the whole cache, and on
       mainnet that pass is 1.7s on its own. */
    {
        long have;
        if (!ensure_index(path)) return -1;
        have = index_count(path);
        if (have < 0) return -1;
        if (have == 0 || ah > base_height + (uint32_t)(have - 1)) return 0;
    }

    /* Chained here rather than by kw_cfstore_headers, which always reads from the
       first filter the store holds and takes base_height as that one's label
       rather than a position to seek to: passing it ah + 1 chained the anchor
       onto filter number one. kw_cfstore_each seeks. */
    memset(&c, 0, sizeof c);
    memcpy(c.cur, root, 32);
    c.out = out;
    c.cap = cap;
    c.from = from_height;

    /* The anchor is the chain AT its own height, so its own filter is already
       folded into it: a range starting there is asking for the root itself, and
       the walk still resumes at the next height. */
    if (from_height == ah) {
        memcpy(out, root, 32);
        c.wrote = 1;
        c.from = ah + 1;
        if (cap == 1) return 1;
    }

    want = (size_t)(from_height - ah) + cap - 1;
    if (kw_cfstore_each(path, base_height, ah + 1, want, anchor_one, &c) < 0) return -1;
    return (long)c.wrote;
}

long kw_cfstore_each(const char *path, uint32_t base_height, uint32_t from_height,
                     size_t count, kw_cfstore_filter_fn fn, void *ctx)
{
    if (!path || !fn || count == 0 || from_height < base_height) return -1;
    if (!ensure_index(path)) return -1;
    long cnt = index_count(path);
    if (cnt < 0) return -1;

    size_t start = (size_t)(from_height - base_height);
    if (start >= (size_t)cnt) return 0;              /* range past the tip */

    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (start > 0) {
        long o = cache_offset(path, start);
        if (o < 4 || fseek(f, o, SEEK_SET) != 0) { fclose(f); return -1; }
    } else if (fseek(f, 4, SEEK_SET) != 0) { fclose(f); return -1; }

    uint8_t *buf = NULL;
    size_t bcap = 0;
    long n = 0;
    int ok = 1;
    for (size_t i = 0; i < count && start + i < (size_t)cnt; i++) {
        uint8_t h[32];
        uint64_t fl;
        if (fread(h, 1, 32, f) != 32 || !rd_varint(f, &fl) ||
            fl > KW_CFSTORE_MAX_FILTER) { ok = 0; break; }
        if (fl > bcap) {
            uint8_t *nb = (uint8_t *)realloc(buf, (size_t)fl);
            if (!nb) { ok = 0; break; }
            buf = nb; bcap = (size_t)fl;
        }
        if (fread(buf, 1, (size_t)fl, f) != (size_t)fl) { ok = 0; break; }
        n++;
        if (!fn(ctx, base_height + (uint32_t)(start + i), buf, (size_t)fl)) break;
    }
    free(buf);
    fclose(f);
    return ok ? n : -1;
}

int kw_cfstore_base(const char *path, uint8_t out[32])
{
    long count = 0;
    uint8_t hdr[32], base[32];
    int has_base = 0;
    if (!path || !out) return 0;
    if (!fh_load(path, &count, hdr, base, &has_base) || !has_base) return 0;
    memcpy(out, base, 32);
    return 1;
}

/* One pass over the kept filters, hashing each into the running chain. Before
   (from_height) the headers are computed and dropped, because each one is what
   the next is built on; from there they are written out. */
long kw_cfstore_headers(const char *path, uint32_t base_height, uint32_t from_height,
                        const uint8_t base[32], uint8_t *out, size_t cap)
{
    if (!path || !base || !out || cap == 0 || from_height < base_height) return -1;

    long have = kw_cfstore_count(path);
    if (have < 0) return -1;

    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 4, SEEK_SET) != 0) { fclose(f); return -1; }

    uint8_t cur[32];
    memcpy(cur, base, 32);
    size_t skip = (size_t)(from_height - base_height);
    size_t wrote = 0;
    int ok = 1;

    for (size_t i = 0; i < (size_t)have && wrote < cap; i++) {
        uint8_t h[32], fhash[32];
        uint64_t fl;
        if (fread(h, 1, 32, f) != 32 || !rd_varint(f, &fl) ||
            fl > KW_CFSTORE_MAX_FILTER) { ok = 0; break; }
        uint8_t *filt = (uint8_t *)malloc((size_t)fl ? (size_t)fl : 1);
        if (!filt) { ok = 0; break; }
        if (fread(filt, 1, (size_t)fl, f) != (size_t)fl) { free(filt); ok = 0; break; }
        kw_hash256(filt, (size_t)fl, fhash);
        free(filt);
        kw_cf_header_step(fhash, cur, cur);
        if (i >= skip) { memcpy(out + wrote * 32, cur, 32); wrote++; }
    }
    fclose(f);
    if (!ok) return -1;
    return (long)wrote;
}

long kw_cfstore_match_range(const char *path, const kw_headerstore *s, uint32_t base_height,
                            uint32_t from_height, const kw_gcs_item *items, size_t nitems,
                            uint32_t *heights, size_t cap)
{
    if (!ensure_index(path)) return -1;
    long cnt = index_count(path);
    if (cnt < 0) return -1;

    size_t start = (from_height > base_height) ? (size_t)(from_height - base_height) : 0;
    if (start >= (size_t)cnt) return 0;              /* range past the tip */

    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (start > 0) {
        long o = cache_offset(path, start);       /* bounded by the cache's size */
        if (o < 4 || fseek(f, o, SEEK_SET) != 0) { fclose(f); return -1; }
    } else if (fseek(f, 4, SEEK_SET) != 0) { fclose(f); return -1; }   /* past the tag */

    uint8_t *buf = NULL; size_t bcap = 0;
    long n = 0; size_t idx = start;
    for (;;) {
        uint8_t h[32];
        size_t r = fread(h, 1, 32, f);
        if (r == 0) break;
        if (r != 32) { free(buf); fclose(f); return -1; }
        uint64_t fl;
        if (!rd_varint(f, &fl)) { free(buf); fclose(f); return -1; }
        if (fl > KW_CFSTORE_MAX_FILTER) { free(buf); fclose(f); return -1; }
        if (fl > bcap) { uint8_t *nb = realloc(buf, (size_t)fl); if (!nb) { free(buf); fclose(f); return -1; } buf = nb; bcap = (size_t)fl; }
        if (fl && fread(buf, 1, (size_t)fl, f) != (size_t)fl) { free(buf); fclose(f); return -1; }

        if (s && (idx >= s->count || memcmp(h, s->h[idx].hash, 32) != 0)) { free(buf); fclose(f); return -1; }
        int mm = nitems ? kw_gcs_match_any(buf, (size_t)fl, h, items, nitems) : 0;
        if (mm < 0) { free(buf); fclose(f); return -1; }
        if (mm == 1 && (size_t)n < cap) heights[n++] = base_height + (uint32_t)idx;
        idx++;
    }
    /* Every record from (start) to the tip, or the answer is not one: an index
       entry pointing at the end of the file read nothing and reported no match. */
    if (idx != (size_t)cnt) { free(buf); fclose(f); return -1; }
    free(buf);
    fclose(f);
    return n;
}

long kw_cfstore_match(const char *path, const kw_headerstore *s, uint32_t base_height,
                      const kw_gcs_item *items, size_t nitems,
                      uint32_t *heights, size_t cap)
{
    return kw_cfstore_match_range(path, s, base_height, base_height, items, nitems, heights, cap);
}

int kw_cfstore_sidecar_from_anchor(const kw_chainparams *cp, const char *path,
                                   uint32_t base_height)
{
    uint8_t root[32], tip[32];
    uint32_t ah;
    long have;

    if (!cp || !path || base_height < 2) return -1;

    /* Exactly at base_height - 1, not merely below it. An anchor further down
       is the root of a chain that runs through blocks this cache does not hold,
       so it cannot say what the header above them is. */
    ah = anchor_below(cp, base_height - 1, root);
    if (ah != base_height - 1) return 0;

    have = kw_cfstore_count(path);
    if (have <= 0) return -1;
    if (!chain_over(path, (size_t)have, root, tip)) return -1;
    return fh_save(path, have, tip, root) ? 1 : -1;
}

int kw_cfstore_agree(const kw_chainparams *cp, kw_peer *q, const kw_headerstore *s,
                     const char *path, uint32_t base_height, uint32_t height)
{
    return kw_cfstore_agree_within(cp, q, s, path, base_height, height, 0);
}

int kw_cfstore_agree_within(const kw_chainparams *cp, kw_peer *q, const kw_headerstore *s,
                            const char *path, uint32_t base_height, uint32_t height,
                            long budget_ms)
{
    uint8_t mine[32], prev[32], hash[32], theirs[32];

    if (!cp || !q || !s || !path) return -1;
    if (height < base_height) return -1;
    size_t idx = (size_t)(height - base_height);
    if (idx >= s->count) return -1;

    if (kw_cfstore_headers_anchored(cp, path, base_height, height, mine, 1) != 1) return -1;

    /* One block, not the range: the reply carries the previous filter header,
       so chaining it with this block's filter hash gives the head of the whole
       chain beneath. A peer that differs anywhere below differs here. */
    if (!kw_cf_fetch_headers_within(q, s, base_height, idx, idx + 1, prev,
                                    (uint8_t (*)[32])hash, budget_ms))
        return -1;
    kw_cf_header_step(hash, prev, theirs);

    if (memcmp(mine, theirs, 32) != 0) {
        kw_logf(KW_LOG_ERROR, "two peers disagree on the filter chain at height %u, so "
                              "nothing above the newest anchor is settled", height);
        return 0;
    }
    return 1;
}

int kw_cfstore_clamp(uint32_t from, uint32_t count, uint32_t settled, uint32_t *out)
{
    if (!out || !count || from > settled) return 0;
    uint32_t room = settled - from + 1;      /* from <= settled, so this cannot wrap */
    *out = count < room ? count : room;
    return 1;
}
