/* koinu.dog - on-disk BIP158 filter cache
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * One basic filter per block, stored in height order (a 4-byte tag then each
 * block hash, filter length, and filter). Downloaded once; afterwards an
 * outpoint lookup or rescan tests watched scripts against the cached filters
 * locally and fetches only the blocks that match. */

#ifndef KOINU_CFSTORE_H
#define KOINU_CFSTORE_H

#include <stddef.h>
#include <stdint.h>

#include "peer.h"
#include "headers.h"
#include "gcs.h"

/* Append one block's filter. Creates the file (with its tag) if absent. 1/0. */
int  kw_cfstore_append(const char *path, const uint8_t block_hash[32],
                       const uint8_t *filter, size_t flen);

/* Number of filters cached (0 if the file is absent), or -1 if it is corrupt. */
long kw_cfstore_count(const char *path);

/* Ensure a filter is cached for every block in (s), fetching the missing suffix
   from (p) with getcfilters. Each fetched filter is verified against the peer's
   cfheaders commitment chain, whose verified tip persists in <path>.fh so a
   later delta must connect to it. Where the peer's network carries filter-header
   anchors, the chain is also checked against every anchor the range covers, so
   the base is not simply whatever the first peer claimed. Returns the cached
   count (== s->count) or -1, including on a commitment or anchor mismatch. */
long kw_cfstore_sync(kw_peer *p, const kw_headerstore *s, const char *path,
                     uint32_t base_height);

/* Stream the cache, testing (items) against each block's filter (keyed by the
   stored block hash), and append base_height+index for every match up to (cap).
   If (s) is non-NULL, verify each stored hash equals the header at that index.
   Returns the match count or -1. */
long kw_cfstore_match(const char *path, const kw_headerstore *s, uint32_t base_height,
                      const kw_gcs_item *items, size_t nitems,
                      uint32_t *heights, size_t cap);

/* Same, but only over blocks at height >= (from_height), seeking there through a
   <path>.idx height index (rebuilt when stale). For a from_height near the tip
   this touches only the tail of the cache. Returns the match count or -1. */
long kw_cfstore_match_range(const char *path, const kw_headerstore *s, uint32_t base_height,
                            uint32_t from_height, const kw_gcs_item *items, size_t nitems,
                            uint32_t *heights, size_t cap);

/* The filter-header chain over [from_height, from_height + cap), written to
   (out) as (cap) 32-byte headers, newest last. Returns how many were written,
   or -1.
 *
 * This is what makes a filter source checkable by someone who did not download
 * it: a filter header commits to its filter and to every filter beneath it, so
 * one header that chains to a compiled-in anchor settles the whole range below
 * it. Recomputed from the kept filters on each call rather than stored, because
 * the chain is a function of them and a second copy is a second thing to keep
 * honest.
 *
 * O(from_height - base_height) per call: it walks from the base to reach the
 * first requested height. A caller serving many ranges should ask for one wide
 * range, not many narrow ones. */
long kw_cfstore_headers(const char *path, uint32_t base_height, uint32_t from_height,
                        const uint8_t base[32], uint8_t *out, size_t cap);

/* The verified base that chain came from, read out of <path>.fh: the filter
   header of the block before the first cached filter. 1, or 0 if the sidecar is
   absent or never recorded one. A caller serving headers has to use this rather
   than assume a base, or it publishes a chain rooted somewhere the peer never
   agreed to. */
int kw_cfstore_base(const char *path, uint8_t out[32]);

/* Like kw_cfstore_headers, but rooted at the highest filter-header anchor at or
   below (from_height) rather than at the sidecar's base. Three reasons to prefer
   it, and they all point the same way:
 *
 *   - it roots the chain in something this release pins instead of something a
 *     peer once said, which is a stronger claim, not a weaker one;
 *   - it works for a v1 sidecar, which records no base at all. The published
 *     mainnet cache is v1, so without this a node cannot serve what it holds;
 *   - it reads from the anchor rather than from the first cached filter. Anchors
 *     sit every 10000, so this is at most 10000 entries instead of every entry
 *     below the range.
 *
 * Falls back to the sidecar's base where no anchor sits below (from_height).
 * Returns how many headers were written, or -1. */
long kw_cfstore_headers_anchored(const kw_chainparams *cp, const char *path,
                                 uint32_t base_height, uint32_t from_height,
                                 uint8_t *out, size_t cap);

/* Hand each cached filter in [from_height, from_height + count) to (fn), in
   height order, stopping early if it returns 0. Seeks to the first one through
   the height index rather than walking from the base, so serving the tail does
   not read the whole cache. Returns how many were passed, or -1.
 *
 * Streamed rather than returned in a buffer because a filter is variable length
 * and a wide range is megabytes: a caller writing to a socket should write as it
 * reads. The filter bytes belong to the reader and are not valid after (fn)
 * returns. */
typedef int (*kw_cfstore_filter_fn)(void *ctx, uint32_t height,
                                    const uint8_t *filter, size_t flen);
long kw_cfstore_each(const char *path, uint32_t base_height, uint32_t from_height,
                     size_t count, kw_cfstore_filter_fn fn, void *ctx);

/* Write the sidecar for a cache whose first record is (base_height), taking the
 * chain base from the compiled-in anchor at base_height - 1.
 *
 * A slice fetched by byte range arrives without one, and koinu refuses a cache
 * it cannot tie to a verified chain, so such a slice cannot be served at all.
 * The way out is not to adopt a base from whoever served the bytes, which is
 * the trust-on-first-use the sidecar exists to end. It is to take the base from
 * an anchor the release already carries, and that is why the height matters: a
 * slice starting one block after an anchor hangs from a header this binary
 * knows, and one starting anywhere else does not.
 *
 * This writes the sidecar and nothing else. It does not make the filters true.
 * The chain it records is derived from the bytes already on disk, and what
 * tests those is kw cfcheck --with-filters against the same anchor.
 *
 * Returns 1, 0 if no anchor sits exactly at base_height - 1, or -1 if the cache
 * is missing or cannot be walked. */
int kw_cfstore_sidecar_from_anchor(const kw_chainparams *cp, const char *path,
                                   uint32_t base_height);

/* Ask (q) for the filter header at (height) and compare it against the one this
 * cache computes. 1 if they agree, 0 on a real disagreement, -1 if (q) could not
 * answer or the cache could not be walked.
 *
 * Below the newest compiled-in anchor a chain is already pinned by a hash in
 * this binary, and nothing above it is: compact filters are served by few enough
 * nodes that koinu takes them from one peer, so the span above the newest anchor
 * is a span one peer's word decides. Asking a second peer closes that, and it
 * costs one message rather than a second download: a filter header is the head
 * of a hash chain over every filter beneath it, so two peers agreeing on one
 * 32-byte header at the tip agree on the whole span below it.
 *
 * (q) must not be the peer the cache was synced from, which this cannot check.
 * A caller holding one peer has not verified anything by calling this twice. */
int kw_cfstore_agree(const kw_chainparams *cp, kw_peer *q, const kw_headerstore *s,
                     const char *path, uint32_t base_height, uint32_t height);

/* The same, given up on after (budget_ms). A budget of 0 or less is the call
   above. One block is one round trip, so this is short by nature and was
   nonetheless the fifteen seconds a silent second peer cost a request. */
int kw_cfstore_agree_within(const kw_chainparams *cp, kw_peer *q, const kw_headerstore *s,
                            const char *path, uint32_t base_height, uint32_t height,
                            long budget_ms);

/* How much of [from, from+count) a server may answer for when everything above
 * (settled) is unchecked. Writes the permitted count to (out) and returns 1, or
 * returns 0 when the range starts past (settled) and nothing may be served.
 *
 * Its own function because two request paths need the same bound and an
 * off-by-one in either serves one unchecked height as though it were pinned,
 * which is not a difference a client can see. (count) of 0 is refused rather
 * than wrapped. */
int kw_cfstore_clamp(uint32_t from, uint32_t count, uint32_t settled, uint32_t *out);

#endif /* KOINU_CFSTORE_H */
