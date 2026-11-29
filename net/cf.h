/* koinu.dog - BIP157 compact-filter sync
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * The privacy-preferred backend. It pulls one basic filter per block
 * (getcfilters/cfilter), tests the watched scripts against each, and downloads
 * only the blocks that match. Needs a peer that serves BIP157; the classic SPV
 * backend is the fallback where a peer does not.
 *
 * Every fetched filter is checked against the peer's committed filter-header
 * chain (getcfheaders): the filter must hash to the committed filter hash, and
 * each chunk's previous_filter_header must link to the chain already verified.
 * The cached store persists its verified tip, so a later delta sync must
 * connect to it and the peer cannot quietly rewrite cached history. Where the
 * network carries filter-header anchors the chain is also checked against each
 * one it crosses, which is what bounds the base; outside the anchored range the
 * base is still whatever the peer said on first contact. */

#ifndef KOINU_CF_H
#define KOINU_CF_H

#include <stddef.h>
#include <stdint.h>

#include "peer.h"
#include "headers.h"
#include "utxo.h"

#define KW_CF_TYPE_BASIC 0x00

/* BIP157's service bit. A peer without it will not answer getcfheaders, and no
   peer reachable from dogecoin's dns seeds advertised it when this was written:
   47 of 48 answered and none of them served filters. The filter backend needs a
   node you run with them enabled. */
#define KW_NODE_COMPACT_FILTERS (1ULL << 6)

/* Build a getcfilters: filter type, start height, stop block hash (internal
   order). Returns length or 0. */
size_t kw_msg_getcfilters_build(uint8_t type, uint32_t start_height,
                                const uint8_t stop_hash[32], uint8_t *out, size_t outcap);

/* Parse a cfilter: filter type, block hash, then the filter bytes. On success
   returns 1 and points (filter)/(flen) at storage inside (payload). */
int kw_msg_cfilter_parse(const uint8_t *payload, size_t len,
                         uint8_t *type, uint8_t block_hash[32],
                         const uint8_t **filter, size_t *flen);

/* Build a getcfheaders: filter type, start height, stop block hash (internal
   order), the same layout as getcfilters. Returns length or 0. */
size_t kw_msg_getcfheaders_build(uint8_t type, uint32_t start_height,
                                 const uint8_t stop_hash[32], uint8_t *out, size_t outcap);

/* Parse a cfheaders: filter type, stop hash, previous filter header, then the
   filter hashes. On success returns 1 and points (hashes) at (nhashes)
   contiguous 32-byte entries inside (payload). */
int kw_msg_cfheaders_parse(const uint8_t *payload, size_t len,
                           uint8_t *type, uint8_t stop_hash[32], uint8_t prev_header[32],
                           const uint8_t **hashes, size_t *nhashes);

/* Filter types. 0x00 is BIP157's basic filter and is what a node serving
   BIP157 hands out. 0xc1 is koinu's own and is NOT a registered type: do not
   put it on the p2p wire where a peer would read it as something else.
 *
 * A creation filter holds only the scripts a block creates. That makes it
 * generatable by anything holding the block, with no unspent set, no index and
 * no chain state, which a basic filter is not: a basic filter also carries the
 * scripts a block spends, and those live in outputs the block does not contain.
 *
 * What it costs: a wallet finds money arriving with one of these and cannot see
 * its own coins being spent, so it would over-report a balance. Cover that with
 * an outpoint query over the coins the wallet already knows it holds, which is
 * cheap where rebuilding every script on the chain is not. */
#define KW_CF_TYPE_BASIC     0x00
#define KW_CF_TYPE_CREATION  0xc1
#define KW_CF_TYPE_SPENT     0xc2

/* 0xc1 and 0xc2 are kept as a fallback and are not the intended route. A
   machine that processes blocks in order has already seen every prevout it will
   need, so it can keep a script-only map and emit real basic filters, which
   every light client already speaks. Two private types would fragment a layer
   whose whole value is being universal. Use them where no basic filter can be
   had; prefer generating basic filters. */

/* Build the creation filter for a serialized block into (out). Returns the
   bytes written, or -1 if the block is malformed or they do not fit.
 *
 * The merkle root is checked first, so the scripts are the ones the header
 * commits to. Keyed by the block hash, as every filter is. Every element of
 * this filter is also an element of that block's basic filter, which is what
 * makes the two comparable: a basic filter that does not contain all of these
 * is a basic filter that is lying. */
long kw_cf_build_creation(const uint8_t *block, size_t blen, uint8_t *out, size_t outcap);

/* Build the spent-outpoint filter for a block: the 36-byte outpoints its inputs
   consume, keyed by the block hash. Also generatable from the block alone, and
   it is the half that restores the privacy a creation filter gives up.
 *
 * A wallet knows the outpoints of the coins it holds, so it tests those against
 * this locally and learns a coin moved without naming it to anyone. The
 * alternative, asking a peer whether a given outpoint is spent, tells that peer
 * the coin is yours; this sends nothing. Pair it with the creation filter and a
 * wallet needs no unspent set and no query to track both directions.
 *
 * It does need the wallet to know its outpoints, which a wallet restored from
 * words does not until the creation filter has found its coins. That ordering
 * is the cost of keying on outpoints rather than on scripts. */
long kw_cf_build_spent(const uint8_t *block, size_t blen, uint8_t *out, size_t outcap);

/* One link of the BIP157 filter-header chain:
   out = sha256d(filter_hash || prev). out may alias prev. */
void kw_cf_header_step(const uint8_t filter_hash[32], const uint8_t prev[32], uint8_t out[32]);

/* Compare a running filter-header chain against the anchor pinned at (height),
   if this network pins one. Returns 0 only on a real mismatch, so a height with
   no anchor, or one whose hex does not decode, is not held against the peer. */
int kw_cf_anchor_ok(const kw_chainparams *cp, uint32_t height, const uint8_t chain[32]);

/* Fetch the committed filter-header chain for store range [s0,s1): the peer's
   previous_filter_header lands in (prev), the per-block filter hashes in
   (hashes), s1-s0 entries. Returns 1, or 0 on a wire error or a response that
   does not cover the range. */
int kw_cf_fetch_headers(kw_peer *p, const kw_headerstore *s, uint32_t base_height,
                        size_t s0, size_t s1, uint8_t prev[32], uint8_t (*hashes)[32]);

/* The same, given up on after (budget_ms). A budget of 0 or less is the call
   above. For a caller with a deadline: the wait inside is otherwise the socket's
   timeout and then the exchange deadline, neither of which is the caller's. */
int kw_cf_fetch_headers_within(kw_peer *p, const kw_headerstore *s, uint32_t base_height,
                               size_t s0, size_t s1, uint8_t prev[32],
                               uint8_t (*hashes)[32], long budget_ms);

/* Fetch a basic filter for every block in the store, and for each block whose
   filter matches a watched script download and scan it into (us). (base_height)
   is the block height of store index 0. Returns the number of blocks scanned,
   or -1 on error. */
long kw_cf_sync(kw_peer *p, const kw_headerstore *s,
                kw_utxoset *us, kw_watchset *ws, uint32_t base_height);

/* Same, but backed by the on-disk filter cache at (filters_path): fetch only the
   filters not yet cached, match locally, then download and scan the matching
   blocks. Returns blocks scanned, or -1. */
long kw_cf_scan_cached(kw_peer *p, const kw_headerstore *s,
                       kw_utxoset *us, kw_watchset *ws, uint32_t base_height,
                       const char *filters_path);

/* The status of an outpoint over [since, tip], from the filter cache. status:
   0 unspent (height,value set), 1 spent (height set), 2 not seen in range. */
/* (coinbase) marks an output a miner created: it cannot be spent until
   KOINU_COINBASE_MATURITY confirmations and an orphaned block erases it rather
   than returning it to a mempool, so a caller counting confirmations needs to
   know which kind of output it is looking at. */
typedef struct { int status; long height; uint64_t value; long tipheight; int coinbase; } kw_outpoint_result;

/* Fill (res) for (txid,vout) paying (spk), testing cached filters over
   [since, tip] and reading only the matching blocks. Updates the filter cache
   delta first. Returns 1, or -1 on error. Reused by the daemon so a resident
   header store and peer answer queries without reloading. */
/* The most blocks the unfiltered path will fetch. Each is a round trip against
   one peer, so a whole-chain request is not slow, it is a hang. */
#define KW_CF_MAX_UNFILTERED_SPAN 50000u

/* (filters_path) NULL means no filters: every block at or above (since) is fetched
   and checked. The filter only ever narrowed the candidate list, so this answers
   the same question at the cost of the blocks in the range, which is the only way
   to ask it on a network where no peer serves bip158. */
int kw_query_outpoint_range(kw_peer *p, const kw_headerstore *s, const char *filters_path,
                            uint32_t base_height, const uint8_t *spk, size_t spklen,
                            const uint8_t txid[32], uint32_t vout, uint32_t since,
                            kw_outpoint_result *res);

/* The same, told which heights a filter may be believed for. At or below
   (settled) a match comes from the filter; above it every block is fetched,
   because a filter that omits a spend reads as a block with nothing in it and
   the answer comes back unspent. UINT32_MAX believes every filter, which is
   what kw_query_outpoint_range passes. */
int kw_query_outpoint_settled(kw_peer *p, const kw_headerstore *s, const char *filters_path,
                              uint32_t base_height, uint32_t settled,
                              const uint8_t *spk, size_t spklen,
                              const uint8_t txid[32], uint32_t vout, uint32_t since,
                              kw_outpoint_result *res);

#endif /* KOINU_CF_H */
