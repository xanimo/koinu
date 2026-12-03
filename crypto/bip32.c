/* koinu.dog - BIP32 hierarchical deterministic keys
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr */

#include "bip32.h"
#include "hmac.h"
#include "ec.h"
#include "ripemd160.h"
#include "base58.h"
#include "mem.h"

#include <string.h>

static void be32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);  o[3] = (uint8_t)v;
}
static uint32_t rd_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int kw_bip32_pubkey(const kw_bip32_key *k, uint8_t pub[33])
{
    if (k->is_private) return kw_ec_pubkey(k->key + 1, pub);
    memcpy(pub, k->key, 33);
    return 1;
}

static int fingerprint(const kw_bip32_key *k, uint8_t fp[4])
{
    uint8_t pub[33], h[KW_RIPEMD160_LEN];
    if (!kw_bip32_pubkey(k, pub)) return 0;
    kw_hash160(pub, 33, h);
    memcpy(fp, h, 4);
    return 1;
}

int kw_bip32_from_seed(const uint8_t *seed, size_t seedlen,
                       kw_bip32_version ver, kw_bip32_key *out)
{
    uint8_t I[64];
    kw_hmac_sha512((const uint8_t *)"Bitcoin seed", 12, seed, seedlen, I);
    if (!kw_ec_seckey_verify(I)) { kw_secure_zero(I, sizeof I); return 0; }

    memset(out, 0, sizeof *out);
    out->is_private = 1;
    out->depth = 0;
    out->child_number = 0;
    out->key[0] = 0x00;
    memcpy(out->key + 1, I, 32);
    memcpy(out->chain_code, I + 32, 32);
    out->ver = ver;
    kw_secure_zero(I, sizeof I);
    return 1;
}

int kw_bip32_ckd_priv(const kw_bip32_key *parent, uint32_t index, kw_bip32_key *out)
{
    /* depth is one byte in the serialization */
    if (parent && parent->depth == 255) return 0;
    if (!parent->is_private) return 0;
    /* The parent has to be a key before a failed tweak can mean "that index is
       unusable, take the next one". Without this, an invalid parent or a curve
       context that is not up failed every index in turn, and the skip recursed
       toward 2^31 frames and took the stack with it. */
    if (!kw_ec_seckey_verify(parent->key + 1)) return 0;

    /* BIP32: IL >= n or ki == 0 means proceed with the next index, not fail.
       Around 2^-127, so this has never run, but a wallet that returned an error
       here would lose the whole branch below it. A hardened index walks within
       the hardened half; the last index of either run has no next one. */
    const uint32_t last = index >= KW_BIP32_HARDENED ? UINT32_MAX : KW_BIP32_HARDENED - 1;

    for (uint32_t i = index; ; i++) {
        /* All three hold key material for the length of one derivation, and
           zeroing them is not the same as keeping them off the disk: a hardened
           index copies the parent's secret into (data), (I) is the hmac output
           whose left half becomes the child secret, and (c) is the child. The
           threat model says the child keys derived from the seed are locked, and
           these are those keys; the caller cannot lock them because it never
           sees them. */
        uint8_t data[37], I[64];
        kw_bip32_key c;

        kw_secure_keep(data, sizeof data);
        kw_secure_keep(I, sizeof I);
        kw_secure_keep(&c, sizeof c);

        if (i >= KW_BIP32_HARDENED) {
            data[0] = 0x00;
            memcpy(data + 1, parent->key + 1, 32);      /* the secret */
        } else if (!kw_bip32_pubkey(parent, data)) {    /* compressed pub */
            kw_secure_zero(data, sizeof data);
            kw_secure_forget(data, sizeof data);
            kw_secure_forget(I, sizeof I);
            kw_secure_forget(&c, sizeof c);
            return 0;
        }
        be32(data + 33, i);
        kw_hmac_sha512(parent->chain_code, 32, data, sizeof data, I);

        memset(&c, 0, sizeof c);
        c.is_private = 1;
        c.key[0] = 0x00;
        memcpy(c.key + 1, parent->key + 1, 32);
        int tweaked = kw_ec_seckey_tweak_add(c.key + 1, I);   /* ki = (IL + kpar) mod n */
        if (tweaked) {
            memcpy(c.chain_code, I + 32, 32);
            c.depth = parent->depth + 1;
            c.child_number = i;
            if (!fingerprint(parent, c.parent_fp)) tweaked = 0;
        }
        if (tweaked) {
            c.ver = parent->ver;
            *out = c;
        }
        kw_secure_zero(I, sizeof I);
        kw_secure_zero(data, sizeof data);
        kw_secure_zero(&c, sizeof c);
        kw_secure_forget(I, sizeof I);
        kw_secure_forget(data, sizeof data);
        kw_secure_forget(&c, sizeof c);
        if (tweaked) return 1;
        if (i == last) return 0;
    }
}

int kw_bip32_ckd_pub(const kw_bip32_key *parent, uint32_t index, kw_bip32_key *out)
{
    if (parent && parent->depth == 255) return 0;
    if (index >= KW_BIP32_HARDENED) return 0;         /* impossible without the secret */

    /* Same reason as the private side: an off-curve parent, or no curve context,
       is not a reason to try the next index for ever. */
    uint8_t ppub[33];
    if (!kw_bip32_pubkey(parent, ppub) || !kw_ec_pubkey_parse(ppub, 33, ppub)) return 0;

    for (uint32_t i = index; ; i++) {
        uint8_t data[37], I[64];
        memcpy(data, ppub, 33);
        be32(data + 33, i);
        kw_hmac_sha512(parent->chain_code, 32, data, sizeof data, I);

        kw_bip32_key c;
        memset(&c, 0, sizeof c);
        c.is_private = 0;
        memcpy(c.key, ppub, 33);
        int tweaked = kw_ec_pubkey_tweak_add(c.key, I);   /* Ki = IL*G + Kpar */
        if (tweaked) {
            memcpy(c.chain_code, I + 32, 32);
            c.depth = parent->depth + 1;
            c.child_number = i;
            if (!fingerprint(parent, c.parent_fp)) tweaked = 0;
        }
        if (tweaked) {
            c.ver = parent->ver;
            *out = c;
        }
        kw_secure_zero(I, sizeof I);
        kw_secure_zero(&c, sizeof c);
        if (tweaked) return 1;
        if (i == KW_BIP32_HARDENED - 1) return 0;
    }
}

int kw_bip32_neuter(const kw_bip32_key *prv, kw_bip32_key *pub)
{
    kw_bip32_key p;
    memset(&p, 0, sizeof p);
    p.is_private = 0;
    p.depth = prv->depth;
    memcpy(p.parent_fp, prv->parent_fp, 4);
    p.child_number = prv->child_number;
    memcpy(p.chain_code, prv->chain_code, 32);
    if (!kw_bip32_pubkey(prv, p.key)) return 0;
    p.ver = prv->ver;
    *pub = p;
    return 1;
}

size_t kw_bip32_serialize(const kw_bip32_key *k, char *out, size_t outcap)
{
    uint8_t buf[KW_BIP32_SERIALIZED_LEN];
    be32(buf, k->is_private ? k->ver.prv : k->ver.pub);
    buf[4] = k->depth;
    memcpy(buf + 5, k->parent_fp, 4);
    be32(buf + 9, k->child_number);
    memcpy(buf + 13, k->chain_code, 32);
    memcpy(buf + 45, k->key, 33);
    size_t n = kw_base58check_encode(buf, sizeof buf, out, outcap);
    kw_secure_zero(buf, sizeof buf);
    return n;
}

/* Everything BIP32 calls invalid is refused here rather than carried into a key
   the rest of the library would treat as good: an unknown version, a version
   that disagrees with the key type, a prefix byte that is neither 0x00 nor a
   compressed point, a secret outside 1..n-1, a public key off the curve, and a
   depth of zero wearing a parent's fingerprint or child number. The caller says
   which network it expects, so a mainnet xprv cannot arrive as a testnet key. */
int kw_bip32_parse(const char *str, kw_bip32_version ver, kw_bip32_key *out)
{
    uint8_t buf[KW_BIP32_SERIALIZED_LEN + 8];
    size_t n = 0;
    if (!kw_base58check_decode(str, buf, sizeof buf, &n)) return 0;
    if (n != KW_BIP32_SERIALIZED_LEN) { kw_secure_zero(buf, sizeof buf); return 0; }

    kw_bip32_key k;
    memset(&k, 0, sizeof k);
    uint32_t v = rd_be32(buf);
    k.depth = buf[4];
    memcpy(k.parent_fp, buf + 5, 4);
    k.child_number = rd_be32(buf + 9);
    memcpy(k.chain_code, buf + 13, 32);
    memcpy(k.key, buf + 45, 33);

    int ok = 1;
    if (v == ver.prv)      { k.is_private = 1; k.ver.prv = v; ok = k.key[0] == 0x00; }
    else if (v == ver.pub) { k.is_private = 0; k.ver.pub = v; ok = k.key[0] == 0x02 || k.key[0] == 0x03; }
    else ok = 0;

    if (ok && k.is_private) ok = kw_ec_seckey_verify(k.key + 1);
    if (ok && !k.is_private) {
        uint8_t p[33];
        ok = kw_ec_pubkey_parse(k.key, 33, p);
    }
    if (ok && k.depth == 0) {
        uint8_t zero[4] = {0};
        ok = memcmp(k.parent_fp, zero, 4) == 0 && k.child_number == 0;
    }

    if (ok) *out = k;
    kw_secure_zero(buf, sizeof buf);
    kw_secure_zero(&k, sizeof k);
    return ok;
}

int kw_bip32_derive_path(const kw_bip32_key *master, const char *path, kw_bip32_key *out)
{
    const char *p = path;
    kw_bip32_key cur, next;
    int rc = 0;

    if (*p == 'm' || *p == 'M') p++;
    if (*p == '/') p++;
    else if (*p != '\0') return 0;    /* must start with m, m/, or empty */

    /* Every step of m/44'/coin'/account'/change/index is a private key when the
       master is, and each lived on an unlocked page for the length of the walk.
       Zeroed afterwards, which does nothing about the page having reached swap
       in between. Kept for the whole function and forgotten once, so the early
       returns below cannot leave a lock behind. */
    kw_secure_keep(&cur, sizeof cur);
    kw_secure_keep(&next, sizeof next);
    cur = *master;

    while (*p) {
        uint32_t index = 0;
        int digits = 0, ok;

        while (*p >= '0' && *p <= '9') {
            uint32_t d = (uint32_t)(*p - '0');
            /* checked before the multiply: index * 10 wrapped past 2^32 first, so
               m/10000000000 came back as m/1410065408 rather than refused */
            if (index > (KW_BIP32_HARDENED - 1 - d) / 10) goto out;
            index = index * 10 + d;
            p++; digits++;
        }
        if (!digits) goto out;
        if (*p == '\'' || *p == 'h' || *p == 'H') { index += KW_BIP32_HARDENED; p++; }

        ok = cur.is_private ? kw_bip32_ckd_priv(&cur, index, &next)
                            : kw_bip32_ckd_pub(&cur, index, &next);
        if (!ok) goto out;
        cur = next;
        kw_secure_zero(&next, sizeof next);

        if (*p == '/') p++;
        else if (*p != '\0') goto out;
    }

    *out = cur;
    rc = 1;

out:
    kw_secure_zero(&cur, sizeof cur);
    kw_secure_zero(&next, sizeof next);
    kw_secure_forget(&cur, sizeof cur);
    kw_secure_forget(&next, sizeof next);
    return rc;
}
