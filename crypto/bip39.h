/* koinu.dog - BIP39 mnemonics (English)
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * Entropy <-> mnemonic with the SHA-256 checksum, and mnemonic -> seed via
 * PBKDF2. NFKD normalization is not applied: correct for the English wordlist
 * and ASCII passphrases, which the caller should enforce. */

#ifndef KOINU_BIP39_H
#define KOINU_BIP39_H

#include <stddef.h>
#include <stdint.h>

#define KW_BIP39_SEED_LEN 64
/* 24 words * (8-char max + 1 space) is the longest mnemonic; round up. */
#define KW_BIP39_MNEMONIC_MAX 256

/* Entropy (16, 20, 24, 28 or 32 bytes) to a space-joined mnemonic in (out).
   Returns the string length, or 0 on a bad length or too-small buffer. */
size_t kw_bip39_from_entropy(const uint8_t *ent, size_t entlen, char *out, size_t outcap);

/* Draw (entlen) bytes of entropy from the CSPRNG and build a mnemonic. */
size_t kw_bip39_generate(size_t entlen, char *out, size_t outcap);

/* 1 if (mnemonic) is a valid English BIP39 phrase (known words, right length,
   correct checksum). */
int kw_bip39_check(const char *mnemonic);

/* Recover the entropy behind a valid mnemonic. Returns 1 on success with the
   byte length in (outlen), 0 if the mnemonic is invalid or (out) too small. */
int kw_bip39_to_entropy(const char *mnemonic, uint8_t *out, size_t outcap, size_t *outlen);

/* Mnemonic to 64-byte seed: PBKDF2-HMAC-SHA512, salt "mnemonic"+passphrase,
   2048 rounds. Pass "" for no passphrase. Does not validate the checksum, per
   BIP39, but does require known words, and hashes them joined by single spaces
   however they were spaced on the way in, so a phrase that kw_bip39_check
   accepts and the seed it yields cannot disagree. Returns 1 on success. */
/* The BIP39 seed for (mnemonic) under (passphrase). Returns 1, or 0 on a
   mnemonic holding a word outside the list or a passphrase holding a byte at
   or above 0x80. The checksum is kw_bip39_check's to verify, not this.

   BIP39 hashes the NFKD form of both. This hashes the bytes given, so a
   passphrase outside ASCII derived a seed no other implementation derives: a
   precomposed e-acute and its decomposed form are the same passphrase to a
   person and different ones here. It is refused rather than normalised, because
   NFKD needs the Unicode decomposition tables and a wallet no other
   implementation can restore is worse than one that cannot be created. The
   mnemonic needs no such check: it is rebuilt from the parsed words, which come
   from an ASCII wordlist. */
int kw_bip39_to_seed(const char *mnemonic, const char *passphrase, uint8_t seed[KW_BIP39_SEED_LEN]);

/* The same, hashing the passphrase bytes exactly as given, including bytes at
   or above 0x80. This is what koinu did before the check above existed, and it
   is here so a wallet made that way can still be reached.

   Not a way to make one. Creation must go through kw_bip39_to_seed, because a
   wallet derived from un-normalised bytes is one no other implementation can
   restore. This exists for the two operations that act on a wallet that already
   exists: restoring it from its words, and checking a written phrase against
   it. A caller offering this where a wallet is created has reintroduced the
   thing the check was added to stop. */
int kw_bip39_to_seed_raw(const char *mnemonic, const char *passphrase,
                         uint8_t seed[KW_BIP39_SEED_LEN]);

#endif /* KOINU_BIP39_H */
