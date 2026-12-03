/* koinu.dog - kw, a thin cli over libkw
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * The library owns the crypto, keys and wallet state; this only parses
 * arguments, does file i/o, and reads passphrases without letting them touch
 * argv. The keystore holds the 64-byte bip39 seed; the mnemonic is shown once
 * at creation for the operator to back up and is never stored. */

#include "chainparams.h"
#include "log.h"
#include "bip39.h"
#include "codex32.h"
#include "slip39.h"
#include "rng.h"
#include "bip32.h"
#include "bip44.h"
#include "address.h"
#include "base58.h"
#include "keystore.h"
#include "seedfile.h"
#include "ripemd160.h"
#include "sha2.h"
#include "tx.h"
#include "psbt.h"
#include "hex.h"
#include "ec.h"
#include "mem.h"
#include "kw_version.h"
#include "peer.h"
#include "sync.h"
#include "psync.h"
#include "seed.h"
#include "spv.h"
#include "cf.h"
#include "fee.h"
#include "journal.h"
#include "change.h"
#include "powq.h"
#include "chainsel.h"
#include "cfstore.h"
#include "utxo.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

/* What kw_net_verbose was, on the side that decides rather than a global in
   the library: the sink below consults it for a trace and prints an error
   either way. */
static int want_trace;


static void usage(void)
{
    fprintf(stderr,
      "usage: kw [--testnet|--regtest] <command> [options]\n"
      "\n"
      "  new      --keystore PATH [--passphrase @FILE|-] [--words 12|24]\n"
      "                                          [--seed-passphrase @FILE|-]\n"
      "                                          [--birthday HEIGHT:HASH]\n"
      "  restore  --keystore PATH [--passphrase @FILE|-] [--mnemonic @FILE|-]\n"
      "                                          [--seed-passphrase @FILE|-]\n"
      "                                          [--seed-passphrase-bytes]\n"
      "                                          [--birthday HEIGHT:HASH]\n"
      "  address  --keystore PATH [--passphrase @FILE|-] [--account N]\n"
      "                                          [--index N] [--change] [--spk]\n"
      "  scan     --keystore PATH [--passphrase @FILE|-] --node HOST [--port N]\n"
      "           [--account N]   (also sign, psbt build, psbt sign; default 0)\n"
      "           or --xpub XPUB (watch only, no keys on this machine)\n"
      "           [--tor] [--cf|--spv] [--gap N] [--utxos PATH] [--validate-pow]\n"
      "           [--since HEIGHT]    (default: the wallet's birthday)\n"
      "  sign     --keystore PATH [--passphrase @FILE|-] --to ADDR:AMOUNT [--raw]\n"
      "           [--fee DOGE | --feerate DOGE_PER_KB] [--maxfee DOGE]\n"
      "           [--change-to ADDR] [--gap N] [--utxos PATH]\n"
      "           [--input TXID:VOUT:AMOUNT:INDEX ...]\n"
      "  sweep    --watch ADDR --utxos PATH --node HOST [--port N] [--tor]\n"
      "           [--cf|--spv] [--headers PATH] [--filters PATH]   (finds the coins)\n"
      "  sweep    --wif @FILE|- --to ADDR --utxos PATH   (signs them, no network)\n"
      "           [--fee DOGE | --feerate DOGE_PER_KB] [--maxfee DOGE]\n"
      "  export xpub --keystore PATH [--passphrase @FILE|-] [--account N]\n"
      "  backup verify [--keystore PATH] [--passphrase @FILE|-] [--mnemonic @FILE|-]\n"
      "                                          [--seed-passphrase @FILE|-]\n"
      "  backup split  --keystore PATH [--passphrase @FILE|-] --groups TofN[,TofN...]\n"
      "                [--group-threshold N] [--backup-passphrase @FILE|-]\n"
      "                [--format slip39|codex32] [--id XXXX]\n"
      "  backup combine --keystore PATH [--passphrase @FILE|-] [--shares @FILE|-]\n"
      "                [--backup-passphrase @FILE|-]\n"
      "  height   --node HOST [--port N] [--tor]\n"
      "  cfcheckpoints --node HOST [--port N] [--tor] [--headers PATH]\n"
      "           [--spacing N]       (filter-header anchors, for a release)\n"
      "  outpoint --watch ADDR|SPKHEX --outpoint TXID:VOUT --node HOST\n"
      "           [--port N] [--tor] [--cf|--spv] [--since HEIGHT --filters PATH]\n"
      "           [--daemon SOCKET]   (ask a running kwd instead)\n"
      "  cfcheck  --daemon SOCKET [--daemon SOCKET] --since HEIGHT [--count N]\n"
      "           [--with-filters]   (check a source against the anchors, against\n"
      "           another source, and that its filters fit the chain it served)\n"
      "  cfbase   --filters PATH --filters-base HEIGHT\n"
      "                               (write the sidecar for a pulled slice, with\n"
      "                                the chain base from a compiled-in anchor)\n"
      "  send     --tx HEX|@FILE|- --node HOST [--node HOST ...] [--port N]\n"
      "           [--tor] [--yes]   (--node repeats: relayed by whichever takes it)\n"
      "  psbt     build --utxos PATH --to ADDR:AMOUNT --xpub XPUB (watch only)\n"
      "           or --keystore PATH [--passphrase @FILE|-]\n"
      "           [--fee DOGE | --feerate DOGE_PER_KB] [--maxfee DOGE]\n"
      "           [--change-to ADDR] [--gap N]\n"
      "  psbt     sign --psbt HEX|@FILE|- --keystore PATH [--passphrase @FILE|-]\n"
      "           [--gap N] [--maxfee DOGE]\n"
      "                          (signs this wallet's own inputs, no network)\n"
      "  psbt     create --tx HEX [--utxo HEX|@FILE|- --vin N] | tx --psbt HEX\n"
      "           sigs --psbt HEX [--vin N]\n"
      "           sign --psbt HEX --wif @FILE|- [--redeem HEX] [--utxo HEX] [--vin N]\n"
      "           combine --psbt HEX --psbt HEX ... | extract --psbt HEX\n"
      "           finalize --psbt HEX --vin N --scriptsig HEX\n"
      "  cosign   --tx HEX|@FILE|- --redeem HEX --utxo HEX [--wif @FILE|-] [--vin N]\n"
      "           [--sig HEX ...] [--finish]\n"
      "\n"
      "  --headers PATH caches the header chain for scan, height and outpoint, so\n"
      "  a later run resumes from the stored tip instead of syncing from genesis.\n"
      "  --validate-pow checks the work of every header rather than trusting the\n"
      "  compiled-in anchors below the last one. Costs a scrypt hash per header and\n"
      "  gives up the parallel fill, which cannot check as it downloads.\n"
      "  --peers N (with --headers, first run) downloads the checkpointed header\n"
      "  range over N parallel connections before the sequential tail; --node may\n"
      "  repeat (up to 8) to spread those connections over several nodes, and with\n"
      "  no --node at all the chain's dns seeds supply them.\n"
      "  --filters PATH (with --cf) caches basic filters, so scan and outpoint test\n"
      "  them locally and download only matching blocks; the first run fills it.\n"
      "  scan watches the first --gap receive and change addresses, syncs from\n"
      "  --node (compact filters by default, --spv for full blocks), and writes the\n"
      "  utxo set to <keystore>.utxos. sign then selects inputs from it; with\n"
      "  --input it instead spends the named outpoints. The fee defaults to the\n"
      "  0.001 DOGE/kB relay floor; pass --feerate 0.01 for the miner-preferred\n"
      "  rate, or --fee for an exact amount. sign and sweep refuse to pay more\n"
      "  than 100x the recommended rate for the size of the transaction, unless\n"
      "  --maxfee names a ceiling of its own.\n"
      "  cosign signs input --vin of a P2SH multisig spend over --redeem and\n"
      "  prints the signature for the counterparty; with --finish it combines\n"
      "  each --sig with its own, in redeem-script key order, and prints the\n"
      "  completed transaction ready for kw send.\n"
      "\n"
      "  backup split prints the seed as SLIP-39 shares, any --groups TofN of which\n"
      "  restores it and any fewer of which are nothing: 3of5 is five shares and a\n"
      "  threshold of three, and 1of1,2of3 is two groups whose shares combine\n"
      "  across the --group-threshold of them. backup combine takes a threshold\n"
      "  back and seals a keystore with it rather than printing the seed. The\n"
      "  --backup-passphrase is a third secret, separate from the keystore\n"
      "  passphrase and from --seed-passphrase, and a wrong one gives a different\n"
      "  wallet rather than an error. A 64-byte seed makes 59-word shares, which\n"
      "  other SLIP-39 software combines and Trezor firmware refuses to type.\n"
      "\n"
      "  --format codex32 writes BIP-93 strings instead, whose checksum and whose\n"
      "  Shamir arithmetic are both small enough to check with a pen, so a backup\n"
      "  can be verified without trusting the machine that reads it. It takes one\n"
      "  --groups TofN with a threshold of 2 to 9 and up to 22 shares, --id names\n"
      "  its 4-character identifier, and it has no passphrase, no grouping and no\n"
      "  check that a set reconstructs the seed it came from: compare the\n"
      "  fingerprint. combine reads the format off the shares.\n"
      "\n"
      "  sign --raw puts the transaction alone on stdout and the decoded outputs\n"
      "  and fee on stderr, so it pipes into send without losing the readback:\n"
      "  kw sign ... --raw | kw send --tx - --node HOST --yes\n"
      "\n"
      "  psbt build and psbt sign are the same split for an ordinary spend: the\n"
      "  first takes the account public key and the utxo set, chooses the coins,\n"
      "  settles the fee and prints a psbt carrying the transaction behind every\n"
      "  input; the second holds the seed, signs the inputs it has keys for and\n"
      "  opens no socket. psbt extract then gives kw send its transaction. The\n"
      "  signer takes each amount from bytes that hash to the outpoint being\n"
      "  spent, so nothing the building side says about them is believed.\n"
      "\n"
      "  sweep is two commands so the run that holds the key opens no socket: the\n"
      "  first takes an address and writes the utxo set, the second reads that\n"
      "  file and signs. kw send broadcasts what it prints. Giving --watch and\n"
      "  --wif in one run is refused rather than done.\n"
      "\n"
      "  --seed-passphrase is the BIP39 passphrase, a different secret from the\n"
      "  one that seals the keystore: it goes into the seed, so the words alone no\n"
      "  longer restore the wallet and a stolen phrase does not spend. There is no\n"
      "  way to tell a wrong one from a different wallet, so it is one more thing\n"
      "  to lose rather than a password that can be checked.\n"
      "\n"
      "  A passphrase or mnemonic is read from a file (@PATH), from stdin (-),\n"
      "  or prompted for; never from the command line, where ps could see it.\n"
      "  The keystore stores the seed; the mnemonic printed by new/restore is\n"
      "  the only backup and cannot be recovered from the keystore.\n");
}

/* trim a trailing newline/CR in place */
/* A numeric argument, refused rather than guessed at. atoi has no error return,
   so --gap abc was silently 0 and --gap with a huge value was undefined; a
   negative --gap reached malloc((size_t)(2 * watched) * 20), where the signed
   product converts to a size_t near the top of the range and the multiply wraps.
   That failed the allocation and reported "out of memory" for what was a bad
   argument. Bounds are the caller's to state. */
static int arg_int(const char *name, const char *v, int lo, int hi, int *out)
{
    if (!v) { fprintf(stderr, "kw: %s wants a number\n", name); return 0; }
    errno = 0;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (errno || end == v || *end || n < lo || n > hi) {
        fprintf(stderr, "kw: %s wants %d..%d, not \"%s\"\n", name, lo, hi, v);
        return 0;
    }
    *out = (int)n;
    return 1;
}

/* The same for an unsigned field, since --index, --account, a vout and a --since
   all went through strtoul or atol with no end pointer and no range: "abc" was 0,
   "7x" was 7, and vout 4294967297 truncated to 1, so one outpoint answered to
   several spellings and a backend deduplicating on the string it was handed
   would credit one payment once per spelling. */
static int arg_u32(const char *name, const char *v, uint32_t hi, uint32_t *out)
{
    if (!v || !*v) { fprintf(stderr, "kw: %s wants a number\n", name); return 0; }
    for (const char *p = v; *p; p++)
        if (*p < '0' || *p > '9') {
            fprintf(stderr, "kw: %s wants digits, not \"%s\"\n", name, v);
            return 0;
        }
    errno = 0;
    char *end = NULL;
    unsigned long long n = strtoull(v, &end, 10);
    if (errno || end == v || *end || n > (unsigned long long)hi) {
        fprintf(stderr, "kw: %s wants 0..%u, not \"%s\"\n", name, hi, v);
        return 0;
    }
    *out = (uint32_t)n;
    return 1;
}

/* Split (s) on colons into exactly (want) non-empty fields. strtok folds empty
   fields and stops at the count asked for, so "T::1:5:0" and "T:1:5:0:extra"
   both read as four good ones and signed. */
static int split_fields(char *s, char **f, int want)
{
    int n = 0;
    char *p = s;
    for (;;) {
        char *colon = strchr(p, ':');
        if (n == want) return 0;                 /* more fields than asked for */
        if (colon) *colon = '\0';
        if (!*p) return 0;                       /* an empty field is not a field */
        f[n++] = p;
        if (!colon) break;
        p = colon + 1;
    }
    return n == want;
}

/* One spelling per outpoint: exactly one colon, a 64-character lowercase txid,
   and a vout with no leading zero. strtok folded "txid::0" to vout 0, ignored
   everything after a second colon in "txid:0:junk", and read "00" as 0, so a
   backend keying on the string it sent could credit one payment several times.
   Returns 1 with (txint) in internal order. */
static int parse_outpoint(const char *s, const char *name, uint8_t txint[32], uint32_t *vout)
{
    const char *colon = s ? strchr(s, ':') : NULL;
    if (!colon || colon - s != 64 || strchr(colon + 1, ':')) {
        fprintf(stderr, "kw: %s wants TXID:VOUT, one colon and a 64-character txid\n", name);
        return 0;
    }
    for (const char *p = s; p < colon; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) {
            fprintf(stderr, "kw: %s wants a lowercase hex txid\n", name);
            return 0;
        }
    const char *v = colon + 1;
    if (v[0] == '0' && v[1]) {
        fprintf(stderr, "kw: %s vout wants no leading zeros, not \"%s\"\n", name, v);
        return 0;
    }
    uint8_t disp[32];
    if (!kw_hex_decode(s, 64, disp, 32)) { fprintf(stderr, "kw: bad txid\n"); return 0; }
    for (int i = 0; i < 32; i++) txint[i] = disp[31 - i];
    char vn[64];
    snprintf(vn, sizeof vn, "%s vout", name);
    return arg_u32(vn, v, UINT32_MAX, vout);
}

static void chomp(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n-1] == '\n' || s[n-1] == '\r')) s[--n] = '\0';
}

/* Read a secret line from @FILE, stdin ("-"), or a no-echo prompt. A bare value
   is refused: it would sit in argv. Caller frees with pc-style secret wipe. */
/* The longest legitimate secret: a 59-word SLIP-39 share is 530 bytes, which is
   longer than a 24-word BIP39 mnemonic's 188, and a passphrase has no standard
   bound, so this is generous and anything past it is refused rather than grown
   into. */
#define KW_SECRET_MAX 576

/* Wipes the whole allocation rather than up to the NUL: chomp moves the NUL back
   over the newline, and a shorter second read would leave the tail of a longer
   first one behind. read_secret allocates exactly KW_SECRET_MAX. */
static void secret_free(char *s)
{
    if (!s) return;
    kw_secure_forget(s, KW_SECRET_MAX);
    free(s);
}

/* Read one line into (buf), which the caller owns and locks. Returns its length
   or -1. No getline: it starts at 120 bytes and reallocs to grow, and realloc
   copies the contents to a new block and frees the old one untouched, so a
   24-word mnemonic left most of itself in a freed 120-byte block that nothing
   could then wipe. That is the normal path for kw restore, not an edge case.

   A descriptor rather than a FILE * for the same reason one layer down. stdio
   mallocs a BUFSIZ block on first use and never wipes it, so every byte of the
   secret would sit in a 4096-byte buffer that fclose frees untouched, or that
   lives in the process past every kw_secure_forget when the source is stdin.
   One byte per read also stops at the newline, leaving the rest of the stream
   for whoever reads next. At most KW_SECRET_MAX syscalls. */
static ssize_t read_line_fd(int fd, char *buf, size_t cap)
{
    size_t n = 0;
    for (;;) {
        char ch;
        ssize_t r = read(fd, &ch, 1);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        /* eof ends the line like a newline does, so the NUL below is written */
        if (r == 0) { if (!n) return -1; break; }
        if (ch == '\n') break;
        if (n + 1 >= cap) return -2;             /* longer than any real secret */
        buf[n++] = ch;
    }
    buf[n] = '\0';
    return (ssize_t)n;
}

/* Restore the terminal if the user interrupts the no-echo prompt. Without this a
   ctrl-C leaves their shell with ECHO off and nothing on screen to explain it. */
static struct termios kw_tty_saved;
static volatile sig_atomic_t kw_tty_off = 0;

static void kw_tty_restore(int sig)
{
    if (kw_tty_off) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &kw_tty_saved); kw_tty_off = 0; }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Read a line from stdin with the terminal's echo off while it is typed, and
   restore it afterwards however the read ends. A pipe is not a terminal, so this
   is a plain read there and the handling costs nothing.

   Shared because the "-" spelling did not have it. It is documented for piping,
   which is why it was written as a bare read, but a person who types it and then
   types a mnemonic leaves the mnemonic in scrollback and in the terminal's
   history, and the prompt path three lines away had guarded against exactly
   that. */
static ssize_t read_line_quiet(char *line, size_t cap, const char *prompt)
{
    struct termios quiet;
    int tty = isatty(STDIN_FILENO);
    ssize_t n;

    if (prompt) fprintf(stderr, "%s", prompt);
    if (tty) {
        /* a failed tcgetattr would otherwise hand tcsetattr an uninitialised
           struct and leave the terminal in whatever the stack held */
        if (tcgetattr(STDIN_FILENO, &kw_tty_saved) != 0) tty = 0;
    }
    if (tty) {
        quiet = kw_tty_saved;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        kw_tty_off = 1;
        signal(SIGINT, kw_tty_restore);
        signal(SIGTERM, kw_tty_restore);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    n = read_line_fd(STDIN_FILENO, line, cap);
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &kw_tty_saved);
        kw_tty_off = 0;
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        fprintf(stderr, "\n");
    }
    return n;
}

/* (sealing) is 1 where an empty passphrase would be written into a new keystore
   and 0 where one is being opened. Refusing an empty line on open locks out every
   keystore 0.2.5 sealed with one, which is a wallet its owner can no longer
   spend from. */
static char *read_secret_mode(const char *arg, const char *prompt, int sealing)
{
    char *line = (char *)malloc(KW_SECRET_MAX);
    if (!line) return NULL;
    kw_secure_keep(line, KW_SECRET_MAX);
    ssize_t n;

    if (arg && arg[0] == '@') {
        int fd = open(arg + 1, O_RDONLY);
        if (fd < 0) { secret_free(line); return NULL; }
        n = read_line_fd(fd, line, KW_SECRET_MAX);
        close(fd);
    } else if (arg && !strcmp(arg, "-")) {
        n = read_line_quiet(line, KW_SECRET_MAX, NULL);
    } else if (arg) {
        fprintf(stderr, "kw: pass this via @FILE or - , not on the command line\n");
        secret_free(line);
        return NULL;
    } else {
        n = read_line_quiet(line, KW_SECRET_MAX, prompt);
    }
    if (n == -2) fprintf(stderr, "kw: that is longer than %d bytes, which no mnemonic "
                                 "or passphrase needs\n", KW_SECRET_MAX - 1);
    if (n < 0) { secret_free(line); return NULL; }
    chomp(line);
    /* An empty line is not a passphrase to seal with. argon2 over zero bytes
       seals a keystore that opens with nothing, against the claim that a stolen
       one yields nothing without its passphrase. Opening is the other way round:
       0.2.5 sealed such keystores, and refusing the empty line there locks their
       owners out of their own coins. */
    if (sealing && !line[0]) {
        fprintf(stderr, "kw: that was empty; a passphrase of nothing seals a keystore "
                        "that opens with nothing\n");
        secret_free(line);
        return NULL;
    }
    return line;
}

static char *read_secret(const char *arg, const char *prompt)
{
    return read_secret_mode(arg, prompt, 0);
}


static const kw_chainparams *chain_for(int net) /* 0 main, 1 test, 2 regtest */
{
    if (net == 1) return &KW_DOGE_TESTNET;
    if (net == 2) return &KW_DOGE_REGTEST;
    return &KW_DOGE_MAINNET;
}

/* Derive the seed's first-account key at (change,index) into an address. */
static int derive_address(const kw_chainparams *cp, const uint8_t seed[64],
                          uint32_t account, uint32_t change, uint32_t index,
                          char *addr, size_t addrcap)
{
    return kw_bip44_address(cp, seed, 64, account, change, index, addr, addrcap);
}

/* change below this is folded into the fee rather than made into an output */

/* decimal DOGE (up to 8 places) to koinu, without floating point */

#define est_fee(nin, nout, rate) kw_est_fee((nin), (nout), (rate))

/* Raise (rate) to the floor a peer advertises, up to KW_MAX_PEER_FEE_PER_KB. The
   peer picks this number and every byte of the spend pays it, so it is bounded and
   said out loud: an unclamped one multiplies the fee by whatever the peer likes,
   and silence makes it look like the rate the operator chose. */
static uint64_t peer_rate(uint64_t rate, int64_t advertised)
{
    if (advertised <= (int64_t)rate) return rate;
    uint64_t want = (uint64_t)advertised;
    if (want > KW_MAX_PEER_FEE_PER_KB) {
        fprintf(stderr, "kw: peer wants %llu koinu/kB, above the %llu koinu/kB ceiling; "
                        "using %llu\n",
                (unsigned long long)want, (unsigned long long)KW_MAX_PEER_FEE_PER_KB,
                (unsigned long long)rate);
        return rate;
    }
    fprintf(stderr, "kw: using %llu koinu/kB, the fee floor this peer advertises\n",
            (unsigned long long)want);
    return want;
}

/* The ceiling is wallet/fee.c, shared with kwui so both refuse the same spends.
   Only the message is local. Returns 1 if the fee is allowed. */
static int fee_ok(uint64_t fee, size_t nbytes, const char *maxfee_arg)
{
    uint64_t cap;
    if (maxfee_arg) {
        if (!kw_parse_doge(maxfee_arg, &cap)) { fprintf(stderr, "kw: bad --maxfee\n"); return 0; }
    } else {
        cap = kw_fee_cap(nbytes);
    }
    if (fee > cap) {
        /* in DOGE as well as koinu: an absurd fee is only obvious in the unit
           the amount was typed in */
        fprintf(stderr, "kw: fee %llu koinu (%llu.%08llu DOGE) is too high for a "
                        "transaction of about %zu bytes, limit %llu koinu "
                        "(%llu.%08llu DOGE)%s\n",
                (unsigned long long)fee,
                (unsigned long long)(fee / 100000000ULL), (unsigned long long)(fee % 100000000ULL),
                nbytes, (unsigned long long)cap,
                (unsigned long long)(cap / 100000000ULL), (unsigned long long)(cap % 100000000ULL),
                maxfee_arg ? "" : "; pass --maxfee to raise the limit");
        return 0;
    }
    return 1;
}

/* an address to its scriptPubKey, p2pkh or p2sh, for this network */
static int addr_to_spk(const kw_chainparams *cp, const char *addr, uint8_t *out, size_t *len)
{
    uint8_t pay[64]; size_t n = 0;
    if (!kw_base58check_decode(addr, pay, sizeof pay, &n) || n != 21) return 0;
    if (pay[0] == cp->p2pkh) {
        out[0]=0x76; out[1]=0xa9; out[2]=0x14; memcpy(out+3, pay+1, 20); out[23]=0x88; out[24]=0xac;
        *len = 25; return 1;
    }
    if (pay[0] == cp->p2sh) {
        out[0]=0xa9; out[1]=0x14; memcpy(out+2, pay+1, 20); out[22]=0x87;
        *len = 23; return 1;
    }
    return 0;
}

static int write_new_keystore(const char *path, const uint8_t *blob, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);   /* refuse to clobber */
    if (fd < 0) { fprintf(stderr, "kw: cannot create %s (exists?)\n", path); return 0; }
    int ok = 1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, blob + off, n - off);
        if (w <= 0) { ok = 0; break; }
        off += (size_t)w;
    }
    /* This is the one file whose loss cannot be recovered from anything else in
       the tree: the seed lives here and the mnemonic was printed once to a
       terminal. A crash between write and writeback leaves a short file, which
       fails the exact-length check on open, and O_EXCL then refuses to let the
       user simply run kw new again at the same path. So the bytes are flushed,
       and the directory entry after them, before this reports success. */
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    if (ok) {
        char dir[4200];
        snprintf(dir, sizeof dir, "%s", path);
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0'; else snprintf(dir, sizeof dir, ".");
        int dfd = open(dir, O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) { if (fsync(dfd) != 0) ok = 0; close(dfd); }
    }
    if (!ok) fprintf(stderr, "kw: %s was not written durably; delete it and retry\n", path);
    return ok;
}

static int read_keystore(const char *path, uint8_t *blob, size_t cap, size_t *n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "kw: cannot open %s\n", path); return 0; }
    size_t off = 0;
    for (;;) {
        ssize_t r = read(fd, blob + off, cap - off);
        if (r < 0) { close(fd); return 0; }
        if (r == 0) break;
        off += (size_t)r;
        if (off == cap) { close(fd); fprintf(stderr, "kw: keystore too large\n"); return 0; }
    }
    close(fd);
    *n = off;
    return 1;
}

/* p2pkh scriptPubKey for a hash160 */
static void h160_to_spk(const uint8_t h160[20], uint8_t spk[25])
{
    spk[0]=0x76; spk[1]=0xa9; spk[2]=0x14; memcpy(spk+3, h160, 20); spk[23]=0x88; spk[24]=0xac;
}

/* BIP39 hashes the NFKD form of a passphrase and koinu hashes the bytes, so a
   passphrase outside ASCII makes a wallet no other implementation can restore.
   kw_bip39_to_seed refuses it, and refuses with the same 0 it returns for a bad
   mnemonic, so the reason is worked out here: "cannot derive a seed from that
   mnemonic" for a passphrase problem sends somebody to check their words. */
/* (recoverable) is for the two commands that act on a wallet which already
   exists. Creating one has no way past this: that is the whole of the fix. */
static int seedpass_ok(const char *pass, int recoverable)
{
    if (!pass) return 1;
    for (const unsigned char *q = (const unsigned char *)pass; *q; q++)
        if (*q >= 0x80) {
            fprintf(stderr, "kw: --seed-passphrase has a byte outside ascii. bip39 hashes "
                            "the nfkd form\n    of a passphrase and this hashes what it is "
                            "given, so such a passphrase\n    makes a wallet no other "
                            "implementation can derive\n");
            if (recoverable)
                fprintf(stderr, "    koinu up to 0.5.2 made such wallets. to reach one, "
                                "pass --seed-passphrase-bytes,\n    which hashes the bytes "
                                "as they were typed, the way that release did\n");
            return 0;
        }
    return 1;
}

/* Open the keystore at (path) with the passphrase and recover the seed, and the
   birthday where one was recorded. (birth) may be NULL. A keystore written
   before birthdays existed holds the seed alone and comes back with height 0,
   which is why this reads through kw_seedfile_unpack rather than insisting on
   64 bytes as every caller used to. */
static int open_seed_birth(const char *path, const char *pass_arg, uint8_t seed[64],
                           kw_birthday *birth)
{
    uint8_t blob[8192]; size_t n = 0;
    if (!read_keystore(path, blob, sizeof blob, &n)) return 0;
    char *pass = read_secret(pass_arg, "passphrase: ");
    if (!pass) { fprintf(stderr, "kw: no passphrase\n"); return 0; }
    uint8_t packed[KW_SEEDFILE_MAX]; size_t slen = 0;
    kw_secure_keep(packed, sizeof packed);
    int ok = kw_keystore_open(blob, n, pass, packed, sizeof packed, &slen);
    secret_free(pass);
    kw_secure_zero(blob, sizeof blob);
    if (ok) ok = kw_seedfile_unpack(packed, slen, seed, birth);
    kw_secure_forget(packed, sizeof packed);
    if (!ok) { fprintf(stderr, "kw: wrong passphrase or corrupt keystore\n"); return 0; }
    return 1;
}

static int open_seed(const char *path, const char *pass_arg, uint8_t seed[64])
{
    return open_seed_birth(path, pass_arg, seed, NULL);
}

/* every --node given, so the parallel fill can spread over several */
/* How many peers a header sync asks. Three is enough for one to be wrong and the
   other two to disagree with it, and each one costs a connection and a tail. */
#define KW_SCAN_HEADER_PEERS 3

static const char *g_nodes[8];
static int g_nnodes = 0;

/* --account, for every command that derives under m/44'/coin'/account'. */
static uint32_t g_account = 0;
static char g_seed_ips[8][KW_SEED_ADDRLEN];

/* Without any --node, resolve the chain's DNS seeds into g_nodes so the
   parallel fill has peers, and return one of them for the rest of the command
   to use as its single node. Over Tor the seed hostnames go to the proxy
   unresolved instead. Returns NULL when nothing resolved. */
static const char *seed_nodes(const kw_chainparams *cp, int tor)
{
    if (tor) {
        for (size_t i = 0; i < cp->nseeds && g_nnodes < 8; i++)
            g_nodes[g_nnodes++] = cp->dns_seeds[i];
    } else {
        size_t n = kw_seed_resolve(cp, g_seed_ips, 8);
        for (size_t i = 0; i < n; i++) g_nodes[g_nnodes++] = g_seed_ips[i];
    }
    if (g_nnodes && want_trace)
        fprintf(stderr, "[seed] %d peers from dns seeds\n", g_nnodes);
    return g_nnodes ? g_nodes[0] : NULL;
}

/* With --peers > 1 and no cache yet, fill the checkpointed range in parallel
   before the command connects its single peer. Returns the node with the best
   observed rate so the rest of the command uses it rather than a blind pick
   (the first seed-resolved host can be dead), or (node) untouched when the
   fill did not run or failed; a failure falls back cleanly to the sequential
   path. */
static const char *headers_parallel_fill(const kw_chainparams *cp, const char *node, int port,
                                         int tor, int peers, const char *path, int validate_pow)
{
    if (peers < 2 || !path) return node;
    /* The fill writes the checkpointed range straight to the cache without the
       merged-mining blobs, so it cannot check work. The guard lived in cmd_scan
       only, and height, outpoint and cfcheckpoints ran the fill under
       --validate-pow and checked nothing. */
    if (validate_pow) {
        fprintf(stderr, "kw: --validate-pow checks every header as it arrives, which the "
                        "parallel fill cannot; using one peer\n");
        return node;
    }
    const char *one[1] = { node };
    const char *const *hosts = g_nnodes ? g_nodes : one;
    size_t nhosts = g_nnodes ? (size_t)g_nnodes : 1;
    const char *best = NULL;
    long r = kw_psync_headers(cp, hosts, nhosts, port, tor, peers, path, &best);
    if (r < 0) fprintf(stderr, "kw: parallel header sync failed, syncing sequentially\n");
    return (r > 0 && best) ? best : node;
}

/* Connect and shake hands with one host. Returns 1, or 0 with nothing left open. */
static int peer_open(kw_peer *p, const kw_chainparams *cp, const char *host, int port, int tor)
{
    int ok = tor ? kw_peer_connect_socks5(p, cp, host, port, 15, "127.0.0.1", 9050)
                 : kw_peer_connect(p, cp, host, port, 15);
    if (!ok) return 0;
    if (!kw_peer_handshake(p, 0)) { kw_peer_close(p); return 0; }
    return 1;
}

/* Every header sync in this file goes through here. A command that synced headers
   its own way would be a command whose guarantees differ from the ones the threat
   model describes, which is how kw outpoint came to check no work at all while kw
   scan checked all of it.

   Two things happen: the work of everything above the newest anchor is checked,
   and where more than one peer is reachable their chains are weighed and the
   heaviest kept. (p) is the caller's peer and stays open; the extra connections
   are opened and closed here. Returns what kw_sync_headers_best returned. */
static long headers_sync(kw_headerstore *s, const kw_chainparams *cp, kw_peer *p,
                         const char *node, int port, int tor, int validate_pow,
                         const char *headers_path, int quiet)
{
    uint32_t pow_from = 1;
    if (!validate_pow && cp->ncheckpoints)
        pow_from = cp->checkpoints[cp->ncheckpoints - 1].height + 1;

    kw_peer extra[KW_SCAN_HEADER_PEERS - 1];
    kw_peer *hp[KW_SCAN_HEADER_PEERS];
    int nhp = 0, nextra = 0;
    hp[nhp++] = p;
    for (int i = 0; i < g_nnodes && nhp < KW_SCAN_HEADER_PEERS; i++) {
        if (g_nodes[i] == node || (node && !strcmp(g_nodes[i], node))) continue;
        if (peer_open(&extra[nextra], cp, g_nodes[i], port, tor)) { hp[nhp++] = &extra[nextra]; nextra++; }
    }

    size_t was = s->count;
    kw_chainsel_result cr;
    long nh = kw_sync_headers_best(hp, nhp, s, cp, pow_from, &cr);
    for (int i = 0; i < nextra; i++) kw_peer_close(&extra[i]);

    if (cr.bad_height)
        fprintf(stderr, "kw: header %u does not prove its work; that peer\'s chain was "
                        "not used\n", cr.bad_height);
    if (nh < 0) return -1;

    /* Quiet means stdout, which a caller parses. What was checked still goes to
       stderr: an operator running this has no other way to see that it happened. */
    if (quiet) {
        fprintf(stderr, "kw: checked the work of %llu header(s) from height %u, %d peer(s) asked\n",
                (unsigned long long)cr.pow_checked, cr.pow_from, cr.npeers);
    } else {
        printf("checked the work of %llu header(s) from height %u on %d thread(s)\n",
               (unsigned long long)cr.pow_checked, cr.pow_from, cr.threads);
        if (nhp < 2)
            printf("one peer, so nothing compared its chain against another\'s by work; "
                   "pass --node twice for that\n");
        else if (cr.winner < 0)
            printf("asked %d peers, %d served a chain that verified, and none beat the one "
                   "already held\n", cr.npeers, cr.ncandidates);
        else
            printf("asked %d peers, %d served a chain that verified, kept the heaviest\n",
                   cr.npeers, cr.ncandidates);
        if (cr.winner >= 0 && cr.fork_height < was)
            printf("reorganised: dropped %zu header(s) above %u for a chain with more work\n",
                   was - cr.fork_height, cr.fork_height);
    }
    if (headers_path && (nh > 0 || cr.fork_height < was)) kw_headerstore_save(s, headers_path);
    return nh;
}

/* Init a header store, loading a cache from (path) if given so a sync resumes
   from the stored tip. A corrupt cache is ignored, not fatal. */
/* A cache is a chain some peer served an earlier run, so it gets the same anchors the
   live sync applies. Without this the sync only checks heights it downloads itself,
   and a cache is by definition the heights it will not. */
static void headers_load(kw_headerstore *s, const kw_chainparams *cp, const char *path,
                         int validate_pow)
{
    kw_headerstore_init(s);
    /* A cached chain cannot be re-checked: the cache keeps the 80-byte headers and
       not the merged-mining blobs, and above the merge-mining start the work lives
       in the parent block a blob carries. So --validate-pow has to download the
       chain it is going to check, which is what the documented cost of hashing the
       whole chain means. Without this a second run hashed only what was new while
       the help text said no anchor was trusted. */
    if (validate_pow && path) {
        fprintf(stderr, "kw: --validate-pow cannot re-check a cached chain, since the "
                        "cache holds no merged-mining proofs; syncing it again\n");
        return;
    }
    if (path && !kw_headerstore_load(s, path)) {
        fprintf(stderr, "kw: header cache %s is corrupt, ignoring\n", path);
        kw_headerstore_free(s);
        kw_headerstore_init(s);
        return;
    }
    uint32_t bad = 0;
    if (s->count && !kw_sync_anchors_ok(s, cp, &bad)) {
        /* Either an anchor this release pins, or a record above the newest one
           that does not hash to its own header. Naming only the first was wrong
           wherever the chain ships no anchors, which is testnet and regtest. */
        fprintf(stderr, "kw: header cache %s does not check out at height %u: it is not "
                        "the block this release pins there, or not the block its own "
                        "record says it is. Ignoring it\n", path, bad);
        kw_headerstore_free(s);
        kw_headerstore_init(s);
    }
}

/* Loaded and checked before the dial: hashing a mainnet cache is seconds, and
   a node dropped a connection left idle that long about one time in ten. */
static kw_headerstore g_pre;
static int g_pre_have;

static void headers_preload(const kw_chainparams *cp, const char *path, int validate_pow)
{
    headers_load(&g_pre, cp, path, validate_pow);
    g_pre_have = 1;
}

static void headers_open(kw_headerstore *s, const kw_chainparams *cp, const char *path,
                         int validate_pow)
{
    if (g_pre_have) { *s = g_pre; g_pre_have = 0; return; }
    headers_load(s, cp, path, validate_pow);
}

/* seal a seed under a passphrase and write it, then print the first address */
static int seal_with_pass(const kw_chainparams *cp, const char *path,
                          char *pass, const uint8_t seed[64],
                          const kw_birthday *birth)
{
    uint8_t blob[8192];
    uint8_t packed[KW_SEEDFILE_MAX];
    kw_secure_keep(packed, sizeof packed);
    size_t pn = kw_seedfile_pack(seed, birth, packed, sizeof packed);
    size_t n = pn ? kw_keystore_seal(packed, pn, pass, &KW_KEYSTORE_DEFAULT, blob, sizeof blob) : 0;
    kw_secure_forget(packed, sizeof packed);
    secret_free(pass);
    if (!n) { fprintf(stderr, "kw: seal failed\n"); return 1; }
    if (!write_new_keystore(path, blob, n)) { kw_secure_zero(blob, sizeof blob); return 1; }
    kw_secure_zero(blob, sizeof blob);

    char addr[128];
    if (derive_address(cp, seed, 0, 0, 0, addr, sizeof addr))
        printf("first address  %s\n", addr);
    printf("keystore       %s\n", path);
    return 0;
}

static int seal_and_report(const kw_chainparams *cp, const char *path,
                           const char *pass_arg, const uint8_t seed[64],
                           const kw_birthday *birth)
{
    char *pass = read_secret_mode(pass_arg, "new passphrase: ", 1);
    if (!pass) { fprintf(stderr, "kw: no passphrase\n"); return 1; }
    return seal_with_pass(cp, path, pass, seed, birth);
}

/* The nth word of a space-separated mnemonic into (out). Returns 0 if there is
   no such word. */
static int nth_word(const char *mnem, int n, char *out, size_t cap)
{
    const char *p = mnem;
    for (int i = 0; i < n; i++) {
        p = strchr(p, ' ');
        if (!p) return 0;
        p++;
    }
    const char *end = strchr(p, ' ');
    size_t len = end ? (size_t)(end - p) : strlen(p);
    if (!len || len >= cap) return 0;
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

/* Ask for a few of the words back before the keystore exists.
 *
 * A backup nobody checked is where coins go, and the cheapest moment to check
 * one is while it is still on the screen. Four positions out of 24, three out of
 * 12: enough that a phrase written down wrong is caught, few enough to be worth
 * doing. Three attempts, then nothing is sealed, because a wallet whose only
 * backup was never confirmed is worse than no wallet.
 *
 * Skipped when stdin is not a terminal, which is every script, and said out loud
 * rather than silently: kw backup verify is the same check later. */
static int confirm_words(const char *mnem, int words)
{
    if (!isatty(STDIN_FILENO)) {
        fprintf(stderr, "kw: stdin is not a terminal, so the words were not confirmed. "
                        "Run\n    kw backup verify --mnemonic @FILE\n    against what you "
                        "wrote down, before this wallet holds anything\n");
        return 1;
    }

    int ask = words >= 24 ? 4 : 3;
    int pos[8];
    for (int i = 0; i < ask; i++) {
        for (;;) {
            uint8_t r;
            if (!kw_random_bytes(&r, 1)) return 0;
            int p2 = (int)(r % (unsigned)words);
            int dup = 0;
            for (int k = 0; k < i; k++) if (pos[k] == p2) dup = 1;
            if (!dup) { pos[i] = p2; break; }
        }
    }

    fprintf(stderr, "\nconfirm the backup: %d of the %d words, by position\n", ask, words);
    for (int attempt = 0; attempt < 3; attempt++) {
        int all = 1;
        for (int i = 0; i < ask && all; i++) {
            char want[32];
            if (!nth_word(mnem, pos[i], want, sizeof want)) return 0;
            char prompt[64];
            snprintf(prompt, sizeof prompt, "word %d: ", pos[i] + 1);
            char *got = read_secret(NULL, prompt);
            if (!got) return 0;
            if (strcmp(got, want) != 0) all = 0;
            secret_free(got);
        }
        if (all) { fprintf(stderr, "confirmed\n"); return 1; }
        if (attempt < 2) fprintf(stderr, "that does not match; try again\n");
    }
    fprintf(stderr, "kw: the words were not confirmed, so no keystore was written. "
                    "Nothing is lost:\n    run kw new again when you have somewhere to "
                    "write them down\n");
    return 0;
}

/* (seedpass_arg) is the BIP39 passphrase, which is a different secret from the
   one that seals the keystore: it goes into the seed itself, so the words alone
   no longer restore the wallet. A wrong one is indistinguishable from a
   different wallet, which is both the point and the hazard. */
static int cmd_new(const kw_chainparams *cp, const char *path, const char *pass_arg,
                   const kw_birthday *birth,
                   const char *seedpass_arg, int words)
{
    if (!path) { usage(); return 2; }
    /* BIP39 is 12, 15, 18, 21 or 24 words over 16, 20, 24, 28 or 32 bytes, which
       is entlen = words * 4 / 3, and kw_bip39_from_entropy takes all five. This
       read "24 or else 16", so --words 18 asked for 192 bits of entropy and was
       given 128 without a word said. Asking for more and silently getting less
       is the one direction this must not fail in. */
    size_t entlen = (size_t)words * 4 / 3;
    if (words != 12 && words != 15 && words != 18 && words != 21 && words != 24) {
        fprintf(stderr, "kw: --words takes 12, 15, 18, 21 or 24, which are the lengths "
                        "BIP39 defines\n");
        return 2;
    }

    char mnem[KW_BIP39_MNEMONIC_MAX];
    if (!kw_bip39_generate(entlen, mnem, sizeof mnem)) { fprintf(stderr, "kw: generate failed\n"); return 1; }

    uint8_t seed[64];
    char *seedpass = NULL;
    if (seedpass_arg) {
        seedpass = read_secret(seedpass_arg, "seed passphrase (the 25th word): ");
        if (!seedpass) { kw_secure_zero(mnem, sizeof mnem); return 1; }
    }

    kw_secure_keep(seed, sizeof seed);
    /* Checked: on a failure the buffer is whatever was on the stack, and sealing
       that under a mnemonic gives a keystore the mnemonic does not restore. */
    if (!seedpass_ok(seedpass, 0)) { kw_secure_zero(mnem, sizeof mnem); return 1; }
    if (!kw_bip39_to_seed(mnem, seedpass ? seedpass : "", seed)) {
        kw_secure_forget(seed, sizeof seed);
        if (seedpass) secret_free(seedpass);
        kw_secure_zero(mnem, sizeof mnem);
        fprintf(stderr, "kw: cannot derive a seed from that mnemonic\n");
        return 1;
    }
    if (seedpass) {
        secret_free(seedpass);
        fprintf(stderr, "kw: sealed with a seed passphrase. The words alone will not "
                        "restore this wallet,\n    and a wrong passphrase restores a "
                        "different one rather than failing\n");
    }

    /* The passphrase first. Printing the mnemonic before asking meant a refused
       passphrase left it on the screen with no keystore to go with it, which is
       a secret shown for nothing. */
    char *pass = read_secret_mode(pass_arg, "new passphrase: ", 1);
    if (!pass) {
        kw_secure_zero(mnem, sizeof mnem);
        kw_secure_forget(seed, sizeof seed);
        fprintf(stderr, "kw: no passphrase\n");
        return 1;
    }

    /* Written straight to the descriptor: printf copies it into stdio's buffer,
       which nothing wipes and which stays live through the argon2 seal below.
       Checked, because the mnemonic is the only backup: against /dev/full every
       write failed and kw still sealed a keystore and exited 0, so the wallet
       existed and its only backup had been written nowhere. */
    const char *lead = "mnemonic (write this down, it is your only backup):\n  ";
    char mnem_copy[KW_BIP39_MNEMONIC_MAX];
    kw_secure_keep(mnem_copy, sizeof mnem_copy);
    snprintf(mnem_copy, sizeof mnem_copy, "%s", mnem);

    int shown = kw_write_secret(STDOUT_FILENO, lead, strlen(lead)) &&
                kw_write_secret(STDOUT_FILENO, mnem, strlen(mnem)) &&
                kw_write_secret(STDOUT_FILENO, "\n\n", 2);
    kw_secure_zero(mnem, sizeof mnem);
    if (!shown) {
        kw_secure_zero(mnem_copy, sizeof mnem_copy);
        secret_free(pass);
        kw_secure_forget(seed, sizeof seed);
        fprintf(stderr, "kw: could not write the mnemonic, so no keystore was made: "
                        "it is the only backup\n");
        return 1;
    }

    if (!confirm_words(mnem_copy, words)) {
        kw_secure_zero(mnem_copy, sizeof mnem_copy);
        secret_free(pass);
        kw_secure_forget(seed, sizeof seed);
        return 1;
    }
    kw_secure_zero(mnem_copy, sizeof mnem_copy);

    int rc = seal_with_pass(cp, path, pass, seed, birth);
    kw_secure_forget(seed, sizeof seed);
    return rc;
}

static int cmd_restore(const kw_chainparams *cp, const char *path,
                       const kw_birthday *birth,
                       const char *pass_arg, const char *seedpass_arg,
                       const char *mnem_arg, int raw_seedpass)
{
    if (!path) { usage(); return 2; }
    char *mnem = read_secret(mnem_arg, "mnemonic: ");
    if (!mnem) { fprintf(stderr, "kw: no mnemonic\n"); return 1; }
    if (!kw_bip39_check(mnem)) { secret_free(mnem); fprintf(stderr, "kw: invalid mnemonic\n"); return 1; }

    uint8_t seed[64];
    char *seedpass = NULL;
    if (seedpass_arg) {
        seedpass = read_secret(seedpass_arg, "seed passphrase (the 25th word): ");
        if (!seedpass) { secret_free(mnem); return 1; }
    }

    kw_secure_keep(seed, sizeof seed);
    /* Checked: on a failure the buffer is whatever was on the stack, and sealing
       that under a mnemonic gives a keystore the mnemonic does not restore. */
    if (!raw_seedpass && !seedpass_ok(seedpass, 1)) {
        secret_free(mnem); secret_free(seedpass);
        kw_secure_forget(seed, sizeof seed);
        return 1;
    }
    if (!(raw_seedpass ? kw_bip39_to_seed_raw(mnem, seedpass ? seedpass : "", seed)
                       : kw_bip39_to_seed(mnem, seedpass ? seedpass : "", seed))) {
        kw_secure_forget(seed, sizeof seed);
        if (seedpass) secret_free(seedpass);
        secret_free(mnem);
        fprintf(stderr, "kw: cannot derive a seed from that mnemonic\n");
        return 1;
    }
    if (seedpass) {
        secret_free(seedpass);
        fprintf(stderr, "kw: restored with a seed passphrase. A wrong one restores a "
                        "different wallet\n    rather than failing, so check the first "
                        "address below against one you know\n");
    }
    secret_free(mnem);

    int rc = seal_and_report(cp, path, pass_arg, seed, birth);
    kw_secure_forget(seed, sizeof seed);
    return rc;
}

/* (spk) prints the scriptPubKey instead of the address, which is the form
   `outpoint --watch` takes and the form a utxo set records. */
static int cmd_address(const kw_chainparams *cp, const char *path, const char *pass_arg,
                       uint32_t account, uint32_t change, uint32_t index, int spk)
{
    if (!path) { usage(); return 2; }
    uint8_t blob[8192]; size_t n = 0;
    if (!read_keystore(path, blob, sizeof blob, &n)) return 1;

    char *pass = read_secret(pass_arg, "passphrase: ");
    if (!pass) { fprintf(stderr, "kw: no passphrase\n"); return 1; }

    uint8_t seed[64]; size_t slen = 0;
    uint8_t packed[KW_SEEDFILE_MAX];

    kw_secure_keep(seed, sizeof seed);
    kw_secure_keep(packed, sizeof packed);
    int opened = kw_keystore_open(blob, n, pass, packed, sizeof packed, &slen);
    if (opened) opened = kw_seedfile_unpack(packed, slen, seed, NULL);
    kw_secure_forget(packed, sizeof packed);
    secret_free(pass);
    kw_secure_zero(blob, sizeof blob);
    if (!opened) { fprintf(stderr, "kw: wrong passphrase or corrupt keystore\n"); return 1; }

    char addr[128];
    int ok = derive_address(cp, seed, account, change, index, addr, sizeof addr);
    kw_secure_forget(seed, sizeof seed);
    if (!ok) { fprintf(stderr, "kw: derivation failed\n"); return 1; }
    if (spk) {
        uint8_t s[25]; size_t sl = 0;
        char hex[64];
        if (!addr_to_spk(cp, addr, s, &sl)) { fprintf(stderr, "kw: cannot script it\n"); return 1; }
        kw_hex_encode(s, sl, hex, sizeof hex);
        printf("%s\n", hex);
        return 0;
    }
    printf("%s\n", addr);
    return 0;
}

/* Everything a scan needs from the master key: the script to watch, the hash160 to
   match a found output against, and the address to name it in the journal. Derived
   in one pass so the key can be gone before the process opens a socket, which is what
   the README and the threat model claim and what the code did not do: the master xprv
   used to live in the same process as an open peer connection for the whole scan. */
typedef struct {
    uint8_t spk[25];
    uint8_t h160[20];
    char    addr[64];
    int     ok;
} kw_scan_addr;

/* Derived up front, so the count has to be decided before the chain says how many
   addresses are in use. Four times the gap covers any wallet whose used addresses are
   inside its own gap limit, which is what a gap limit means; a wallet past that is
   told to raise it rather than quietly under-watched. */
static int scan_watch_cap(int gap)
{
    long cap = (long)gap * 4;
    if (cap < 256) cap = 256;
    if (cap > 20000) cap = 20000;
    return (int)cap;
}

/* The same addresses from an account public key, which is what a machine that
   holds no keys can have: the account level is m/44'/coin'/account', so the two
   steps below it, change and index, are both unhardened and a public parent can
   walk them. */
static kw_scan_addr *derive_watch_pub(const kw_chainparams *cp, const kw_bip32_key *acct,
                                      int per_chain)
{
    kw_scan_addr *t = (kw_scan_addr *)calloc((size_t)per_chain * 2, sizeof *t);
    if (!t) return NULL;
    for (int chg = 0; chg <= 1; chg++) {
        kw_bip32_key chain;
        if (!kw_bip32_ckd_pub(acct, (uint32_t)chg, &chain)) continue;
        for (int i = 0; i < per_chain; i++) {
            kw_scan_addr *e = &t[(size_t)chg * per_chain + i];
            kw_bip32_key k;
            uint8_t pub[33];
            if (kw_bip32_ckd_pub(&chain, (uint32_t)i, &k) && kw_bip32_pubkey(&k, pub)) {
                kw_hash160(pub, 33, e->h160);
                h160_to_spk(e->h160, e->spk);
                kw_address_p2pkh(pub, cp->p2pkh, e->addr, sizeof e->addr);
                e->ok = 1;
            }
        }
    }
    return t;
}

static kw_scan_addr *derive_watch(const kw_chainparams *cp, const kw_bip32_key *master,
                                  int per_chain)
{
    kw_scan_addr *t = (kw_scan_addr *)calloc((size_t)per_chain * 2, sizeof *t);
    if (!t) return NULL;
    for (int chg = 0; chg <= 1; chg++)
        for (int i = 0; i < per_chain; i++) {
            kw_scan_addr *e = &t[(size_t)chg * per_chain + i];
            kw_bip32_key k;
            uint8_t pub[33];
            if (kw_bip44_derive(master, cp->bip44_coin, g_account, (uint32_t)chg, (uint32_t)i, &k) &&
                kw_bip32_pubkey(&k, pub)) {
                kw_hash160(pub, 33, e->h160);
                h160_to_spk(e->h160, e->spk);
                kw_address_p2pkh(pub, cp->p2pkh, e->addr, sizeof e->addr);
                e->ok = 1;
            }
            kw_secure_zero(&k, sizeof k);
        }
    return t;
}

/* Record every tracked output the journal has not seen as a receive. The utxo set
   holds only what is unspent, so this is the last chance to note that an output
   arrived: once it is spent it is gone from the set with nothing left behind.
   Deriving the watched addresses once and matching gives each entry the address of
   ours that was paid. */

/* The journal as a history, written while the scan walks. The utxo set answers
   what is held now; a coin that was received and later spent leaves nothing in
   it, so a wallet restored from its words could say what it holds and not what
   it has done. The scan sees both: an output that pays a watched script, and one
   of ours that an input consumes. Recorded here, with the height of the block
   each is in, it is a history of the range scanned.

   Entries dedup on (txid, vout, direction), so a rescan adds nothing twice, and
   the scan rescans whenever the gap rule widens the window. */
struct history_ctx {
    const char          *jpath;
    const kw_chainparams *cp;
    const kw_scan_addr  *tbl;
    int                  per_chain, watched;
    kw_journal          *j;
    int                  in, out, failed;
};

static void history_addr(const struct history_ctx *h, const uint8_t *spk, size_t spklen,
                         char *out, size_t cap)
{
    snprintf(out, cap, "-");
    for (int chg = 0; chg <= 1; chg++)
        for (int q = 0; q < h->watched && q < h->per_chain; q++) {
            const kw_scan_addr *a = &h->tbl[(size_t)chg * h->per_chain + q];
            if (a->ok && spklen == 25 && memcmp(spk, a->spk, 25) == 0) {
                snprintf(out, cap, "%s", a->addr);
                return;
            }
        }
}

static void history_write(struct history_ctx *h, int dir, const uint8_t txid[32],
                          uint32_t vout, uint64_t value, const uint8_t *spk,
                          size_t spklen, uint32_t height)
{
    if (h->failed || kw_journal_has(h->j, txid, vout, dir)) return;
    kw_journal_entry e;
    memset(&e, 0, sizeof e);
    e.when = (uint64_t)time(NULL);
    e.dir = dir;
    memcpy(e.txid, txid, 32);
    e.vout = vout;
    e.height = height;
    e.amount = value;
    history_addr(h, spk, spklen, e.addr, sizeof e.addr);
    if (!kw_journal_append(h->jpath, &e)) { h->failed = 1; return; }
    kw_journal_add(h->j, &e);    /* so the next block does not write it again */
    if (dir == KW_JOURNAL_IN) h->in++; else h->out++;
}

static void history_received(void *ctx, const uint8_t txid[32], uint32_t vout,
                             uint64_t value, const uint8_t *spk, size_t spklen,
                             uint32_t height, int coinbase)
{
    (void)coinbase;
    history_write((struct history_ctx *)ctx, KW_JOURNAL_IN, txid, vout, value,
                  spk, spklen, height);
}

static void history_spent(void *ctx, const uint8_t txid[32], uint32_t vout,
                          uint64_t value, const uint8_t *spk, size_t spklen,
                          uint32_t height, const uint8_t by[32])
{
    (void)by;
    /* the entry names the output being spent, which is what makes it the pair of
       the receive that created it; the spending transaction is in the block at
       (height) and the amount is what left */
    history_write((struct history_ctx *)ctx, KW_JOURNAL_OUT, txid, vout, value,
                  spk, spklen, height);
}

static void record_receives(const kw_chainparams *cp, const kw_scan_addr *tbl,
                            int per_chain, int watched, const kw_utxoset *us,
                            const char *utxos)
{
    char jpath[4200];
    kw_journal_path(utxos, jpath, sizeof jpath);

    kw_journal *j = kw_journal_new();
    if (!j) return;
    if (!kw_journal_load(j, jpath)) {           /* malformed: add nothing to it */
        fprintf(stderr, "kw: %s is not readable as a journal, leaving it alone\n", jpath);
        kw_journal_free(j);
        return;
    }

    int added = 0;
    for (size_t u = 0; u < kw_utxoset_count(us); u++) {
        const kw_utxo *c = kw_utxoset_at(us, u);
        if (kw_journal_has(j, c->txid, c->vout, KW_JOURNAL_IN)) continue;
        kw_journal_entry e;
        memset(&e, 0, sizeof e);
        e.when = (uint64_t)time(NULL);
        e.dir = KW_JOURNAL_IN;
        memcpy(e.txid, c->txid, 32);
        e.vout = c->vout;
        e.height = c->height;
        e.amount = c->value;
        snprintf(e.addr, sizeof e.addr, "-");
        for (int chg = 0; chg <= 1; chg++)
            for (int q = 0; q < watched && q < per_chain; q++) {
                const kw_scan_addr *a = &tbl[(size_t)chg * per_chain + q];
                if (a->ok && c->spklen == 25 && memcmp(c->spk, a->spk, 25) == 0) {
                    snprintf(e.addr, sizeof e.addr, "%s", a->addr);
                    chg = 2;
                    break;
                }
            }
        if (kw_journal_append(jpath, &e)) added++;
        else { fprintf(stderr, "kw: could not append to %s\n", jpath); break; }
    }
    if (added) printf("recorded %d new receive(s) in %s\n", added, jpath);

    kw_journal_free(j);
}

/* Watch the first (gap) receive and change addresses, sync from (node), and
   write the tracked utxo set to (utxos_path) for a later sign. */
static int cmd_scan(const kw_chainparams *cp, const char *path, const char *pass_arg,
                    const char *xpub_arg,
                    const char *node, int port, int tor, int use_cf, int gap,
                    const char *utxos_path, const char *headers_path, const char *filters_path,
                    int peers, int validate_pow, long since)
{
    /* Where the scan starts. --since wins, then the keystore's birthday, then
       the bottom of the chain, which is what every scan did before. */
    uint32_t scan_from = 1;
    kw_birthday birth = { 0, { 0 } };

    if ((!path && !xpub_arg) || !node) { usage(); return 2; }
    if (path && xpub_arg) {
        fprintf(stderr, "kw: --xpub watches a wallet and --keystore holds one; give one\n");
        return 2;
    }
    if (port <= 0) port = cp->p2p_port;
    char defpath[4096];
    if (!utxos_path) {
        snprintf(defpath, sizeof defpath, "%s.utxos", path ? path : "watch");
        utxos_path = defpath;
    }

    int watch_cap = scan_watch_cap(gap);
    kw_scan_addr *watch = NULL;

    /* The table holds watch_cap entries per chain and the first pass watches
       (gap) of them, so a gap past the cap walks off the end of the allocation
       before a single header is read: receive indices alias the change half and
       change indices leave the region. --gap takes up to 100000 against a cap
       of 20000. The growth path below already refuses to reach past what was
       derived; this is the same refusal for the pass that comes first, and it
       is a refusal rather than a clamp because a clamp under-watches and
       reports a balance with coins missing from it. */
    if (gap > watch_cap) {
        fprintf(stderr, "kw: --gap %d is past the %d addresses this derives per chain; "
                        "use --gap %d or less\n", gap, watch_cap, watch_cap);
        return 1;
    }

    if (xpub_arg) {
        /* Watch-only: no keystore, no passphrase, no secret anywhere in this
           process. The account key walks change and index, which are unhardened,
           so it derives every address this wallet will use and none of its keys. */
        kw_bip32_key acct;
        if (!kw_bip32_parse(xpub_arg, cp->bip32, &acct)) {
            fprintf(stderr, "kw: --xpub is not an extended key for this network\n");
            return 1;
        }
        if (acct.is_private) {
            fprintf(stderr, "kw: that is an extended private key; --xpub wants the public "
                            "one that kw export xpub prints\n");
            kw_secure_zero(&acct, sizeof acct);
            return 1;
        }
        watch = derive_watch_pub(cp, &acct, watch_cap);
        kw_secure_zero(&acct, sizeof acct);
        if (!watch) { fprintf(stderr, "kw: out of memory deriving addresses\n"); return 1; }
    } else {
        uint8_t seed[64];

        kw_secure_keep(seed, sizeof seed);
        /* forgotten on the way out, or the page stays locked for the life of
           the process against a keep that nothing balances */
        if (!open_seed_birth(path, pass_arg, seed, &birth)) { kw_secure_forget(seed, sizeof seed); return 1; }
        kw_bip32_key master;
        kw_secure_keep(&master, sizeof master);
        int have_master = kw_bip32_from_seed(seed, 64, cp->bip32, &master);
        kw_secure_forget(seed, sizeof seed);
        if (!have_master) {
            kw_secure_forget(&master, sizeof master);
            fprintf(stderr, "kw: master derivation failed\n");
            return 1;
        }

        /* Everything the key is needed for happens here, before a socket exists. The key
           is wiped on the next line and the scan runs without it. */
        watch = derive_watch(cp, &master, watch_cap);
        kw_secure_forget(&master, sizeof master);
        if (!watch) { fprintf(stderr, "kw: out of memory deriving addresses\n"); return 1; }
    }

    want_trace = 1;
    /* The parallel fill writes the checkpointed range straight to the cache without
       the blobs, so it cannot check work. That is exactly the range the default
       trusts anchors for, so the two fit together; asking for the whole chain does
       not, and quietly checking only the tail would be worse than being slow. */
    node = headers_parallel_fill(cp, node, port, tor, peers, headers_path, validate_pow);
    headers_preload(cp, headers_path, validate_pow);
    kw_peer p;
    int conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
                   : kw_peer_connect(&p, cp, node, port, 15);
    if (!conn) { fprintf(stderr, "kw: connect to %s:%d failed\n", node, port); free(watch); return 1; }

    int rc = 1;
    long nh = 0;
    int watched = gap;
    kw_utxoset *us = NULL; int have_us = 0;

    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto done; }

    kw_headerstore s; headers_open(&s, cp, headers_path, validate_pow);

    nh = headers_sync(&s, cp, &p, node, port, tor, validate_pow, headers_path, 0);
    if (nh < 0) { fprintf(stderr, "kw: header sync failed\n"); kw_headerstore_free(&s); goto done; }

    /* gap-limit: rescan with a growing range until `gap` unused addresses trail
       the highest used one. headers are synced once; only the scan repeats. */
    for (int iter = 0; iter < 64; iter++) {
        kw_watchset *ws = kw_watchset_new();
        uint8_t (*h160map)[20] = malloc((size_t)(2 * watched) * 20);
        int *idxmap = malloc((size_t)(2 * watched) * sizeof *idxmap);
        if (!h160map || !idxmap || !ws) { free(h160map); free(idxmap); kw_watchset_free(ws);
            fprintf(stderr, "kw: out of memory\n"); kw_headerstore_free(&s); goto done; }
        int m = 0;
        for (int chg = 0; chg <= 1; chg++)
            for (int i = 0; i < watched; i++) {
                const kw_scan_addr *a = &watch[(size_t)chg * watch_cap + i];
                if (!a->ok) continue;
                kw_watchset_add(ws, a->spk, 25);
                memcpy(h160map[m], a->h160, 20); idxmap[m] = i; m++;
            }
        /* the watchset's order is the order they went in, so a seen flag maps
           back to the index that produced it */

        if (have_us) kw_utxoset_free(us);
        us = kw_utxoset_new();
        if (!us) {
            free(h160map); free(idxmap); kw_watchset_free(ws);
            fprintf(stderr, "kw: out of memory\n"); kw_headerstore_free(&s); have_us = 0; goto done;
        }
        have_us = 1;

        /* The history is written as the blocks go past, because a spend is only
           visible there: the set that comes out the other end has nothing to say
           about a coin that was received and spent inside the range. */
        char jpath[4200];
        kw_journal_path(utxos_path, jpath, sizeof jpath);
        kw_journal *hj = kw_journal_new();
        struct history_ctx hc;
        kw_utxo_watcher hw = { history_received, history_spent, &hc };
        int history_ok = hj && kw_journal_load(hj, jpath);
        if (history_ok) {
            hc.jpath = jpath; hc.cp = cp; hc.tbl = watch;
            hc.per_chain = watch_cap; hc.watched = watched; hc.j = hj;
            hc.in = 0; hc.out = 0; hc.failed = 0;
            kw_utxoset_observe(us, &hw);
        } else {
            fprintf(stderr, "kw: %s is not readable as a journal, so this scan "
                            "records no history\n", jpath);
        }

        /* Nothing can pay an address derived from a seed that did not exist
           yet, so a wallet with a birthday never looks below it. Without one
           this is height 1 and the scan is what it always was.

           Resolved here rather than at the top because it needs the synced
           chain: a height on its own names nothing, and the recorded hash is
           what says the birthday is a block on this chain. A keystore carried
           to another network, or one whose birthday was reorged out, would
           otherwise start the scan above every block it owns and report an
           empty wallet, which is the worst way to be wrong. */
        if (since > 0) {
            scan_from = (uint32_t)since;
        } else if (birth.height) {
            const kw_block_header *bh = birth.height <= s.count ? &s.h[birth.height - 1] : NULL;
            if (!bh || memcmp(bh->hash, birth.hash, 32) != 0) {
                fprintf(stderr, "kw: this wallet records a birthday at height %u, and that "
                                "is not the block\n    this chain has there. Refusing to "
                                "scan from it; pass --since to override\n", birth.height);
                kw_headerstore_free(&s);
                goto done;
            }
            scan_from = birth.height;
        }
        if (scan_from > 1)
            fprintf(stderr, "kw: scanning from height %u, which is %s\n", scan_from,
                    since > 0 ? "--since" : "this wallet's birthday");

        kw_headerstore sv = kw_headerstore_from(&s, scan_from);
        long nb = (use_cf && filters_path) ? kw_cf_scan_cached(&p, &sv, us, ws, scan_from, filters_path)
                : use_cf ? kw_cf_sync(&p, &sv, us, ws, scan_from)
                : kw_spv_sync_blocks(&p, &sv, us, ws, scan_from);

        kw_utxoset_observe(us, NULL);
        if (history_ok) {
            if (hc.failed) fprintf(stderr, "kw: could not append to %s\n", jpath);
            else if (hc.in || hc.out)
                printf("recorded %d receive(s) and %d spend(s) in %s\n", hc.in, hc.out, jpath);
        }
        kw_journal_free(hj);
        /* The highest index ever paid, not the highest still holding a coin. An
           address paid and then spent from is absent from the unspent set and
           read as fresh, so the gap walk stopped short of coins handed out past
           it: bip44 counts an address as used once it has appeared on chain.
           Read before the watchset goes, since the flags live in it. */
        int maxidx = -1;
        for (size_t t = 0; t < kw_watchset_count(ws) && (int)t < m; t++)
            if (kw_watchset_seen(ws, t) && idxmap[t] > maxidx) maxidx = idxmap[t];
        kw_watchset_free(ws);
        free(h160map); free(idxmap);
        if (nb < 0) {
            fprintf(stderr, "kw: %s sync failed\n", use_cf ? "filter" : "block");
            kw_headerstore_free(&s); goto done;
        }

        if (watched >= maxidx + gap) break;         /* gap unused addresses trail the last used */
        if (maxidx + gap > watch_cap) {
            /* The addresses were derived before the key was wiped, so the scan cannot
               reach past them without the key back in memory. Say so rather than
               under-watch, which would report a balance that is missing coins. */
            fprintf(stderr, "kw: address %d is in use, past the %d derived for --gap %d; "
                            "re-run with a larger --gap\n", maxidx, watch_cap, gap);
            kw_headerstore_free(&s);
            goto done;
        }
        fprintf(stderr, "[scan] address %d used, extending watch to %d and rescanning\n", maxidx, maxidx + gap);
        watched = maxidx + gap;
    }
    uint32_t scanned_to = (uint32_t)s.count;     /* the chain's height, not this run's delta */
    kw_headerstore_free(&s);

    if (kw_utxoset_save(us, utxos_path)) {
        kw_scanmeta_write(utxos_path, p.peer_feerate, watched, scanned_to);
        /* the walk above records both directions; this catches a set loaded from
           a file written before that existed */
        record_receives(cp, watch, watch_cap, watched, us, utxos_path);
        uint64_t held = kw_utxoset_balance(us);
        uint64_t spendable = kw_utxoset_spendable(cp, us, scanned_to);
        printf("scanned %ld headers, %zu utxos, balance %llu koinu\n",
               nh, kw_utxoset_count(us), (unsigned long long)held);
        if (spendable != held)
            printf("  of which %llu koinu is spendable; the rest is coinbase the chain "
                   "will not let go of yet\n", (unsigned long long)spendable);
        printf("watched %d addresses per chain, saved to %s\n", watched, utxos_path);
        if (p.peer_feerate > 0) printf("peer fee floor %lld koinu/kB\n", (long long)p.peer_feerate);
        rc = 0;
    } else fprintf(stderr, "kw: could not write %s\n", utxos_path);

done:
    free(watch);
    if (have_us) kw_utxoset_free(us);
    kw_peer_close(&p);
    return rc;
}

/* defined below, beside the other display helpers */
static void fmt_doge(uint64_t v, char *out, size_t cap);
static int  spk_to_addr(const kw_chainparams *cp, const uint8_t *spk, size_t spklen,
                        char *out, size_t cap);

/* Signer. With --input, the operator names the outpoints (each owned by our key
   at m/44'/coin'/0'/0/INDEX). Without, inputs are chosen from the tracked utxo
   set written by scan, and each input's key is found by matching its script to
   a derived address in the first (gap) receive and change addresses. */
/* With --raw only the transaction reaches stdout, so the output is something
   kw send can be given directly:

       kw sign ... --raw | kw send --tx - --node HOST --yes

   Everything a person reads, the decoded outputs and the fee, goes to stderr
   instead of being suppressed. A pipeline that skips the readback should be the
   caller saying so with --yes, not a consequence of redirecting stdout. */
#define sign_out(raw_only, ...) \
    do { if (raw_only) fprintf(stderr, __VA_ARGS__); else printf(__VA_ARGS__); } while (0)

static int cmd_sign(const kw_chainparams *cp, const char *path, const char *pass_arg,
                    char **inputs, int ninputs, const char *to_arg,
                    const char *fee_arg, const char *feerate_arg, const char *maxfee_arg,
                    const char *change_arg, const char *utxos_path, int gap, int raw_only)
{
    if (!path || !to_arg) { usage(); return 2; }

    char upath[4100], jpath[4200];
    snprintf(upath, sizeof upath, "%s", utxos_path ? utxos_path : "");
    if (!upath[0]) snprintf(upath, sizeof upath, "%s.utxos", path);
    kw_journal_path(upath, jpath, sizeof jpath);

    uint8_t seed[64];

    kw_secure_keep(seed, sizeof seed);
    if (!open_seed(path, pass_arg, seed)) return 1;

    /* The master key is the seed in another encoding, and each derived child is a
       spending key, so they are pinned like the seed rather than merely wiped.
       threat-model.md called the seed the only secret while these sat pageable. */
    kw_bip32_key master;
    int rc = 1;
    kw_secure_keep(&master, sizeof master);
    if (!kw_bip32_from_seed(seed, 64, cp->bip32, &master)) {
        kw_secure_forget(&master, sizeof master);
        kw_secure_forget(seed, sizeof seed);
        return 1;
    }

    /* allocated rather than on this frame, which already carries a 32-entry
       array of extended keys */
    kw_tx *tx = kw_tx_new(), *back = kw_tx_new();
    kw_bip32_key inkeys[KW_TX_MAX_IN];
    kw_secure_keep(inkeys, sizeof inkeys);
    if (!tx || !back) {
        fprintf(stderr, "kw: out of memory\n");
        kw_secure_forget(inkeys, sizeof inkeys);
        kw_tx_free(tx);
        kw_tx_free(back);
        return 1;
    }
    uint8_t prevspk[KW_TX_MAX_IN][25];
    int nin = 0;
    uint64_t total_in = 0;

    kw_utxoset *us = NULL; int have_us = 0;
    kw_bip32_key *keymap = NULL; uint8_t (*h160map)[20] = NULL; int keymap_n = 0;
    unsigned immature_skipped = 0;

    /* destination up front, so auto selection knows the target */
    char tob[160];
    if (strlen(to_arg) >= sizeof tob) { fprintf(stderr, "kw: --to is too long\n"); return 2; }
    snprintf(tob, sizeof tob, "%s", to_arg);
    /* Exactly two fields, through the splitter written for this: strtok folds an
       empty one and stops at the count asked for, so ADDR::5 read as ADDR:5 and
       ADDR:5:anything dropped the tail without saying so. */
    char *tof[2];
    uint64_t send_amt = 0, fee = 0;
    uint8_t dspk[25]; size_t dl = 0;
    if (!split_fields(tob, tof, 2) || !kw_parse_doge(tof[1], &send_amt)) {
        fprintf(stderr, "kw: bad --to, want ADDR:AMOUNT\n"); goto out; }
    char *daddr = tof[0];
    if (!addr_to_spk(cp, daddr, dspk, &dl)) { fprintf(stderr, "kw: bad --to address\n"); goto out; }
    if (send_amt < KOINU_DUST) { fprintf(stderr, "kw: --to amount is below the dust limit (0.01 DOGE)\n"); goto out; }

    /* fee: an explicit --fee overrides; otherwise a rate (default the relay
       floor) times the estimated size, settled once the inputs are chosen */
    int fixed_fee = (fee_arg != NULL);
    uint64_t rate = KW_MIN_RELAY_FEE_PER_KB;
    if (fixed_fee && !kw_parse_doge(fee_arg, &fee)) { fprintf(stderr, "kw: bad --fee\n"); goto out; }
    if (feerate_arg && !kw_parse_doge(feerate_arg, &rate)) { fprintf(stderr, "kw: bad --feerate\n"); goto out; }

    int change_scan = gap;
    if (ninputs > 0) {
        /* The coins are named, so nothing here needs the utxo set. It is loaded
           anyway when there is one, since it is what says which change addresses
           have already been paid. */
        uint32_t input_tip = 0;
        {
            char defpath[4096];
            const char *up = utxos_path;
            if (!up) { snprintf(defpath, sizeof defpath, "%s.utxos", path); up = defpath; }
            us = kw_utxoset_new();
            if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
            if (kw_utxoset_load(us, up, NULL)) have_us = 1;
            else { kw_utxoset_free(us); us = NULL; }
            if (have_us) kw_scanmeta_read(up, NULL, NULL, &input_tip);
        }
        /* manual: the operator names each outpoint and its key index */
        for (int i = 0; i < ninputs; i++) {
            char buf[160];
            if ((size_t)snprintf(buf, sizeof buf, "%s", inputs[i]) >= sizeof buf) {
                fprintf(stderr, "kw: --input is longer than any outpoint and amount\n"); goto out;
            }
            char *f[4];
            if (!split_fields(buf, f, 4) || strlen(f[0]) != 64) {
                fprintf(stderr, "kw: bad --input, want TXID:VOUT:AMOUNT:INDEX\n"); goto out;
            }
            char *txid = f[0], *vs = f[1], *as = f[2], *is = f[3];
            uint64_t amt;
            if (!kw_parse_doge(as, &amt)) { fprintf(stderr, "kw: bad input amount\n"); goto out; }
            /* goto out, not return: the seed and the derived keys are locked and
               wiped there, and returning from here left them in memory. The names
               are --input's own, which the vout message borrowed from --outpoint. */
            uint32_t vout = 0, index = 0;
            if (!arg_u32("--input vout", vs, UINT32_MAX, &vout)) goto out;
            if (!arg_u32("--input key index", is, KW_BIP32_HARDENED - 1, &index)) goto out;
            /* The typed amount is what the fee, the printed total and the --maxfee
               cap are computed from, and legacy sighash does not commit to input
               value, so a transaction built on a wrong one is valid and the
               difference goes to the miner. The tracked set is the only record of
               what the outpoint is worth, so check it where it has one and say so
               where it does not. */
            if (have_us) {
                uint8_t tdisp[32], tint[32];
                if (!kw_hex_decode(txid, 64, tdisp, 32)) {
                    fprintf(stderr, "kw: bad --input txid\n"); goto out;
                }
                for (int b = 0; b < 32; b++) tint[b] = tdisp[31 - b];
                const kw_utxo *known = NULL;
                for (size_t u = 0; u < kw_utxoset_count(us); u++) {
                    const kw_utxo *c = kw_utxoset_at(us, u);
                    if (c->vout == vout && memcmp(c->txid, tint, 32) == 0) { known = c; break; }
                }
                if (known && known->value != amt) {
                    fprintf(stderr, "kw: --input %s:%u holds %llu koinu in the tracked set, "
                                    "not the %llu given; the difference would go to the miner\n",
                            txid, vout, (unsigned long long)known->value, (unsigned long long)amt);
                    goto out;
                }
                if (known && !kw_utxo_mature(cp, known, input_tip)) {
                    fprintf(stderr, "kw: --input %s:%u is a coinbase at depth %u, and the "
                                    "chain wants %u before it can be spent\n",
                            txid, vout,
                            input_tip >= known->height ? input_tip - known->height + 1 : 0,
                            kw_coinbase_maturity(cp, known->height));
                    goto out;
                }
                if (!known)
                    fprintf(stderr, "kw: --input %s:%u is not in the tracked set, "
                                    "so its amount is taken as given\n", txid, vout);
            } else {
                /* No set at all: legacy sighash does not commit to input value,
                   so a wrong amount still signs and the difference goes to the
                   miner. Nothing here can catch that, which the operator should
                   hear once rather than never. */
                if (i == 0)
                    fprintf(stderr, "kw: no utxo set to check --input amounts against, so "
                                    "they are taken as given;\n    a wrong one is paid to "
                                    "the miner\n");
            }
            if (!kw_bip44_derive(&master, cp->bip44_coin, g_account, 0, index, &inkeys[nin])) {
                fprintf(stderr, "kw: cannot derive input %d\n", i); goto out;
            }
            uint8_t pub[33], h[20];
            if (!kw_bip32_pubkey(&inkeys[nin], pub)) {
                fprintf(stderr, "kw: cannot derive the public key for input %d\n", i);
                goto out;
            }
            kw_hash160(pub, 33, h);
            h160_to_spk(h, prevspk[nin]);
            if (!kw_tx_add_input(tx, txid, vout)) { fprintf(stderr, "kw: too many inputs\n"); goto out; }
            /* Each amount is bounded on its own and the sum was not: nineteen
               inputs of ten billion DOGE wrapped the total and produced outputs
               the fee was computed against. The chain's whole supply fits in the
               bound, so a total past it is a typo rather than a wallet. */
            if (amt > KOINU_MAX_MONEY - total_in) {
                fprintf(stderr, "kw: the --input amounts add up past every koinu there "
                                "will ever be\n");
                goto out;
            }
            total_in += amt; nin++;
        }
    } else {
        /* auto: choose coins from the tracked utxo set, keyed by hash160 of the
           first (gap) receive and change addresses */
        char defpath[4096];
        const char *up = utxos_path;
        if (!up) { snprintf(defpath, sizeof defpath, "%s.utxos", path); up = defpath; }
        us = kw_utxoset_new();
        if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        have_us = 1;
        {
            kw_utxoset_err uw = KW_UTXOSET_OK;
            if (!kw_utxoset_load(us, up, &uw)) {
                if (uw == KW_UTXOSET_NOFILE)
                    fprintf(stderr, "kw: no utxo set at %s (run kw scan)\n", up);
                else
                    fprintf(stderr, "kw: %s: %s\n", up, kw_utxoset_strerror(uw));
                goto out;
            }
        }

        /* scan metadata: default the rate to the peer floor it recorded, and
           derive as far as it watched so every tracked utxo's key is available */
        int64_t hint = 0; int extent = 0;
        uint32_t scan_tip = 0;
        kw_scanmeta_read(up, &hint, &extent, &scan_tip);
        if (!feerate_arg) rate = peer_rate(rate, hint);
        int derive_n = gap; if (extent > derive_n) derive_n = extent;
        change_scan = derive_n;

        keymap_n = 2 * derive_n;
        keymap = (kw_bip32_key *)malloc((size_t)keymap_n * sizeof *keymap);
        h160map = malloc((size_t)keymap_n * 20);
        if (!keymap || !h160map) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        kw_secure_keep(keymap, (size_t)keymap_n * sizeof *keymap);
        int m = 0;
        for (int chg = 0; chg <= 1; chg++)
            for (int i = 0; i < derive_n; i++) {
                if (!kw_bip44_derive(&master, cp->bip44_coin, g_account, (uint32_t)chg, (uint32_t)i, &keymap[m])) continue;
                uint8_t pub[33];
                if (!kw_bip32_pubkey(&keymap[m], pub)) continue;
                kw_hash160(pub, 33, h160map[m]);
                m++;
            }

        for (size_t u = 0; u < kw_utxoset_count(us); u++) {
            if (total_in >= send_amt + (fixed_fee ? fee : est_fee(nin, 2, rate))) break;
            const kw_utxo *e = kw_utxoset_at(us, u);
            if (e->spklen != 25 || e->spk[0] != 0x76 || e->spk[1] != 0xa9 || e->spk[2] != 0x14 ||
                e->spk[23] != 0x88 || e->spk[24] != 0xac) continue;     /* only p2pkh */
            /* A coinbase the chain will not let go of yet. The node refuses the
               spend with bad-txns-premature-spend-of-coinbase, and an orphaned
               block erases such an output rather than returning it to a mempool,
               so it is not money to spend from. */
            if (!kw_utxo_mature(cp, e, scan_tip)) {
                if (!immature_skipped++)
                    fprintf(stderr, "kw: skipping coinbase outputs that are not %u "
                                    "confirmations deep yet\n",
                            kw_coinbase_maturity(cp, e->height));
                continue;
            }
            int j = -1;
            for (int t = 0; t < m; t++) if (memcmp(h160map[t], e->spk + 3, 20) == 0) { j = t; break; }
            if (j < 0) continue;                                        /* not ours within the gap */
            if (nin >= KW_TX_MAX_IN) { fprintf(stderr, "kw: too many inputs, consolidate first\n"); goto out; }
            char disphex[65]; uint8_t disp[32];
            for (int b = 0; b < 32; b++) disp[b] = e->txid[31 - b];
            kw_hex_encode(disp, 32, disphex, sizeof disphex);
            if (!kw_tx_add_input(tx, disphex, e->vout)) { fprintf(stderr, "kw: add input\n"); goto out; }
            inkeys[nin] = keymap[j];
            memcpy(prevspk[nin], e->spk, 25);
            total_in += e->value; nin++;
        }
        uint64_t need = send_amt + (fixed_fee ? fee : est_fee(nin, 2, rate));
        if (total_in < need) {
            fprintf(stderr, "kw: insufficient funds: have %llu, need %llu koinu\n",
                    (unsigned long long)total_in, (unsigned long long)need);
            goto out;
        }
    }

    if (nin == 0) { fprintf(stderr, "kw: no inputs\n"); goto out; }

    /* settle the fee: assume a change output, then drop it (folding its value
       into the fee) when what would remain is dust */
    if (!fixed_fee) fee = est_fee(nin, 2, rate);
    if (total_in < send_amt + fee) { fprintf(stderr, "kw: inputs do not cover output plus fee\n"); goto out; }
    uint64_t change = total_in - send_amt - fee;
    if (change < KOINU_DUST && !fixed_fee) {
        uint64_t fee1 = est_fee(nin, 1, rate);
        if (total_in < send_amt + fee1) { fprintf(stderr, "kw: inputs do not cover output plus fee\n"); goto out; }
        uint64_t change1 = total_in - send_amt - fee1;
        /* Only keep the one-output fee if the change is still dust at it.
           Dropping 34 bytes of output can lift the change back over the limit,
           and the transaction then carried a one-output fee for two outputs,
           below the rate it was built from: 19200 koinu where 22600 relays. */
        if (change1 < KOINU_DUST) { fee = fee1; change = change1; }
    }
    int has_change = (change >= KOINU_DUST);

    /* bound what is actually paid, which folds in change dropped for dust */
    if (!fee_ok(total_in - send_amt - (has_change ? change : 0),
                10 + 148 * (size_t)nin + 34 * (size_t)(has_change ? 2 : 1), maxfee_arg)) goto out;

    if (!kw_tx_add_output(tx, send_amt, dspk, dl)) { fprintf(stderr, "kw: add output\n"); goto out; }
    char caddr[80] = { 0 };                 /* recorded below, so the next spend rotates */
    uint8_t change_spk[25]; size_t change_spklen = 0;   /* for the readback below */
    if (has_change) {
        uint8_t cspk[25]; size_t cl = 0;
        if (change_arg) {
            if (!addr_to_spk(cp, change_arg, cspk, &cl)) { fprintf(stderr, "kw: bad --change address\n"); goto out; }
        } else {
            int cx = 0;
            uint32_t ci = kw_change_index(&master, cp, have_us ? us : NULL, jpath, change_scan, &cx);
            if (cx) fprintf(stderr, "kw: all %d change indices used, reusing 0\n", change_scan);
            kw_bip32_key ck;
            if (!kw_bip44_derive(&master, cp->bip44_coin, g_account, 1, ci, &ck)) { fprintf(stderr, "kw: cannot derive change\n"); goto out; }
            uint8_t cpub[33], ch[20];
            if (!kw_bip32_pubkey(&ck, cpub)) {
                fprintf(stderr, "kw: cannot derive the change public key\n");
                goto out;
            }
            kw_hash160(cpub, 33, ch);
            h160_to_spk(ch, cspk); cl = 25;
            kw_address_p2pkh(cpub, cp->p2pkh, caddr, sizeof caddr);
            kw_secure_zero(&ck, sizeof ck);
            sign_out(raw_only, "change m/44'/%u'/%u'/1/%u\n", cp->bip44_coin, g_account, ci);
        }
        if (!kw_tx_add_output(tx, change, cspk, cl)) { fprintf(stderr, "kw: add change\n"); goto out; }
        if (cl == 25) { memcpy(change_spk, cspk, 25); change_spklen = 25; }
    }
    /* with no change output, the remainder is left to the miner as fee */

    for (int i = 0; i < nin; i++) {
        if (!kw_tx_sign_p2pkh(tx, (size_t)i, inkeys[i].key + 1, prevspk[i], 25)) {
            fprintf(stderr, "kw: cannot sign input %d\n", i); goto out;
        }
    }

    {
        uint8_t raw[16384];
        size_t rn = kw_tx_serialize(tx, raw, sizeof raw);
        if (!rn) { fprintf(stderr, "kw: serialize failed\n"); goto out; }
        char hex[32770];
        kw_hex_encode(raw, rn, hex, sizeof hex);
        uint8_t txid[32], disp[32];
        kw_tx_txid(tx, txid);
        for (int i = 0; i < 32; i++) disp[i] = txid[31 - i];
        char txidhex[65];
        kw_hex_encode(disp, 32, txidhex, sizeof txidhex);
        sign_out(raw_only, "txid  %s\n", txidhex);
        if (raw_only) printf("%s\n", hex);
        else          printf("raw   %s\n", hex);

        /* Read back what was signed, rather than reporting what was asked for.
           Everything above this point is the request; from here the numbers come
           out of the serialized bytes, so a bug between the two is visible to the
           operator instead of being papered over by the summary agreeing with
           itself. The inputs are the one thing the bytes cannot carry, so the
           fee is the selected total less the decoded outputs. */
        uint64_t signed_out = 0;
        int bad = 0;
        {
            size_t used = kw_tx_parse(raw, rn, back);
            if (used != rn) {
                fprintf(stderr, "kw: the transaction just signed does not decode as "
                                "one; refusing to report it as signed\n");
                goto out;
            }
            /* By position, because the builder put them there: output 0 is the
               destination and output 1 is the change. Matching by script instead
               reads one output twice when a spend pays one of this wallet's own
               change addresses, which is a thing people do. */
            size_t want_outs = has_change ? 2 : 1;
            if (kw_tx_nout(back) != want_outs || kw_tx_nin(back) != (size_t)nin) {
                fprintf(stderr, "kw: signed %zu input(s) and %zu output(s), built %d "
                                "and %zu\n", kw_tx_nin(back), kw_tx_nout(back), nin,
                        want_outs);
                bad = 1;
            }
            for (size_t o = 0; o < kw_tx_nout(back); o++) {
                uint64_t ov = 0;
                const uint8_t *ospk = NULL;
                size_t ol = 0;
                int is_change = has_change && o == 1;
                char addr[128], amt[32];

                if (!kw_tx_output(back, o, &ov, &ospk, &ol)) continue;
                signed_out += ov;
                fmt_doge(ov, amt, sizeof amt);
                if (!spk_to_addr(cp, ospk, ol, addr, sizeof addr))
                    snprintf(addr, sizeof addr, "an unrecognised script");
                sign_out(raw_only, "out %zu %-7s %s DOGE to %s\n", o,
                       is_change ? "change" : "pays", amt, addr);
            }
            if (!bad) {
                uint64_t v0 = 0, v1 = 0;
                const uint8_t *s0 = NULL, *s1 = NULL;
                size_t l0 = 0, l1 = 0;

                kw_tx_output(back, 0, &v0, &s0, &l0);
                kw_tx_output(back, 1, &v1, &s1, &l1);
                if (l0 != dl || memcmp(s0, dspk, dl) != 0) {
                    fprintf(stderr, "kw: the transaction does not pay the address asked "
                                    "for\n");
                    bad = 1;
                }
                if (v0 != send_amt) {
                    fprintf(stderr, "kw: it pays %llu koinu, not the %llu asked for\n",
                            (unsigned long long)v0, (unsigned long long)send_amt);
                    bad = 1;
                }
                if (has_change && change_spklen &&
                    (l1 != change_spklen ||
                     memcmp(s1, change_spk, change_spklen) != 0)) {
                    fprintf(stderr, "kw: the change output is not the address this "
                                    "wallet derived for it\n");
                    bad = 1;
                }
            }
            if (signed_out > total_in) {
                fprintf(stderr, "kw: the outputs are worth more than the inputs\n");
                bad = 1;
            }
        }
        /* Not an error: the coins stay this wallet's, so nothing is lost. It is
           worth saying out loud, because the sender usually meant to pay someone
           else and the transaction looks the same either way. */
        if (change_spklen && dl == change_spklen && memcmp(dspk, change_spk, dl) == 0)
            fprintf(stderr, "kw: the payment goes to this wallet's own change address, "
                            "so it pays nobody but itself\n");
        if (bad) { fprintf(stderr, "kw: not reporting this as signed\n"); goto out; }

        uint64_t paid = total_in - signed_out;
        sign_out(raw_only, "fee   %llu koinu, %zu bytes\n", (unsigned long long)paid, rn);

        /* Recorded as signed, not as confirmed: the transaction has not been
           broadcast yet and may never be. A failure to record is reported and
           does not fail the spend, which is already signed and printed. */
        kw_journal_entry je;
        memset(&je, 0, sizeof je);
        je.when = (uint64_t)time(NULL);
        je.dir = KW_JOURNAL_OUT;
        memcpy(je.txid, txid, 32);
        je.vout = 0;                      /* the destination is output 0 */
        je.amount = send_amt;
        je.fee = paid;
        snprintf(je.addr, sizeof je.addr, "%s", daddr);
        if (!kw_journal_record(jpath, &je))
            fprintf(stderr, "kw: could not record the spend in %s\n", jpath);

        /* The change output, as the receive it is. Recorded here rather than left
           for a scan because the ordinary case is a spend followed by another one:
           the utxo set is only rewritten by kw scan, so without this both read the
           same file and both pick the same index. The cost is that signing one
           spend twice yields two transactions rather than one, since the second
           rotates past the first's change. */
        if (has_change && caddr[0]) {
            je.dir = KW_JOURNAL_IN;
            je.vout = 1;
            je.amount = change;
            je.fee = 0;
            snprintf(je.addr, sizeof je.addr, "%s", caddr);
            if (!kw_journal_record(jpath, &je))
                fprintf(stderr, "kw: could not record the change in %s\n", jpath);
        }
        rc = 0;
    }
out:
    if (keymap) { kw_secure_forget(keymap, (size_t)keymap_n * sizeof *keymap); free(keymap); }
    free(h160map);
    if (have_us) kw_utxoset_free(us);
    kw_tx_free(tx);
    kw_tx_free(back);
    kw_secure_forget(seed, sizeof seed);
    kw_secure_forget(&master, sizeof master);
    kw_secure_forget(inkeys, sizeof inkeys);
    return rc;
}

/* Sweep an external key: decode its WIF, scan the chain for its one address,
   and spend every output it holds to --to, signed with that key. The key is not
   added to the wallet; only the funds move. A compressed or an uncompressed WIF:
   the signer emits whichever form the key's address was built from, since the
   hash160 differs between the two. */
/* Decode a network-checked WIF into (sk), setting (*compressed) from its
   trailing flag. Returns 1, or 0 with the reason printed. */
static int wif_decode(const kw_chainparams *cp, const char *wif_arg, uint8_t sk[32], int *compressed)
{
    char *wif = read_secret(wif_arg, "wif: ");
    if (!wif) { fprintf(stderr, "kw: no wif\n"); return 0; }
    uint8_t pay[64]; size_t plen = 0;
    int okdec = kw_base58check_decode(wif, pay, sizeof pay, &plen);
    secret_free(wif);
    if (!okdec) { fprintf(stderr, "kw: bad wif\n"); return 0; }
    /* the length first: base58check will decode an empty payload happily, and then
       pay[0] is whatever the stack held */
    if (plen != 33 && plen != 34) { fprintf(stderr, "kw: bad wif\n"); kw_secure_zero(pay, sizeof pay); return 0; }
    if (pay[0] != cp->wif) { fprintf(stderr, "kw: wif is for another network\n"); kw_secure_zero(pay, sizeof pay); return 0; }
    int comp;
    if (plen == 33) comp = 0;
    else if (plen == 34 && pay[33] == 0x01) comp = 1;
    else { fprintf(stderr, "kw: bad wif\n"); kw_secure_zero(pay, sizeof pay); return 0; }
    memcpy(sk, pay + 1, 32); kw_secure_zero(pay, sizeof pay);
    *compressed = comp;
    return 1;
}

/* kw sweep, in two runs.
 *
 * The threat model says the process holding a key never opens a socket. One run
 * used to do both: decode the WIF for its address, wipe it, sync the chain,
 * close the peer, read the WIF again. No secret was resident while a socket was
 * open, but the p2p parser and the signer were still one process, so a memory
 * corruption reached during the sync ran code in the process that read the key a
 * few hundred lines later. The ordering made the window small and did not close
 * it.
 *
 * Now it is the shape scan/sign/send already had: a networked run that reads no
 * key and writes the utxo set to a file, and a signing run that opens no socket.
 * Both halves in one run is refused rather than allowed. */

/* The networked half. Takes an address or scriptPubKey rather than a key,
   because an address is all the search ever needed. */
static int sweep_scan(const kw_chainparams *cp, const char *watch_arg,
                      const char *node, int port, int tor, int use_cf,
                      const char *utxos_arg, const char *headers_path,
                      const char *filters_path, int peers, int validate_pow)
{
    uint8_t spk[64];
    size_t spklen = 0;
    kw_watchset *ws = NULL;
    kw_utxoset *us = NULL;
    kw_peer p;
    int rc = 1, have_us = 0, conn;
    uint32_t tip = 0;

    if (!node) { usage(); return 2; }
    if (port <= 0) port = cp->p2p_port;

    if (addr_to_spk(cp, watch_arg, spk, &spklen)) { /* an address */ }
    else {
        size_t hl = strlen(watch_arg);
        if (hl < 2 || hl > 128 || hl % 2 || !kw_hex_decode(watch_arg, hl, spk, hl / 2)) {
            fprintf(stderr, "kw: --watch must be an address or scriptPubKey hex\n");
            return 1;
        }
        spklen = hl / 2;
    }

    ws = kw_watchset_new();
    if (!ws) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    kw_watchset_add(ws, spk, spklen);
    want_trace = 1;
    node = headers_parallel_fill(cp, node, port, tor, peers, headers_path, validate_pow);
    headers_preload(cp, headers_path, validate_pow);

    conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
               : kw_peer_connect(&p, cp, node, port, 15);
    if (!conn) {
        fprintf(stderr, "kw: connect to %s:%d failed\n", node, port);
        kw_watchset_free(ws);
        return 1;
    }
    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto out; }

    {
        kw_headerstore s;
        long nh, nb;

        headers_open(&s, cp, headers_path, validate_pow);
        nh = headers_sync(&s, cp, &p, node, port, tor, validate_pow, headers_path, 0);
        if (nh < 0) {
            fprintf(stderr, "kw: header sync failed\n");
            kw_headerstore_free(&s);
            goto out;
        }

        us = kw_utxoset_new();
        if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        have_us = 1;
        nb = (use_cf && filters_path) ? kw_cf_scan_cached(&p, &s, us, ws, 1, filters_path)
           : use_cf ? kw_cf_sync(&p, &s, us, ws, 1)
           : kw_spv_sync_blocks(&p, &s, us, ws, 1);
        tip = (uint32_t)s.count;
        kw_headerstore_free(&s);
        if (nb < 0) {
            fprintf(stderr, "kw: %s sync failed\n", use_cf ? "filter" : "block");
            goto out;
        }
    }

    if (!kw_utxoset_save(us, utxos_arg)) {
        fprintf(stderr, "kw: cannot write %s\n", utxos_arg);
        goto out;
    }
    /* The peer's advertised feerate and the tip, so the signing run needs no
       peer to price the transaction or to judge coinbase maturity. */
    kw_scanmeta_write(utxos_arg, p.peer_feerate, 1, tip);

    {
        uint64_t total = 0;
        size_t u;

        for (u = 0; u < kw_utxoset_count(us); u++) total += kw_utxoset_at(us, u)->value;
        printf("found %zu utxos, %llu koinu, at height %u\n", kw_utxoset_count(us),
               (unsigned long long)total, tip);
        printf("utxos %s\n", utxos_arg);
        if (kw_utxoset_count(us) == 0)
            fprintf(stderr, "kw: nothing at that address, so there is nothing to sign\n");
        else
            fprintf(stderr, "kw: sign it where the key is and the network is not:\n"
                            "    kw sweep --wif @FILE --to ADDR --utxos %s\n", utxos_arg);
    }
    rc = 0;

out:
    if (have_us) kw_utxoset_free(us);
    kw_peer_close(&p);
    kw_watchset_free(ws);
    return rc;
}

/* The signing half. Opens no socket: what it needs of the chain is the utxo set
   and its metadata sidecar. */
static int sweep_sign(const kw_chainparams *cp, const char *wif_arg, const char *to_arg,
                      const char *fee_arg, const char *feerate_arg, const char *maxfee_arg,
                      const char *utxos_arg)
{
    uint8_t sk[32], pub[65], h[20], spk[25], dspk[25];
    uint8_t prevspk[KW_TX_MAX_IN][25];
    size_t dl = 0, publen, u;
    char tob[160], *daddr;
    kw_utxoset *us = NULL;
    kw_tx *tx = NULL;
    int rc = 1, comp = 0, nin = 0, foreign = 0, immature = 0, have_us = 0, i;
    uint64_t total_in = 0, rate = KW_MIN_RELAY_FEE_PER_KB, fee, out_amt, fixed = 0;
    int have_fixed = (fee_arg != NULL), meta_extent = 0;
    int64_t meta_rate = -1;
    uint32_t tip = 0;

    if (!to_arg) { usage(); return 2; }

    /* An address and no amount, because a sweep sends the whole balance. This
       split on a colon and dropped whatever followed, so --to ADDR:5 from
       somebody carrying kw sign's spelling over swept everything and said so
       only in the total, which reads as a success. */
    if (strchr(to_arg, ':')) {
        fprintf(stderr, "kw: --to takes an address and no amount here, because sweep "
                        "sends the whole\n    balance. kw sign --to ADDR:AMOUNT sends "
                        "part of it\n");
        return 2;
    }
    snprintf(tob, sizeof tob, "%s", to_arg);
    daddr = tob;
    if (!addr_to_spk(cp, daddr, dspk, &dl)) {
        fprintf(stderr, "kw: bad --to address\n");
        return 1;
    }

    us = kw_utxoset_new();
    if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    have_us = 1;
    {
        kw_utxoset_err uw = KW_UTXOSET_OK;
        if (!kw_utxoset_load(us, utxos_arg, &uw)) {
            if (uw == KW_UTXOSET_NOFILE)
                fprintf(stderr, "kw: nothing at %s; run the --watch step against a "
                                "node first\n", utxos_arg);
            else
                fprintf(stderr, "kw: %s: %s.\n    Nothing is signed from a set whose "
                                "amounts cannot be checked: legacy sighash does not\n"
                                "    commit to them, so the difference between a "
                                "stated value and the real one is\n    paid to the "
                                "miner. Run the --watch step again.\n",
                        utxos_arg, kw_utxoset_strerror(uw));
            goto out;
        }
    }
    kw_scanmeta_read(utxos_arg, &meta_rate, &meta_extent, &tip);

    kw_secure_keep(sk, sizeof sk);
    if (!wif_decode(cp, wif_arg, sk, &comp)) goto out;

    publen = comp ? 33 : 65;
    if (!(comp ? kw_ec_pubkey(sk, pub) : kw_ec_pubkey_uncompressed(sk, pub))) {
        fprintf(stderr, "kw: bad key\n");
        goto out;
    }
    kw_hash160(pub, publen, h);
    h160_to_spk(h, spk);

    if (feerate_arg) {
        if (!kw_parse_doge(feerate_arg, &rate)) { fprintf(stderr, "kw: bad --feerate\n"); goto out; }
    } else {
        rate = peer_rate(rate, meta_rate);
    }
    if (have_fixed && !kw_parse_doge(fee_arg, &fixed)) { fprintf(stderr, "kw: bad --fee\n"); goto out; }

    tx = kw_tx_new();
    if (!tx) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    for (u = 0; u < kw_utxoset_count(us) && nin < KW_TX_MAX_IN; u++) {
        const kw_utxo *e = kw_utxoset_at(us, u);
        char disphex[65];
        uint8_t disp[32];
        int b;

        /* The set is a file now, so it need not be this key's. Signing an input
           the key cannot spend builds a transaction every node rejects, and the
           one-shot sweep could not get this wrong because it derived the very
           address it searched for. */
        if (e->spklen != 25 || memcmp(e->spk, spk, 25) != 0) { foreign++; continue; }
        /* The node refuses a premature coinbase spend, and sweeping one in with
           the rest takes the whole transaction down with it. */
        if (!kw_utxo_mature(cp, e, tip)) { immature++; continue; }

        for (b = 0; b < 32; b++) disp[b] = e->txid[31 - b];
        kw_hex_encode(disp, 32, disphex, sizeof disphex);
        if (!kw_tx_add_input(tx, disphex, e->vout)) break;
        memcpy(prevspk[nin], e->spk, 25);
        total_in += e->value;
        nin++;
    }

    if (foreign) {
        /* Naming the address this key derives rather than guessing why the set
           holds another one: a WIF's compression flag changes its address, and
           so does scanning the wrong address in the first place. */
        char keyaddr[64];
        uint8_t pay[21];

        pay[0] = cp->p2pkh;
        memcpy(pay + 1, h, 20);
        if (!kw_base58check_encode(pay, 21, keyaddr, sizeof keyaddr))
            snprintf(keyaddr, sizeof keyaddr, "(unencodable)");
        fprintf(stderr, "kw: %d of %zu utxos in %s are not locked to this key, so they "
                        "are left out.\n    This key spends %s, which is the address the "
                        "--watch step wanted\n", foreign, kw_utxoset_count(us), utxos_arg, keyaddr);
    }
    if (immature)
        fprintf(stderr, "kw: leaving %d coinbase output(s) the chain has not released "
                        "yet\n", immature);
    if (nin == 0) { fprintf(stderr, "kw: nothing to sweep\n"); goto out; }
    if ((size_t)nin + (size_t)immature + (size_t)foreign < kw_utxoset_count(us))
        fprintf(stderr, "kw: sweeping %d of %zu utxos (input limit)\n", nin, kw_utxoset_count(us));

    /* an uncompressed pubkey adds 32 bytes to each input's scriptSig */
    fee = have_fixed ? fixed
                     : est_fee(nin, 1, rate) +
                       (comp ? 0 : (32ULL * (uint64_t)nin * rate + 999) / 1000);
    if (!fee_ok(fee, 10 + (comp ? 148 : 180) * (size_t)nin + 34, maxfee_arg)) goto out;
    if (total_in <= fee || total_in - fee < KOINU_DUST) {
        fprintf(stderr, "kw: balance too small to sweep\n");
        goto out;
    }
    out_amt = total_in - fee;
    if (!kw_tx_add_output(tx, out_amt, dspk, dl)) { fprintf(stderr, "kw: add output\n"); goto out; }
    for (i = 0; i < nin; i++) {
        int oks = comp ? kw_tx_sign_p2pkh(tx, (size_t)i, sk, prevspk[i], 25)
                       : kw_tx_sign_p2pkh_uncompressed(tx, (size_t)i, sk, prevspk[i], 25);
        if (!oks) { fprintf(stderr, "kw: sign failed\n"); goto out; }
    }

    {
        uint8_t raw[16384], txid[32], d[32];
        char hex[32770], txidhex[65];
        size_t rn = kw_tx_serialize(tx, raw, sizeof raw);

        if (!rn) { fprintf(stderr, "kw: serialize failed\n"); goto out; }
        kw_hex_encode(raw, rn, hex, sizeof hex);
        kw_tx_txid(tx, txid);
        for (i = 0; i < 32; i++) d[i] = txid[31 - i];
        kw_hex_encode(d, 32, txidhex, sizeof txidhex);
        printf("swept %d utxos, %llu koinu to %s\n", nin, (unsigned long long)out_amt, daddr);
        printf("txid  %s\n", txidhex);
        printf("raw   %s\n", hex);
        printf("fee   %llu koinu, %zu bytes\n", (unsigned long long)fee, rn);
    }
    rc = 0;

out:
    kw_tx_free(tx);
    if (have_us) kw_utxoset_free(us);
    kw_secure_forget(sk, sizeof sk);
    return rc;
}

static int cmd_sweep(const kw_chainparams *cp, const char *wif_arg, const char *to_arg,
                     const char *watch_arg, const char *node, int port, int tor, int use_cf,
                     const char *fee_arg, const char *feerate_arg, const char *maxfee_arg,
                     const char *utxos_arg, const char *headers_arg, const char *filters_arg,
                     int peers, int validate_pow)
{
    /* Both halves in one run puts the key back in the process that opens the
       socket, which is the whole of what the split is for. */
    if (watch_arg && wif_arg) {
        fprintf(stderr, "kw: --watch is the networked step and --wif the signing step. "
                        "Both in one run puts\n    the key in the process that opens the "
                        "socket, which is what two steps avoid\n");
        return 2;
    }
    if (!utxos_arg) {
        fprintf(stderr, "kw: sweep is two steps, so the run holding the key opens no "
                        "socket:\n"
                        "    kw sweep --watch ADDR --utxos F --node HOST   finds the coins\n"
                        "    kw sweep --wif @FILE --to ADDR --utxos F      signs them\n"
                        "    kw send  --tx @FILE --node HOST               broadcasts\n");
        return 2;
    }
    if (watch_arg)
        return sweep_scan(cp, watch_arg, node, port, tor, use_cf, utxos_arg,
                          headers_arg, filters_arg, peers, validate_pow);
    if (!wif_arg) { usage(); return 2; }
    return sweep_sign(cp, wif_arg, to_arg, fee_arg, feerate_arg, maxfee_arg, utxos_arg);
}

/* Print the peer's tip height and hash. Header sync only; no keystore. The store
   holds blocks 1..count, so the tip height is the count. */
/* Walk the peer's filter-header chain from genesis and print the chain value at
   every (spacing) blocks, as a kw_cfcheckpoint table ready to paste into
   chainparams.c. Fetches cfheaders only, not filters, so it costs one round trip
   per 1000 blocks rather than the whole filter set. This is a release-time tool:
   the values it prints are only as good as the node they came from, so run it
   against a node whose blocks you trust. */
/* One chunk of the filter-header walk, redialled rather than given up on.
   cfcheckpoints walks every block from genesis in 1000-block chunks through one
   peer, and a link that drops mid-walk cost the whole walk: fifteen runs over
   wifi reached between 9 and 283 of the 647 anchors, each failing at a random
   height and each printing a table too short to use. The running chain state is
   held here, not on the peer, so a redial continues where the walk stood. The
   continuity check on (prev) still has to pass across that seam, so a peer that
   serves a different chain after the redial is caught as before. */
#define KW_CFGEN_REDIALS 8
static int cf_fetch_chunk(kw_peer *p, const kw_headerstore *s, size_t s0, size_t s1,
                          uint8_t prev[32], uint8_t (*fh)[32], const kw_chainparams *cp,
                          const char *node, int port, int tor)
{
    int live = 1;
    for (int try = 0; try <= KW_CFGEN_REDIALS; try++) {
        /* Only ask a peer that is open. Fetching on one a failed redial had
           already closed would read a closed descriptor. */
        if (live && kw_cf_fetch_headers(p, s, 1, s0, s1, prev, fh)) return 1;
        if (try == KW_CFGEN_REDIALS) break;
        fprintf(stderr, "kw: lost the peer at height %zu, redialling (%d of %d)\n",
                s0 + 1, try + 1, KW_CFGEN_REDIALS);
        if (live) kw_peer_close(p);
        live = peer_open(p, cp, node, port, tor);
    }
    return 0;
}

static int cmd_cfcheckpoints(const kw_chainparams *cp, const char *node, int port, int tor,
                             const char *headers_path, int peers, long spacing,
                             int validate_pow)
{
    if (!node) { usage(); return 2; }
    if (port <= 0) port = cp->p2p_port;
    /* What the shipped table uses. At 100000 a forgotten flag produced a table a
       tenth the size that compiles and looks right, and the tail it leaves
       unpinned is the thing the spacing exists to bound. */
    if (spacing <= 0) spacing = 10000;
    want_trace = 1;
    node = headers_parallel_fill(cp, node, port, tor, peers, headers_path, validate_pow);
    headers_preload(cp, headers_path, validate_pow);

    kw_peer p;
    int conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
                   : kw_peer_connect(&p, cp, node, port, 15);
    if (!conn) { fprintf(stderr, "kw: connect to %s:%d failed\n", node, port); return 1; }

    int rc = 1;
    kw_headerstore s; kw_headerstore_init(&s);
    uint8_t (*fh)[32] = NULL;
    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto out; }

    headers_open(&s, cp, headers_path, validate_pow);
    {
        long nh = headers_sync(&s, cp, &p, node, port, tor, validate_pow, headers_path, 0);
        if (nh < 0) { fprintf(stderr, "kw: header sync failed\n"); goto out; }
    }
    if (s.count == 0) { fprintf(stderr, "kw: no headers\n"); goto out; }

    fh = (uint8_t (*)[32])malloc(1000 * 32);
    if (!fh) { fprintf(stderr, "kw: out of memory\n"); goto out; }

    printf("static const kw_cfcheckpoint %s_CFCHECKPOINTS[] = {\n", "KW_DOGE_MAINNET");
    size_t emitted = 0, last_multiple = 0;
    {
        uint8_t chain[32];
        const size_t CHUNK = 1000;
        for (size_t s0 = 0; s0 < s.count; s0 += CHUNK) {
            size_t s1 = s0 + CHUNK; if (s1 > s.count) s1 = s.count;
            uint8_t prev[32];
            /* store index 0 is height 1: genesis is not in the header store */
            if (!cf_fetch_chunk(&p, &s, s0, s1, prev, fh, cp, node, port, tor)) {
                fprintf(stderr, "kw: cfheaders fetch failed at height %zu "
                                "(does %s serve BIP157?)\n", s0 + 1, node);
                goto out;
            }
            /* the peer's prev must continue what we already built */
            if (s0 > 0 && memcmp(prev, chain, 32) != 0) {
                fprintf(stderr, "kw: filter-header chain broke at height %zu\n", s0 + 1);
                goto out;
            }
            memcpy(chain, prev, 32);
            for (size_t k = s0; k < s1; k++) {
                kw_cf_header_step(fh[k - s0], chain, chain);
                if ((long)(k + 1) % spacing == 0 || k == s.count - 1) {
                    uint8_t d[32]; for (int i = 0; i < 32; i++) d[i] = chain[31 - i];
                    char hex[65]; kw_hex_encode(d, 32, hex, sizeof hex);
                    printf("    { %zu, \"%s\" },\n", k + 1, hex);
                    fflush(stdout);
                    emitted++;
                    if ((long)(k + 1) % spacing == 0) last_multiple = k + 1;
                }
            }
        }
    }
    printf("};\n");
    /* The number a release is deciding: everything below the newest anchor is
       pinned by this binary, and the span above it is a span one peer's word
       decides, since too few nodes serve filters to compare peers. The tip
       anchor makes it zero at generation, so what the release carries is
       whatever the chain adds after it. Named here rather than left to be
       worked out from the array, which is how it went stale before. */
    fprintf(stderr, "kw: %zu anchors every %ld to %zu, then the tip at %zu\n",
            emitted, spacing, last_multiple, (size_t)s.count);
    fprintf(stderr, "kw: nothing above %zu is pinned by this table, so the tail a\n"
                    "    release carries is the blocks mined after it\n", (size_t)s.count);
    rc = 0;
out:
    free(fh);
    kw_headerstore_free(&s);
    kw_peer_close(&p);
    return rc;
}

static int cmd_height(const kw_chainparams *cp, const char *node, int port, int tor,
                      const char *headers_path, int peers, int validate_pow)
{
    if (!node) { usage(); return 2; }
    if (port <= 0) port = cp->p2p_port;
    want_trace = 1;
    node = headers_parallel_fill(cp, node, port, tor, peers, headers_path, validate_pow);
    headers_preload(cp, headers_path, validate_pow);
    kw_peer p;
    int conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
                   : kw_peer_connect(&p, cp, node, port, 15);
    if (!conn) { fprintf(stderr, "kw: connect to %s:%d failed\n", node, port); return 1; }

    int rc = 1;
    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto out; }
    {
        kw_headerstore s; headers_open(&s, cp, headers_path, validate_pow);
        long nh = headers_sync(&s, cp, &p, node, port, tor, validate_pow, headers_path, 0);
        if (nh < 0) { fprintf(stderr, "kw: header sync failed\n"); kw_headerstore_free(&s); goto out; }
        const kw_block_header *tip = kw_headerstore_tip(&s);
        char d[65] = "(none)";
        if (tip) { uint8_t r[32]; for (int i = 0; i < 32; i++) r[i] = tip->hash[31 - i]; kw_hex_encode(r, 32, d, sizeof d); }
        printf("height %zu\ntip %s\n", s.count, d);
        /* The pair again, joined, because that is what kw new --birthday takes
           and retyping 64 hex characters off the line above is a way to record
           a birthday for a block that is not the one you meant. */
        if (tip) printf("birthday %zu:%s\n", s.count, d);
        kw_headerstore_free(&s);
        rc = 0;
    }
out:
    kw_peer_close(&p);
    return rc;
}

/* Report the confirmation status of an outpoint the caller names, watching the
   script it pays. Exits 0 if the outpoint is unspent (printing depth), 5 if it is
   unspent but an immature coinbase, which the chain will not let anyone spend yet
   and an orphaned block erases, 3 if it is not in the unspent set (unconfirmed or
   already spent), 1 on error. Lets a caller confirm a funding output to its own
   depth policy without trusting a claimed height. */
/* Ask a running kwd over its unix socket. Prints the reply text, returns its rc. */
/* A reply from a daemon or a filter source is someone else's bytes, and echoing
   them into an error message hands the terminal whatever they like. OSC 52 is
   the one that matters here: it replaces the clipboard, and on a wallet that
   means replacing an address a person is about to paste, which is worse than
   anything the reply could claim in words. Printable ascii and newline go
   through, everything else is shown as an escape so the text stays readable and
   carries no control sequence. */
static void put_untrusted(FILE *f, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\n' || (*p >= 0x20 && *p <= 0x7e)) fputc((int)*p, f);
        else fprintf(f, "\\x%02x", (unsigned)*p);
    }
}

/* Read a "0 from n" header then n lines of "height hex" from a kwd socket into
   (out). Returns how many headers landed, or -1 with a reason on stderr. The
   reply is read whole before parsing: these are small, and a line-at-a-time
   reader over a socket is a second thing to get wrong. */
static long cfheaders_from(const char *sock, uint32_t from, uint32_t count,
                           uint8_t *out, uint32_t *first)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { fprintf(stderr, "kw: socket\n"); return -1; }
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(sock) >= sizeof sa.sun_path) {
        fprintf(stderr, "kw: socket path is longer than %zu bytes\n", sizeof sa.sun_path - 1);
        close(fd); return -1;
    }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        fprintf(stderr, "kw: cannot reach daemon at %s\n", sock); close(fd); return -1;
    }
    /* The read below ends at EOF, so without this a source that answers and
       never closes holds the wallet forever. A filter source is someone else's
       machine and may be hostile; it does not get to decide how long kw waits. */
    struct timeval tv = { 20, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char req[128];
    int rn = snprintf(req, sizeof req, "cfheaders %u %u\n", from, count);
    if (rn <= 0 || write(fd, req, (size_t)rn) != rn) { close(fd); return -1; }

    /* a line is a height of up to 10 digits, a space, 64 hex and a newline */
    size_t cap = (size_t)count * 76 + 256, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); fprintf(stderr, "kw: out of memory\n"); return -1; }
    for (;;) {
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r <= 0) break;
        len += (size_t)r;
        if (len + 1 >= cap) break;
    }
    close(fd);
    buf[len] = '\0';
    if (!len) { free(buf); fprintf(stderr, "kw: no reply from %s\n", sock); return -1; }

    if (buf[0] != '0') {
        char *nl = strchr(buf, '\n'); if (nl) *nl = '\0';
        fprintf(stderr, "kw: %s refused: ", sock);
        put_untrusted(stderr, buf);
        fputc('\n', stderr);
        free(buf); return -1;
    }
    unsigned got_from = 0, got_n = 0;
    if (sscanf(buf, "0 %u %u", &got_from, &got_n) != 2 || got_n > count) {
        fprintf(stderr, "kw: %s sent a header line kw cannot read\n", sock);
        free(buf); return -1;
    }
    /* The range asked for, or nothing: a genuine anchored header from another
       height would otherwise pass as a check of this one. */
    if (got_from != from) {
        fprintf(stderr, "kw: %s was asked for headers from %u and answered from %u\n",
                sock, from, got_from);
        free(buf); return -1;
    }
    *first = got_from;

    char *line = strchr(buf, '\n');
    long n = 0;
    while (line && n < (long)got_n) {
        unsigned h = 0; char hex[80];
        if (sscanf(++line, "%u %79s", &h, hex) != 2) break;
        if (h != got_from + (unsigned)n || strlen(hex) != 64 ||
            !kw_hex_decode(hex, 64, out + n * 32, 32)) {
            fprintf(stderr, "kw: %s sent a bad header at %u\n", sock, h);
            free(buf); return -1;
        }
        /* stored big-endian on the wire, internal order in memory */
        for (int k = 0; k < 16; k++) {
            uint8_t t = out[n * 32 + k];
            out[n * 32 + k] = out[n * 32 + 31 - k];
            out[n * 32 + 31 - k] = t;
        }
        n++;
        line = strchr(line, '\n');
    }
    free(buf);
    if (n != (long)got_n) { fprintf(stderr, "kw: %s promised %u headers and sent %ld\n", sock, got_n, n); return -1; }
    return n;
}

/* A client does not have to accept whatever a stranger calls a filter. The
   store's own ceiling is 4 MiB, which is a sane bound for something this node
   built itself and an absurd one for something handed over a socket: a basic
   filter for a dogecoin block runs to tens of kilobytes. Anything past this is
   refused rather than buffered, and the range is capped so the whole reply fits
   a few megabytes. */
#define KW_CFCHECK_MAX_FILTER (64u << 10)
#define KW_CFCHECK_MAX_RANGE  64

/* Fetch "cffilters from count" and check each filter hashes into the chain that
   was served alongside it: header(i) = step(hash256(filter_i), header(i-1)).
   That binding is what makes a filter usable at all. The chain is anchored, so
   a filter that fits it is one the anchors vouch for; a filter that does not is
   a filter this node made up, whatever its chain says. (prev) is the header one
   below the range, which the caller has because it asked for one extra.
   Returns the number checked, or -1. */
static long cffilters_check(const char *sock, uint32_t from, uint32_t count,
                            const uint8_t *chain, const uint8_t prev[32])
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { fprintf(stderr, "kw: socket\n"); return -1; }
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(sock) >= sizeof sa.sun_path) {
        fprintf(stderr, "kw: socket path is longer than %zu bytes\n", sizeof sa.sun_path - 1);
        close(fd); return -1;
    }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        fprintf(stderr, "kw: cannot reach daemon at %s\n", sock); close(fd); return -1;
    }
    struct timeval tv = { 20, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char req[128];
    int rn = snprintf(req, sizeof req, "cffilters %u %u\n", from, count);
    if (rn <= 0 || write(fd, req, (size_t)rn) != rn) { close(fd); return -1; }

    /* A filter is at most KW_CFSTORE_MAX_FILTER bytes, so the reply is bounded
       and read whole: this is a check run by hand, not the sync path. */
    size_t cap = (size_t)count * (KW_CFCHECK_MAX_FILTER * 2 + 24) + 256, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); fprintf(stderr, "kw: out of memory\n"); return -1; }
    for (;;) {
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r <= 0) break;
        len += (size_t)r;
        if (len + 1 >= cap) break;
    }
    close(fd);
    buf[len] = '\0';
    if (!len || buf[0] != '0') {
        char *nl = strchr(buf, '\n'); if (nl) *nl = '\0';
        fprintf(stderr, "kw: %s refused filters: ", sock);
        put_untrusted(stderr, len ? buf : "(nothing)");
        fputc('\n', stderr);
        free(buf); return -1;
    }
    unsigned got_from = 0, got_n = 0;
    if (sscanf(buf, "0 %u %u", &got_from, &got_n) != 2 || got_from != from || got_n > count) {
        fprintf(stderr, "kw: %s sent a filter header line kw cannot read\n", sock);
        free(buf); return -1;
    }

    uint8_t cur[32];
    memcpy(cur, prev, 32);
    char *line = strchr(buf, '\n');
    long n = 0;
    uint8_t *fbuf = (uint8_t *)malloc(KW_CFCHECK_MAX_FILTER);
    if (!fbuf) { free(buf); fprintf(stderr, "kw: out of memory\n"); return -1; }

    while (line && n < (long)got_n) {
        unsigned h = 0;
        if (sscanf(++line, "%u ", &h) != 1) break;
        char *sp = strchr(line, ' ');
        if (!sp) break;
        char *end = strchr(sp + 1, '\n');
        size_t hexlen = end ? (size_t)(end - sp - 1) : strlen(sp + 1);
        if (h != from + (unsigned)n || hexlen % 2 ||
            hexlen / 2 > KW_CFCHECK_MAX_FILTER ||
            !kw_hex_decode(sp + 1, hexlen, fbuf, hexlen / 2)) {
            fprintf(stderr, "kw: %s sent a filter kw cannot read at %u\n", sock, h);
            free(fbuf); free(buf); return -1;
        }
        uint8_t fh[32], want[32];
        kw_hash256(fbuf, hexlen / 2, fh);
        kw_cf_header_step(fh, cur, want);
        if (memcmp(want, chain + n * 32, 32) != 0) {
            printf("  UNBOUND at %u: this filter is not the one the chain commits to\n", h);
            free(fbuf); free(buf); return -1;
        }
        memcpy(cur, chain + n * 32, 32);
        n++;
        line = end;
    }
    free(fbuf);
    free(buf);
    if (n != (long)got_n) {
        fprintf(stderr, "kw: %s promised %u filters and sent %ld\n", sock, got_n, n);
        return -1;
    }
    return n;
}

/* What makes a filter source checkable: the chain it serves has to agree with
   the anchors compiled in here, and where two sources are given, with each
   other. A single source that matches every anchor it covers is still only one
   source above the last one, and this says so rather than implying otherwise. */
/* The sidecar a byte-range slice arrives without. cfpull fetches bytes and
   verifies nothing by design, and koinu refuses a cache it cannot tie to a
   verified chain, so a slice is unservable until it has one. The base comes
   from an anchor this binary carries rather than from whoever served the
   bytes, which is why the slice has to begin one block after an anchor. */
static int cmd_cfbase(const kw_chainparams *cp, const char *filters_arg, long base)
{
    if (!filters_arg || base <= 1) { usage(); return 2; }
    if (base > 0xffffffffL) { fprintf(stderr, "kw: --filters-base is past any height\n"); return 2; }

    int r = kw_cfstore_sidecar_from_anchor(cp, filters_arg, (uint32_t)base);
    if (r == 0) {
        fprintf(stderr, "kw: this release carries no filter anchor at height %ld, so a "
                        "slice starting at %ld has nothing to hang from.\n",
                base - 1, base);
        /* Naming the nearest is the difference between a refusal and an
           instruction: the heights are not guessable from outside. */
        for (size_t k = 0; k < cp->ncfcheckpoints; k++) {
            uint32_t h = cp->cfcheckpoints[k].height;
            if ((long)h + 1 >= base || k + 1 == cp->ncfcheckpoints) {
                fprintf(stderr, "kw: the nearest usable --filters-base is %llu\n",
                        (unsigned long long)h + 1);
                break;
            }
        }
        return 1;
    }
    if (r < 0) {
        fprintf(stderr, "kw: %s is missing, empty or not a filter cache\n", filters_arg);
        return 1;
    }

    long n = kw_cfstore_count(filters_arg);
    printf("sidecar %s.fh\n", filters_arg);
    printf("base    the anchor at height %ld\n", base - 1);
    printf("covers  %ld filter(s), heights %ld to %ld\n", n, base, base + n - 1);
    printf("nothing here checked those filters. That is\n");
    printf("  kw cfcheck --daemon SOCK --since %ld --with-filters\n", base);
    return 0;
}

static int cmd_cfcheck(const kw_chainparams *cp, const char *sock_a, const char *sock_b,
                       long since, long count, int with_filters)
{
    if (!sock_a) { usage(); return 2; }
    if (since <= 0) {
        fprintf(stderr, "kw: cfcheck needs --since HEIGHT\n");
        return 2;
    }
    if (count <= 0 || count > 2000) count = 2000;
    /* With --with-filters the range is capped much lower: each entry is a filter
       rather than 32 bytes, and this reads a whole reply into memory. */
    if (with_filters && count > KW_CFCHECK_MAX_RANGE) count = KW_CFCHECK_MAX_RANGE;
    if (with_filters && since < 2) {
        fprintf(stderr, "kw: --with-filters needs --since 2 or higher, since the first "
                        "filter has to chain from the header below it\n");
        return 2;
    }

    uint8_t *a = (uint8_t *)malloc((size_t)count * 32);
    uint8_t *b = sock_b ? (uint8_t *)malloc((size_t)count * 32) : NULL;
    if (!a || (sock_b && !b)) { free(a); free(b); fprintf(stderr, "kw: out of memory\n"); return 1; }

    uint32_t fa = 0, fb = 0;
    long na = cfheaders_from(sock_a, (uint32_t)since, (uint32_t)count, a, &fa);
    if (na < 0) { free(a); free(b); return 1; }
    printf("%-28s %ld header(s) from %u\n", sock_a, na, fa);

    /* every anchor the range covers has to match, and an anchor that matches is
       worth more than any number of peers agreeing */
    int anchors = 0, bad = 0;
    for (long i = 0; i < na; i++) {
        uint32_t h = fa + (uint32_t)i;
        if (!kw_cf_anchor_ok(cp, h, a + i * 32)) {
            printf("  MISMATCH at %u against the compiled-in anchor\n", h);
            bad++;
        } else {
            /* kw_cf_anchor_ok is vacuously true where no anchor sits, so the
               table is consulted directly to tell "pinned" from "unexamined" */
            for (size_t k = 0; k < cp->ncfcheckpoints; k++)
                if (cp->cfcheckpoints[k].height == h) { anchors++; break; }
        }
    }
    if (bad) { free(a); free(b); return 1; }
    if (anchors) printf("  %d anchor(s) in range matched\n", anchors);
    else printf("  no anchor falls in this range, so nothing here is pinned\n");

    /* The filters themselves, bound to the chain just checked. One header below
       the range is fetched separately: the first filter chains from it, and
       without it the first link could be anything. */
    if (with_filters) {
        uint8_t prev[32];
        uint32_t pf = 0;
        if (cfheaders_from(sock_a, (uint32_t)since - 1, 1, prev, &pf) != 1) {
            fprintf(stderr, "kw: could not get the header below the range\n");
            free(a); free(b); return 1;
        }
        long fn = cffilters_check(sock_a, (uint32_t)since, (uint32_t)na, a, prev);
        if (fn < 0) { free(a); free(b); return 1; }
        printf("  %ld filter(s) hash into the chain they were served with\n", fn);
    }

    if (!sock_b) {
        printf("one source, so nothing compared its chain against another's; "
               "pass --daemon twice for that\n");
        free(a); free(b);
        return anchors ? 0 : 1;
    }

    long nb = cfheaders_from(sock_b, (uint32_t)since, (uint32_t)count, b, &fb);
    if (nb < 0) { free(a); free(b); return 1; }
    printf("%-28s %ld header(s) from %u\n", sock_b, nb, fb);

    long common = na < nb ? na : nb;
    for (long i = 0; i < common; i++) {
        if (memcmp(a + i * 32, b + i * 32, 32) != 0) {
            printf("  DIVERGE at %u: the two sources do not serve the same chain\n",
                   fa + (uint32_t)i);
            free(a); free(b);
            return 1;
        }
    }
    printf("  %ld header(s) agree across both\n", common);
    free(a); free(b);
    return 0;
}

static int outpoint_via_daemon(const char *sock, const char *watch, const char *op, long since)
{
    if (!watch || !op) { usage(); return 2; }
    /* kwd refuses a request with no since height, because 0 means every block
       since genesis on the unfiltered path and the whole filter cache on the
       other. Sending 0 on the client's behalf asked for exactly that and made
       the refusal unreachable through kw. */
    if (since < 0) {
        fprintf(stderr, "kw: --daemon needs --since HEIGHT; without one the daemon "
                        "would scan from genesis\n");
        return 2;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { fprintf(stderr, "kw: socket\n"); return 1; }
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(sock) >= sizeof sa.sun_path) {
        fprintf(stderr, "kw: socket path is longer than %zu bytes\n", sizeof sa.sun_path - 1);
        close(fd); return 1;
    }
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        fprintf(stderr, "kw: cannot reach daemon at %s\n", sock); close(fd); return 1;
    }
    /* One token each: a space or newline would shift kwd's fields. */
    if (!watch || !op || !*watch || !*op ||
        strpbrk(watch, " \t\r\n") || strpbrk(op, " \t\r\n")) {
        fprintf(stderr, "kw: bad --watch or --outpoint\n"); close(fd); return 2;
    }
    char req[512];
    int rn = snprintf(req, sizeof req, "outpoint %s %s %ld\n", watch, op, since);
    /* snprintf returns the untruncated length */
    if (rn <= 0 || rn >= (int)sizeof req) {
        fprintf(stderr, "kw: --watch or --outpoint is too long\n"); close(fd); return 2;
    }
    if (write(fd, req, (size_t)rn) != rn) { close(fd); return 1; }
    /* A daemon that accepts and never answers does not hold kw forever. */
    struct timeval tv = { 150, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char rep[256]; ssize_t r = read(fd, rep, sizeof rep - 1); close(fd);
    if (r <= 0) { fprintf(stderr, "kw: no reply from daemon\n"); return 1; }
    rep[r] = '\0';
    /* "<digit> text": atoi read a reply with no code as 0, which is "unspent". */
    if (rep[0] < '0' || rep[0] > '9' || rep[1] != ' ') {
        fprintf(stderr, "kw: daemon sent a reply kw cannot read\n"); return 1;
    }
    int rc = rep[0] - '0';
    char *sp = strchr(rep, ' ');
    put_untrusted(stdout, sp ? sp + 1 : rep);  /* reply text carries its own newline */
    return rc;
}

static int cmd_outpoint(const kw_chainparams *cp, const char *watch_arg, const char *outpoint_arg,
                        const char *node, int port, int tor, int use_cf,
                        const char *headers_path, const char *filters_path, long since,
                        const char *daemon_sock, int peers, int validate_pow)
{
    if (daemon_sock) return outpoint_via_daemon(daemon_sock, watch_arg, outpoint_arg, since);
    if (!watch_arg || !outpoint_arg || !node) { usage(); return 2; }
    if (port <= 0) port = cp->p2p_port;

    uint8_t spk[64]; size_t spklen = 0;
    if (addr_to_spk(cp, watch_arg, spk, &spklen)) { /* an address */ }
    else {
        size_t hl = strlen(watch_arg);
        if (hl < 2 || hl > 128 || hl % 2 || !kw_hex_decode(watch_arg, hl, spk, hl / 2)) {
            fprintf(stderr, "kw: --watch must be an address or scriptPubKey hex\n"); return 1;
        }
        spklen = hl / 2;
    }

    uint8_t txint[32];
    uint32_t vout = 0;
    if (!parse_outpoint(outpoint_arg, "--outpoint", txint, &vout)) return 1;

    kw_watchset *ws = kw_watchset_new();
    if (!ws) { fprintf(stderr, "kw: out of memory\n"); return 1; }
    kw_watchset_add(ws, spk, spklen);
    want_trace = 1;
    node = headers_parallel_fill(cp, node, port, tor, peers, headers_path, validate_pow);
    headers_preload(cp, headers_path, validate_pow);
    kw_peer p;
    int conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
                   : kw_peer_connect(&p, cp, node, port, 15);
    if (!conn) { fprintf(stderr, "kw: connect to %s:%d failed\n", node, port); kw_watchset_free(ws); return 1; }

    int rc = 1;
    kw_utxoset *us = NULL; int have_us = 0;
    size_t tipheight = 0;
    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto out; }

    kw_headerstore s; headers_open(&s, cp, headers_path, validate_pow);
    /* quiet: a caller parses this command's one line of stdout, so the sync reports
       nothing there. A refusal still goes to stderr and the exit code. */
    long nh = headers_sync(&s, cp, &p, node, port, tor, validate_pow, headers_path, 1);
    if (nh < 0) { fprintf(stderr, "kw: header sync failed\n"); kw_headerstore_free(&s); goto out; }
    tipheight = s.count;

    if (since >= 0) {
        /* range: test filters over [since, tip] and report the outpoint's
           creation and spend seen there. requires the filter cache. */
        /* Filters narrow the range to the blocks worth fetching. Without them the
           whole range is fetched, which is why this needs a --since that bounds it
           and why it is not offered for the unbounded scan below. */
        const char *fp = (use_cf && filters_path) ? filters_path : NULL;
        /* kw_query_outpoint_range bounds the unfiltered span itself, and names
           the count when it refuses. Nothing to check here. */
        kw_outpoint_result r;
        int ok = kw_query_outpoint_range(&p, &s, fp, 1, spk, spklen, txint, vout, (uint32_t)since, &r);
        kw_headerstore_free(&s);
        if (ok != 1) { fprintf(stderr, "kw: filter/block scan failed\n"); goto out; }
        if (r.status == 1) { printf("spent at height %ld depth %ld\n", r.height, r.tipheight - r.height + 1); rc = 3; }
        else if (r.status == 0) {
            long depth = r.tipheight - r.height + 1;
            /* A coinbase is not an ordinary payment: the chain refuses to let it
               be spent until it is mature, and an orphaned block erases it rather
               than returning it to a mempool. Said plainly, and with its own exit
               code, so a backend cannot read it as a payment that has landed. */
            int immature = r.coinbase &&
                           (uint32_t)depth < kw_coinbase_maturity(cp, (uint32_t)r.height);
            printf("unspent%s height %ld depth %ld value %llu koinu%s\n",
                   immature ? " but immature" : "", r.height, depth,
                   (unsigned long long)r.value,
                   r.coinbase ? " (coinbase)" : "");
            rc = immature ? 5 : 0;
        }
        else { printf("not seen since %ld\n", since); rc = 4; }
        goto out;
    }

    /* full scan: build the utxo set from the whole chain and test membership */
    us = kw_utxoset_new();
    if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    have_us = 1;
    {
        long nb = (use_cf && filters_path) ? kw_cf_scan_cached(&p, &s, us, ws, 1, filters_path)
                : use_cf ? kw_cf_sync(&p, &s, us, ws, 1) : kw_spv_sync_blocks(&p, &s, us, ws, 1);
        kw_headerstore_free(&s);
        if (nb < 0) { fprintf(stderr, "kw: %s sync failed\n", use_cf ? "filter" : "block"); goto out; }
    }
    {
        const kw_utxo *found = NULL;
        for (size_t u = 0; u < kw_utxoset_count(us); u++) {
            const kw_utxo *c = kw_utxoset_at(us, u);
            if (c->vout == vout && memcmp(c->txid, txint, 32) == 0) { found = c; break; }
        }
        if (found) {
            long depth = (long)tipheight - (long)found->height + 1;
            int immature = !kw_utxo_mature(cp, found, (uint32_t)tipheight);
            printf("unspent%s height %u depth %ld value %llu koinu%s\n",
                   immature ? " but immature" : "", found->height, depth,
                   (unsigned long long)found->value,
                   found->coinbase ? " (coinbase)" : "");
            rc = immature ? 5 : 0;
        } else {
            printf("not found (unconfirmed or already spent)\n");
            rc = 3;
        }
    }
out:
    if (have_us) kw_utxoset_free(us);
    kw_peer_close(&p);
    kw_watchset_free(ws);
    return rc;
}

/* Read non-secret text from @FILE, stdin ("-"), or the argument itself. */
static char *read_text(const char *arg)
{
    if (!arg) return NULL;
    if (arg[0] == '@' || !strcmp(arg, "-")) {
        FILE *f = (arg[0] == '@') ? fopen(arg + 1, "r") : stdin;
        if (!f) return NULL;
        char *l = NULL; size_t c = 0; ssize_t n = getline(&l, &c, f);
        if (arg[0] == '@') fclose(f);
        if (n < 0) { free(l); return NULL; }
        chomp(l);
        return l;
    }
    return strdup(arg);
}

/* Broadcast a raw transaction and confirm the peer took it: send the tx, then
   ask for it back by txid. A returned tx means it is in the peer's mempool; a
   notfound or reject means it was refused. */
/* koinu to a DOGE string. cli/kwui.c has the same six lines, as it does for
   parse_doge: display formatting, not policy, so it is left alone. */
static void fmt_doge(uint64_t v, char *out, size_t cap)
{
    snprintf(out, cap, "%llu.%08llu", (unsigned long long)(v / 100000000ULL),
             (unsigned long long)(v % 100000000ULL));
}

/* A scriptPubKey back to the address it pays, which is the reverse of addr_to_spk
   above. Returns 0 for anything that is not p2pkh or p2sh, and the caller says so
   rather than pretending it knows where the money went. */
/* The twenty bytes a p2pkh script pays, or NULL where this is not one.

   Its own function because two places needed the answer and asked it two ways:
   spk_to_addr tested the five opcode bytes, and the "is this output mine" tests
   checked the length and the twenty bytes alone. An OP_RETURN with one 23-byte
   push is also 25 bytes with those twenty at offset 3, so one line printed
   "mine ... (this wallet, m/44'/1'/0'/1/0)" beside "an unrecognised script" for
   999 DOGE being burned, and signed it. Anything reading "out N mine" to decide
   what leaves the wallet believed the change was still change.

   One function so the two halves of that line cannot disagree again. */
static const uint8_t *p2pkh_hash160(const uint8_t *spk, size_t len)
{
    if (len != 25) return NULL;
    if (spk[0] != 0x76 || spk[1] != 0xa9 || spk[2] != 0x14) return NULL;
    if (spk[23] != 0x88 || spk[24] != 0xac) return NULL;
    return spk + 3;
}

static int spk_to_addr(const kw_chainparams *cp, const uint8_t *spk, size_t len,
                       char *out, size_t outcap)
{
    uint8_t pay[21];
    const uint8_t *h = p2pkh_hash160(spk, len);
    if (h) {
        pay[0] = cp->p2pkh;
        memcpy(pay + 1, h, 20);
    } else if (len == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87) {
        pay[0] = cp->p2sh;
        memcpy(pay + 1, spk + 2, 20);
    } else {
        return 0;
    }
    return kw_base58check_encode(pay, sizeof pay, out, outcap) != 0;
}

/* Show what is about to be broadcast. A raw transaction is opaque hex, and the one
   way left to lose money by typing is to broadcast the wrong one, so this decodes it
   and names every destination before anything goes on the wire. Returns 0 if the
   bytes are not a transaction at all, which is itself worth refusing. */
/* What a transaction pays, to (out). cosign writes it to stderr so a caller
   still reads one signature on stdout, and (txidhex) may be NULL where the
   caller has not computed one. */
static int show_tx_to(FILE *out, const kw_chainparams *cp, const uint8_t *raw, size_t rawlen,
                      const char *txidhex)
{
    kw_tx *tx = kw_tx_new();
    size_t used;
    if (!tx) { fprintf(stderr, "kw: out of memory\n"); return 0; }
    used = kw_tx_parse(raw, rawlen, tx);
    if (!used) {
        fprintf(stderr, "kw: --tx does not decode as a transaction, refusing to "
                        "broadcast %zu bytes blind\n", rawlen);
        kw_tx_free(tx);
        return 0;
    }
    /* Not a warning: the txid is the hash of the transaction, so bytes after it
       mean the number this prints and reports as broadcast is not the
       transaction's, while the node sees and relays only the transaction. */
    if (used != rawlen) {
        fprintf(stderr, "kw: %zu bytes trail the transaction, so this is not one "
                        "transaction and its txid is not what it looks like\n",
                rawlen - used);
        kw_tx_free(tx);
        return 0;
    }

    if (txidhex) fprintf(out, "txid    %s\n", txidhex);
    fprintf(out, "size    %zu bytes, %zu input(s), %zu output(s)\n", rawlen,
            kw_tx_nin(tx), kw_tx_nout(tx));

    for (size_t i = 0; i < kw_tx_nin(tx); i++) {
        uint8_t prevout[32], d[32];
        uint32_t vout = 0;
        char h[65];
        if (!kw_tx_input_prevout(tx, i, prevout, &vout)) continue;
        for (int k = 0; k < 32; k++) d[k] = prevout[31 - k];
        kw_hex_encode(d, 32, h, sizeof h);
        fprintf(out, "spends  %s:%u\n", h, vout);
    }

    uint64_t total = 0;
    for (size_t i = 0; i < kw_tx_nout(tx); i++) {
        uint64_t value = 0;
        const uint8_t *spk = NULL;
        size_t spklen = 0;
        char addr[128];
        char amt[32];
        if (!kw_tx_output(tx, i, &value, &spk, &spklen)) continue;
        total += value;
        fmt_doge(value, amt, sizeof amt);
        if (spk_to_addr(cp, spk, spklen, addr, sizeof addr))
            fprintf(out, "pays    %s DOGE to %s\n", amt, addr);
        else {
            char hex[2 * KW_TX_SCRIPT_MAX + 1];
            kw_hex_encode(spk, spklen, hex, sizeof hex);
            fprintf(out, "pays    %s DOGE to an unrecognised script: %s\n", amt, hex);
        }
    }
    char t[32];
    fmt_doge(total, t, sizeof t);
    fprintf(out, "total   %s DOGE out; the fee is the inputs less this, which the "
           "transaction does not carry\n", t);
    kw_tx_free(tx);
    return 1;
}

static int show_tx(const kw_chainparams *cp, const uint8_t *raw, size_t rawlen,
                   const char *txidhex)
{
    return show_tx_to(stdout, cp, raw, rawlen, txidhex);
}

/* How long send waits for the node to list the transaction. The answer comes on
   the node's inventory timer, averaging five seconds inbound, so this is the
   tail of that draw rather than a round number. */
#define KW_SEND_PROBE_SECONDS 40
#define KW_SEND_INV_GRACE_SECONDS 2

/* How long to wait for a reject from a node that cannot be asked what it holds.
   Core sends one as it processes the transaction, so this is short. */
#define KW_SEND_REJECT_SECONDS 5

/* One peer, start to finish: connect, hand over the transaction, and find out
   whether it took it. Lifted out of cmd_send unchanged so that broadcasting to
   several peers is a loop rather than a second copy of a probe that was tuned
   against a real node. Returns what cmd_send used to: 0 held, 1 rejected or
   failed, 4 sent but unacknowledged. */
static int send_to_peer(const kw_chainparams *cp, const char *node, int port, int tor,
                        const uint8_t *raw, size_t rawlen, const uint8_t txid[32],
                        const char *txidhex)
{
    kw_peer p;
    int conn = tor ? kw_peer_connect_socks5(&p, cp, node, port, 15, "127.0.0.1", 9050)
                   : kw_peer_connect(&p, cp, node, port, 10);
    if (!conn) { fprintf(stderr, "kw: connect to %s:%d failed\n", node, port); return 1; }

    int rc = 1;
    /* ask for relay, or the node will not serve the transaction back and there is
       no acknowledgement to be had */
    p.relay = 1;
    if (!kw_peer_handshake(&p, 0)) { fprintf(stderr, "kw: handshake failed\n"); goto out; }
    if (!kw_peer_send(&p, "tx", raw, rawlen)) { fprintf(stderr, "kw: send failed\n"); goto out; }

    /* p2p has no positive accept ack, and silence is not acceptance: core sends no
       reject for an orphan, nor for a transaction already in recentRejects, so
       both looked like a broadcast. BIP35 is the probe that works: a node serves a
       mempool transaction only to a peer that asked for the mempool, and answers
       with an inv of what it holds. Our txid in that inv is the acknowledgement
       the protocol otherwise lacks; nothing matching is reported as unknown. */
    uint8_t txint[32];
    for (int i = 0; i < 32; i++) txint[i] = txid[i];

    /* A node run with -peerbloomfilters=0 does not answer a mempool request: it
       disconnects the peer that sends one, so the probe produced "unknown" for
       every transaction it had just accepted. The service bit says so before the
       request is made, and there is no acknowledgement to be had from such a
       node: say which it is rather than reporting it as not held. */
    int can_ask = (p.peer_services & KW_NODE_BLOOM) != 0;
    if (can_ask && !kw_peer_send(&p, "mempool", NULL, 0)) {
        fprintf(stderr, "kw: could not ask the node what it holds\n");
        goto out;
    }

    /* A node answers the mempool request on its own inventory timer, which is a
       poisson draw averaging five seconds for an inbound peer, so the inv for a
       transaction it accepted arrives whenever it arrives: measured at 1.1, 2.0,
       3.3 and 5.9 seconds against 1.14.9. One ten-second socket timeout ended
       the probe, which reported a relayed transaction as unknown about one send
       in eight. Wait out the draw, and keep the deadline off the socket timeout
       so a peer that hangs up still ends it. */
    struct timespec probe0, last_inv;
    int saw_inv = 0, said_waiting = 0, skipped = 0;
    clock_gettime(CLOCK_MONOTONIC, &probe0);
    last_inv = probe0;
    for (;;) {
        char cmd[13]; const uint8_t *pl = NULL; size_t pn = 0;
        int r = kw_peer_recv(&p, cmd, &pl, &pn);
        if (r == 0 && p.timed_out) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long total = now.tv_sec - probe0.tv_sec;
            long since_inv = now.tv_sec - last_inv.tv_sec;
            /* The absolute bound holds whatever arrives, so a node inv'ing on a
               timer of its own cannot hold this open by resetting the grace. */
            if (!can_ask) {
                if (total < KW_SEND_REJECT_SECONDS) continue;
            } else if (total < KW_SEND_PROBE_SECONDS &&
                       (!saw_inv || since_inv < KW_SEND_INV_GRACE_SECONDS)) {
                if (!said_waiting++)
                    fprintf(stderr, "kw: sent; waiting up to %ds for the node's "
                                    "inventory tick to say whether it holds it\n",
                            KW_SEND_PROBE_SECONDS);
                continue;
            }
        }
        if (r != 1) {
            if (can_ask)
                printf("unknown: %s (no reject, and the node does not list it in its "
                       "mempool; an orphan or a repeat looks like this)\n", txidhex);
            else
                printf("sent: %s (no reject arrived, and this node serves no mempool "
                       "request, so it cannot be asked\n  whether it holds it; run it "
                       "with -peerbloomfilters=1, or broadcast through a node that "
                       "does)\n", txidhex);
            rc = 4;
            break;
        }
        /* a peer pinging inside every timeout window keeps this loop fed without
           ever answering, which the deadline alone does not stop cheaply */
        if (++skipped > KW_PEER_MAX_SKIP) {
            printf("unknown: %s (the node sent %d messages without answering what it "
                   "holds)\n", txidhex, skipped);
            rc = 4;
            break;
        }
        if (!strcmp(cmd, "ping")) { kw_peer_pong(&p, pl, pn); continue; }
        if (!strcmp(cmd, "inv")) {
            /* count, then (4-byte type, 32-byte hash) each */
            size_t o = 0;
            uint64_t n = 0;
            if (o < pn) {
                uint8_t t = pl[o++];
                if (t < 0xfd) n = t;
                else {
                    int w = t == 0xfd ? 2 : t == 0xfe ? 4 : 8;
                    if (o + (size_t)w <= pn) {
                        for (int i = 0; i < w; i++) n |= (uint64_t)pl[o + i] << (8 * i);
                        o += (size_t)w;
                    }
                }
            }
            int found = 0;
            for (uint64_t i = 0; i < n && o + 36 <= pn && !found; i++, o += 36) {
                uint32_t type = (uint32_t)pl[o] | (uint32_t)pl[o + 1] << 8 |
                                (uint32_t)pl[o + 2] << 16 | (uint32_t)pl[o + 3] << 24;
                if (type == KW_INV_MSG_TX && memcmp(pl + o + 4, txint, 32) == 0) found = 1;
            }
            if (found) {
                printf("broadcast: %s (the node lists it in its mempool)\n", txidhex);
                rc = 0;
                break;
            }
            /* The node answers a mempool request with everything it holds, in
               one tick and in back-to-back invs, so an inv without our txid in
               it means the dump has started without us. Stop waiting out the
               timer the first message buys, rather than the whole draw. */
            saw_inv = 1;
            clock_gettime(CLOCK_MONOTONIC, &last_inv);
            continue;
        }
        if (!strcmp(cmd, "ping")) { kw_peer_pong(&p, pl, pn); continue; }
        if (!strcmp(cmd, "reject")) {
            char reason[128] = "";
            size_t o = 0;                          /* reject: message, ccode, reason, [data] */
            if (o < pn) { uint8_t ml = pl[o++]; o += ml; }      /* skip the command varstr */
            if (o < pn) o++;                                    /* skip ccode */
            /* Filter as we copy: this is a peer's string and it lands on a live
               terminal, where an escape sequence is executed rather than printed. */
            if (o < pn) {
                uint8_t rl = pl[o++];
                if (rl < sizeof reason && o + rl <= pn) {
                    for (uint8_t i = 0; i < rl; i++) {
                        unsigned char ch = pl[o + i];
                        reason[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
                    }
                    reason[rl] = 0;
                }
            }
            fprintf(stderr, "rejected: %s%s%s\n", txidhex, reason[0] ? " - " : "", reason);
            rc = 1; break;
        }
        /* inv, addr, sendheaders, etc: keep waiting for a possible reject */
    }
out:
    kw_peer_close(&p);
    return rc;
}

static int cmd_send(const kw_chainparams *cp, const char *tx_arg, const char *node,
                    int port, int tor, int assume_yes)
{
    if (!tx_arg || !node) { usage(); return 2; }
    if (port <= 0) port = cp->p2p_port;

    char *txt = read_text(tx_arg);
    if (!txt) { fprintf(stderr, "kw: cannot read --tx\n"); return 1; }
    size_t hexlen = strlen(txt);
    static uint8_t raw[16384];
    if (hexlen == 0 || hexlen % 2 || hexlen / 2 > sizeof raw || !kw_hex_decode(txt, hexlen, raw, hexlen / 2)) {
        fprintf(stderr, "kw: --tx is not valid hex\n"); free(txt); return 1;
    }
    size_t rawlen = hexlen / 2;
    free(txt);

    uint8_t txid[32], disp[32];
    kw_hash256(raw, rawlen, txid);
    for (int i = 0; i < 32; i++) disp[i] = txid[31 - i];
    char txidhex[65]; kw_hex_encode(disp, 32, txidhex, sizeof txidhex);

    if (!show_tx(cp, raw, rawlen, txidhex)) return 1;

    /* --tx - has already eaten stdin, and a pipe cannot answer, so a script has to
       say --yes rather than have the prompt silently skipped for it. Exits 2, the
       usage code: a caller reads the code, and a missing flag is not the same
       answer as a node that refused the transaction. */
    if (!assume_yes) {
        int from_stdin = (tx_arg[0] == '-' && tx_arg[1] == '\0');
        if (from_stdin || !isatty(STDIN_FILENO)) {
            fprintf(stderr, "kw: refusing to broadcast without a confirmation; "
                            "pass --yes\n");
            return 2;
        }
        if (g_nnodes > 1) printf("broadcast to %d peers? type yes: ", g_nnodes);
        else              printf("broadcast to %s:%d? type yes: ", node, port);
        fflush(stdout);
        char answer[16] = "";
        if (!fgets(answer, sizeof answer, stdin)) return 1;
        answer[strcspn(answer, "\r\n")] = '\0';
        if (strcmp(answer, "yes") != 0) { fprintf(stderr, "kw: not broadcast\n"); return 1; }
    }

    /* Every --node given, not just the last. A transaction reaches the network
       through whichever peer relays it first, so one unlucky peer should not be
       the whole broadcast, and a wallet that tells exactly one node what it is
       spending has also told it who is spending. */
    int held = 0, refused = 0, unknown = 0;
    for (int i = 0; i < (g_nnodes ? g_nnodes : 1); i++) {
        const char *n = g_nnodes ? g_nodes[i] : node;
        if (g_nnodes > 1) printf("-- %s:%d\n", n, port);
        int r = send_to_peer(cp, n, port, tor, raw, rawlen, txid, txidhex);
        if (r == 0) held++;
        else if (r == 4) unknown++;
        else refused++;
    }

    if (g_nnodes > 1)
        printf("%d of %d peer(s) hold it, %d unacknowledged, %d refused\n",
               held, g_nnodes, unknown, refused);

    /* One peer holding it is a broadcast; a reject from any peer is the network
       saying no and outranks silence from the others. */
    if (held) return 0;
    if (refused) return 1;
    return 4;
}

/* Co-sign one input of a P2SH multisig spend. Prints this key's signature for
   the counterparty to assemble; with --finish combines the provided signatures
   with ours into the completed transaction. */
/* Decode a hex argument (inline, @FILE or -) into (out). Returns the length, or
   0 with the reason printed. */
static size_t read_hex_arg(const char *arg, const char *what, uint8_t *out, size_t cap)
{
    char *txt = read_text(arg);
    if (!txt) { fprintf(stderr, "kw: cannot read %s\n", what); return 0; }
    size_t hl = strlen(txt), n = hl / 2;
    int ok = hl && !(hl % 2) && n <= cap && kw_hex_decode(txt, hl, out, n);
    free(txt);
    if (!ok) { fprintf(stderr, "kw: %s is not valid hex\n", what); return 0; }
    return n;
}

/* The same, into memory sized from the input rather than into a fixed buffer.
   The caller frees it. (*len) is the byte count on success.

   A psbt carries the whole transaction behind each input, the utxo set takes
   one up to KW_UTXO_PREVTX_MAX, and a node relays a transaction of 100 kB, so a
   32 KiB buffer refused coins that kw scan had found and kw sign could spend. A
   larger fixed number moves that wall instead of removing it.

   Still bounded, because this reads a file somebody else may have written:
   KW_HEXARG_MAX is far above anything the chain will carry and far below
   anything that is a memory problem. */
#define KW_HEXARG_MAX (8u * 1024u * 1024u)
static uint8_t *read_hex_alloc(const char *arg, const char *what, size_t *len)
{
    char *txt = read_text(arg);
    if (!txt) { fprintf(stderr, "kw: cannot read %s\n", what); return NULL; }
    size_t hl = strlen(txt), n = hl / 2;
    if (n > KW_HEXARG_MAX) {
        free(txt);
        /* Named for what it is. The fixed buffer this replaces reported a size
           it could not take as "not valid hex", which sends somebody to check
           bytes that were fine. */
        fprintf(stderr, "kw: %s is %zu bytes, past the %u this reads\n",
                what, n, KW_HEXARG_MAX);
        return NULL;
    }
    if (!hl || (hl % 2)) {
        free(txt);
        fprintf(stderr, "kw: %s is not valid hex\n", what);
        return NULL;
    }
    uint8_t *out = (uint8_t *)malloc(n);
    int ok = out && kw_hex_decode(txt, hl, out, n);
    free(txt);
    if (!ok) { free(out); fprintf(stderr, "kw: %s is not valid hex\n", what); return NULL; }
    *len = n;
    return out;
}

/* A psbt as hex, in memory sized by asking the serializer first. The caller
   frees it. */
static char *psbt_hex(const kw_psbt *p)
{
    size_t n = kw_psbt_serialize(p, NULL, 0);
    if (!n) return NULL;
    uint8_t *raw = (uint8_t *)malloc(n);
    if (!raw) return NULL;
    if (kw_psbt_serialize(p, raw, n) != n) { free(raw); return NULL; }
    char *hex = (char *)malloc(n * 2 + 1);
    if (hex) kw_hex_encode(raw, n, hex, n * 2 + 1);
    kw_secure_zero(raw, n);
    free(raw);
    return hex;
}

/* The two transactions are passed in rather than opened here: cosign refuses on
   nineteen paths, and a handle allocated inside would have to be released on
   every one of them. */
/* One decision, kw_script_cosignable, with the reason worked out only so the
   refusal can name it. Keeping the checks inline in two commands meant the
   library and the cli could drift on what co-signable means.

   The refusal names the shape rather than the key count, because the key count
   is no longer the reason and telling somebody their branching redeem has a key
   problem sends them to look in the wrong place. "the redeem script" rather
   than "--redeem": the psbt path may be judging one the psbt carried, where no
   --redeem was passed at all. */
static int cosign_script_ok(const uint8_t *redeem, size_t rl, const uint8_t pub[33])
{
    int m = 0, n = 0;
    uint8_t keys[16][33];

    if (kw_script_cosignable(redeem, rl, pub)) return 1;

    if (!kw_script_multisig_parse(redeem, rl, &m, keys, &n)) {
        fprintf(stderr, "kw: the redeem script is not a canonical m-of-n multisig, so "
                        "nothing here can tell\n    whether it still needs another "
                        "signature. A branching script may have a branch\n    this key "
                        "takes alone. Co-signing accepts canonical multisig only; sign a\n"
                        "    custom script through the library if you have read every "
                        "branch yourself\n");
    } else if (m < 2) {
        fprintf(stderr, "kw: the redeem script is a %d-of-%d, so one signature spends it; "
                        "signing it is a\n    spend rather than a co-signature\n", m, n);
    } else {
        int dup = 0;
        for (int i = 0; i < n && !dup; i++)
            for (int j = 0; j < i; j++)
                if (memcmp(keys[i], keys[j], 33) == 0) { dup = 1; break; }
        if (dup)
            fprintf(stderr, "kw: the redeem script is a %d-of-%d that repeats a key, so one "
                            "signature can fill\n    two of its slots and this key spends "
                            "it alone\n", m, n);
        else
            fprintf(stderr, "kw: the redeem script does not name this key, so signing it "
                            "would not be a\n    co-signature\n");
    }
    return 0;
}

static int cosign_run(const kw_chainparams *cp, const char *tx_arg, const char *redeem_arg,
                      const char *utxo_arg, const char *wif_arg, int vin,
                      const char **sig_args, int nsigs, int finish,
                      kw_tx *tx, kw_tx *prev)
{
    if (!tx_arg || !redeem_arg) { usage(); return 2; }
    if (vin < 0) vin = 0;                      /* cosign works on one input */

    char *txt = read_text(tx_arg);
    if (!txt) { fprintf(stderr, "kw: cannot read --tx\n"); return 1; }
    size_t hexlen = strlen(txt);
    uint8_t raw[16384];
    if (hexlen == 0 || hexlen % 2 || hexlen / 2 > sizeof raw || !kw_hex_decode(txt, hexlen, raw, hexlen / 2)) {
        fprintf(stderr, "kw: --tx is not valid hex\n"); free(txt); return 1;
    }
    size_t rawlen = hexlen / 2;
    free(txt);

    if (kw_tx_parse(raw, rawlen, tx) != rawlen) {
        fprintf(stderr, "kw: --tx is not a transaction\n"); return 1;
    }
    if (vin < 0 || (size_t)vin >= kw_tx_nin(tx)) { fprintf(stderr, "kw: no input %d\n", vin); return 1; }

    uint8_t redeem[520]; size_t rhexlen = strlen(redeem_arg), rl = rhexlen / 2;
    if (!rhexlen || rhexlen % 2 || rl > sizeof redeem ||
        !kw_hex_decode(redeem_arg, rhexlen, redeem, rl)) {
        fprintf(stderr, "kw: --redeem is not valid hex\n"); return 1;
    }

    uint8_t sk[32]; int comp = 0;
    kw_secure_keep(sk, sizeof sk);
    if (!wif_decode(cp, wif_arg, sk, &comp)) { kw_secure_forget(sk, sizeof sk); return 1; }

    /* The script has to name this key, and naming it is not enough. A p2pk
       script, <pub> OP_CHECKSIG, contains the pushed key, so asking only whether
       the key appears let --redeem be set to the p2pk scriptPubKey of a coin
       this key holds: the "cosignature" is then a complete spend of that coin to
       wherever --tx pays, and the counterparty already has the pubkey. Core's
       own generate pays p2pk, so a dumpprivkey'd mining key is exactly the
       external wif this command takes.

       So the script must spend with more than this key: either it parses as a
       multisig demanding m of n, or it is longer than one key and a checksig,
       which is what a payment channel's branching redeem looks like. */
    uint8_t mypub[33];
    if (!kw_ec_pubkey(sk, mypub)) {
        kw_secure_forget(sk, sizeof sk);
        fprintf(stderr, "kw: cannot derive the public key for that wif\n");
        return 1;
    }
    if (!cosign_script_ok(redeem, rl, mypub)) {
        kw_secure_forget(sk, sizeof sk);
        return 1;
    }

    /* The coin being spent, which binds the script to what it is locked to. psbt
       sign requires it for the same reason and cosign left it optional, so a
       script that passed the checks above could still be signed against a coin
       it does not lock. */
    if (!utxo_arg) {
        kw_secure_forget(sk, sizeof sk);
        fprintf(stderr, "kw: cosign needs --utxo, the raw transaction holding the coin "
                        "being spent;\n    without it nothing ties --redeem to that coin\n");
        return 1;
    }
    {
        uint8_t prevraw[16384];
        size_t pn = read_hex_arg(utxo_arg, "--utxo", prevraw, sizeof prevraw);
        uint8_t pid[32], want[23];
        size_t wl = kw_script_p2sh(redeem, rl, want);
        uint32_t n = 0;
        kw_tx_input_prevout(tx, (size_t)vin, NULL, &n);
        /* The one output this spends, not the whole of a transaction somebody
           else built. A 2-of-2 funded as one of forty outputs had no second
           path at all: kw sign cannot spend it either, since the script is not
           a single key's. */
        uint8_t psc[KW_TX_SCRIPT_MAX];
        size_t psl = 0;
        int got_out = pn && kw_tx_output_at(prevraw, pn, n, NULL, psc, sizeof psc, &psl);
        if (!pn) {
            kw_secure_forget(sk, sizeof sk);
            fprintf(stderr, "kw: --utxo is not a transaction\n"); return 1;
        }
        uint8_t want_id[32];
        kw_tx_input_prevout(tx, (size_t)vin, want_id, NULL);
        kw_hash256(prevraw, pn, pid);
        if (memcmp(pid, want_id, 32) != 0 || !got_out ||
            !wl || psl != wl || memcmp(psc, want, wl) != 0) {
            kw_secure_forget(sk, sizeof sk);
            fprintf(stderr, "kw: --utxo is not the coin input %d spends, or it does not pay "
                            "p2sh(--redeem)\n", vin);
            return 1;
        }
    }

    /* --finish needs an m-of-n script, and that was checked after the signature
       was made: a caller passing --finish with a script it cannot assemble got
       the key used first and the refusal second. */
    int m = 0, n = 0; uint8_t keys[16][33];
    if (finish && !kw_script_multisig_parse(redeem, rl, &m, keys, &n)) {
        kw_secure_forget(sk, sizeof sk);
        fprintf(stderr, "kw: --finish needs an m-of-n --redeem; without it kw prints this\n"
                        "    key's signature and the caller assembles the scriptSig\n");
        return 1;
    }
    if (finish && nsigs + 1 != m) {
        kw_secure_forget(sk, sizeof sk);
        fprintf(stderr, "kw: have %d signatures, need %d\n", nsigs + 1, m);
        return 1;
    }

    /* what is being signed, on stderr so a caller still reads one signature on
       stdout: cosign printed nothing about the transaction at all */
    show_tx_to(stderr, cp, raw, rawlen, NULL);

    uint8_t mysig[KW_EC_SIG_DER_MAX + 1]; size_t mylen = sizeof mysig;
    int ok = kw_tx_signature(tx, (size_t)vin, sk, redeem, rl, KW_SIGHASH_ALL, mysig, &mylen);
    kw_secure_forget(sk, sizeof sk);
    if (!ok) { fprintf(stderr, "kw: sign failed\n"); return 1; }

    if (!finish) {
        char hex[160];
        kw_hex_encode(mysig, mylen, hex, sizeof hex);
        printf("%s\n", hex);
        return 0;
    }


    uint8_t sigbuf[16][KW_EC_SIG_DER_MAX + 1]; size_t sblen[16];
    for (int i = 0; i < nsigs; i++) {
        size_t hl = strlen(sig_args[i]);
        if (!hl || hl % 2 || hl / 2 > sizeof sigbuf[i] ||
            !kw_hex_decode(sig_args[i], hl, sigbuf[i], hl / 2)) {
            fprintf(stderr, "kw: --sig is not valid hex\n"); return 1;
        }
        sblen[i] = hl / 2;
        if (sblen[i] < 9 || sigbuf[i][sblen[i] - 1] != KW_SIGHASH_ALL) {
            fprintf(stderr, "kw: --sig is not a SIGHASH_ALL signature\n"); return 1;
        }
    }
    memcpy(sigbuf[nsigs], mysig, mylen); sblen[nsigs] = mylen;

    /* CHECKMULTISIG wants signatures in the redeem script's pubkey order:
       verify each against the sighash to find its slot, which also refuses a
       counterparty signature that would not validate on chain. */
    uint8_t hash[32];
    if (!kw_tx_sighash(tx, (size_t)vin, redeem, rl, KW_SIGHASH_ALL, hash)) { fprintf(stderr, "kw: sighash failed\n"); return 1; }
    const uint8_t *ordered[16]; size_t olen[16]; int no = 0;
    int used[16] = {0};
    for (int k = 0; k < n && no < m; k++) {
        for (int i = 0; i <= nsigs; i++) {
            if (used[i]) continue;
            if (kw_ec_verify(keys[k], hash, sigbuf[i], sblen[i] - 1)) {
                ordered[no] = sigbuf[i]; olen[no] = sblen[i]; no++; used[i] = 1; break;
            }
        }
    }
    if (no != m) { fprintf(stderr, "kw: a signature does not verify against the redeem script\n"); return 1; }

    if (!kw_tx_set_multisig(tx, (size_t)vin, ordered, olen, (size_t)no, redeem, rl)) {
        fprintf(stderr, "kw: scriptSig would not fit\n"); return 1;
    }
    uint8_t outraw[16384];
    size_t on = kw_tx_serialize(tx, outraw, sizeof outraw);
    if (!on) { fprintf(stderr, "kw: serialize failed\n"); return 1; }
    char hex[32770];
    kw_hex_encode(outraw, on, hex, sizeof hex);
    printf("%s\n", hex);
    return 0;
}

static int cmd_cosign(const kw_chainparams *cp, const char *tx_arg, const char *redeem_arg,
                      const char *utxo_arg, const char *wif_arg, int vin,
                      const char **sig_args, int nsigs, int finish)
{
    kw_tx *tx = kw_tx_new(), *prev = kw_tx_new();
    int rc = 1;

    if (tx && prev)
        rc = cosign_run(cp, tx_arg, redeem_arg, utxo_arg, wif_arg, vin,
                        sig_args, nsigs, finish, tx, prev);
    else
        fprintf(stderr, "kw: out of memory\n");
    kw_tx_free(tx);
    kw_tx_free(prev);
    return rc;
}


static int print_psbt(const kw_psbt *p)
{
    char *hex = psbt_hex(p);
    if (!hex) { fprintf(stderr, "kw: psbt does not fit\n"); return 1; }
    printf("%s\n", hex);
    free(hex);
    return 0;
}

/* BIP174 roles over the command line, so a caller that shells out to kw gets
   the same psbt handling the library does. */
/* kw export xpub: the account public key, for a machine that must not hold keys.
 *
 * The signer already runs where no socket is open; what was missing was anything
 * for the other side to watch with. This prints the extended public key for
 * m/44'/coin'/account', which derives every receive and change address under it
 * and no private key at all.
 *
 * It is not a secret in the sense the seed is, and it is not public either: a
 * holder learns every address this account will ever use, past and future, and
 * can tie them to each other. Said here rather than left to be discovered. */
static int cmd_export(const kw_chainparams *cp, const char *sub, const char *path,
                      const char *pass_arg, uint32_t account)
{
    if (!sub || strcmp(sub, "xpub") != 0) { usage(); return 2; }
    if (!path) { usage(); return 2; }

    uint8_t seed[64];
    kw_secure_keep(seed, sizeof seed);
    if (!open_seed(path, pass_arg, seed)) { kw_secure_forget(seed, sizeof seed); return 1; }

    kw_bip32_key master, acct, pub;
    kw_secure_keep(&master, sizeof master);
    kw_secure_keep(&acct, sizeof acct);
    int rc = 1;
    char apath[64];
    snprintf(apath, sizeof apath, "m/44'/%u'/%u'", cp->bip44_coin, account);
    if (kw_bip32_from_seed(seed, 64, cp->bip32, &master) &&
        kw_bip32_derive_path(&master, apath, &acct) &&
        kw_bip32_neuter(&acct, &pub)) {
        char x[160];
        if (kw_bip32_serialize(&pub, x, sizeof x)) {
            printf("path  %s\n", apath);
            printf("xpub  %s\n", x);
            fprintf(stderr, "kw: this derives every address of that account, so whoever "
                            "holds it can\n    watch the wallet and link its addresses. "
                            "It cannot spend.\n");
            rc = 0;
        } else fprintf(stderr, "kw: cannot serialize the account key\n");
    } else fprintf(stderr, "kw: cannot derive %s\n", apath);

    kw_secure_forget(&acct, sizeof acct);
    kw_secure_forget(&master, sizeof master);
    kw_secure_forget(seed, sizeof seed);
    kw_secure_zero(&pub, sizeof pub);
    return rc;
}

/* kw backup verify: does this phrase restore this wallet?
 *
 * Most coins lost to key handling are lost to a backup nobody checked. Checking
 * one usually means restoring it somewhere, which means the words and a wallet
 * in the same place at the same time. This compares instead: derive the seed the
 * typed words produce, open the keystore, and compare the two in constant time.
 * Neither the stored seed nor the words are printed, and nothing is written.
 *
 * With no --keystore it prints what the words derive, the master fingerprint and
 * the first address, so a paper backup can be checked against an address already
 * known without a wallet file at all. */
static int backup_verify(const kw_chainparams *cp, const char *path, int raw_seedpass,
                         const char *pass_arg, const char *seedpass_arg, const char *mnem_arg)
{
    char *mnem = read_secret(mnem_arg, "mnemonic: ");
    if (!mnem) { fprintf(stderr, "kw: no mnemonic\n"); return 1; }
    if (!kw_bip39_check(mnem)) {
        secret_free(mnem);
        fprintf(stderr, "kw: those words are not a valid BIP39 mnemonic, so they are "
                        "not a backup of anything\n");
        return 1;
    }

    char *seedpass = NULL;
    if (seedpass_arg) {
        seedpass = read_secret(seedpass_arg, "seed passphrase (the 25th word): ");
        if (!seedpass) { secret_free(mnem); return 1; }
    }

    uint8_t typed[64];
    kw_secure_keep(typed, sizeof typed);
    if (!raw_seedpass && !seedpass_ok(seedpass, 1)) {
        secret_free(mnem); secret_free(seedpass);
        kw_secure_forget(typed, sizeof typed);
        return 1;
    }
    int ok = raw_seedpass ? kw_bip39_to_seed_raw(mnem, seedpass ? seedpass : "", typed)
                          : kw_bip39_to_seed(mnem, seedpass ? seedpass : "", typed);
    secret_free(mnem);
    if (seedpass) secret_free(seedpass);
    if (!ok) {
        kw_secure_forget(typed, sizeof typed);
        fprintf(stderr, "kw: cannot derive a seed from those words\n");
        return 1;
    }

    /* the master fingerprint, which is what other wallets show to identify one:
       four bytes of hash160 over the master public key, and no part of a secret */
    int rc = 1;
    kw_bip32_key master;
    kw_secure_keep(&master, sizeof master);
    if (kw_bip32_from_seed(typed, 64, cp->bip32, &master)) {
        uint8_t pub[33], h160[20];
        if (kw_bip32_pubkey(&master, pub)) {
            kw_hash160(pub, 33, h160);
            printf("fingerprint %02x%02x%02x%02x\n", h160[0], h160[1], h160[2], h160[3]);
        }
        char addr[128];
        if (derive_address(cp, typed, 0, 0, 0, addr, sizeof addr))
            printf("first address  %s\n", addr);
    }
    kw_secure_forget(&master, sizeof master);

    if (!path) {
        /* nothing to compare against: the caller checks the address themselves */
        printf("no --keystore given, so nothing was compared; check the address above "
               "against one you know\n");
        kw_secure_forget(typed, sizeof typed);
        return 0;
    }

    uint8_t stored[64];
    kw_secure_keep(stored, sizeof stored);
    if (!open_seed(path, pass_arg, stored)) {
        kw_secure_forget(stored, sizeof stored);
        kw_secure_forget(typed, sizeof typed);
        return 1;
    }

    /* constant time, because the answer is about a secret even though neither
       side of it is printed */
    if (kw_memcmp_ct(typed, stored, 64) == 0) {
        printf("match: those words restore %s\n", path);
        rc = 0;
    } else {
        printf("NO MATCH: those words do not restore %s\n", path);
        if (!seedpass_arg)
            fprintf(stderr, "kw: if that wallet was sealed with a seed passphrase, pass "
                            "--seed-passphrase; without it\n    the same words derive a "
                            "different wallet\n");
        rc = 3;
    }
    kw_secure_forget(stored, sizeof stored);
    kw_secure_forget(typed, sizeof typed);
    return rc;
}

/* "2of3", or "1of1,3of5,2of3" for one group per entry. */
static int parse_groups(const char *spec, kw_slip39_group *g, size_t cap, size_t *nout)
{
    const char *p = spec;
    size_t n = 0, len = strlen(spec);

    /* A trailing comma is a group that was meant to be typed and was not, and
       taking it as one group fewer is the wrong answer silently. */
    if (!len || spec[len - 1] == ',') goto bad;

    while (*p) {
        long t, c;
        char *end;

        if (n == cap) { fprintf(stderr, "kw: at most %zu groups\n", cap); return 0; }
        t = strtol(p, &end, 10);
        if (end == p || strncmp(end, "of", 2) != 0) break;
        p = end + 2;
        c = strtol(p, &end, 10);
        if (end == p) break;
        p = end;
        if (t < 1 || t > KW_SLIP39_MAX_SHARES || c < 1 || c > KW_SLIP39_MAX_SHARES) break;
        g[n].threshold = (uint8_t)t;
        g[n].count = (uint8_t)c;
        n++;
        if (*p == ',') p++;
        else if (*p) break;
    }

    if (*p || !n) goto bad;
    *nout = n;
    return 1;

bad:
    fprintf(stderr, "kw: --groups wants TofN, comma separated for several groups: "
                    "3of5, or 1of1,2of3\n");
    return 0;
}

/* kw backup split: the seed as SLIP-39 shares, any threshold of which restores
 * it and any fewer of which are nothing.
 *
 * A single written phrase is one fire, one flood or one person away from gone,
 * and a copy in a second place doubles what has to be stolen only once. Shares
 * break that trade: the threshold is what it takes to lose the wallet and the
 * threshold is what it takes to steal it, set separately. */
static int backup_split(const kw_chainparams *cp, const char *path, const char *pass_arg,
                        const char *groups_arg, int group_threshold, const char *bpass_arg)
{
    kw_slip39_group groups[KW_SLIP39_MAX_GROUPS];
    uint8_t seed[64];
    size_t ngroups = 0, nshares = 0, i, g, base = 0, bufn = 0;
    char *bpass = NULL, *buf;
    kw_slip39_err err;
    int rc = 1;

    if (!path || !groups_arg) { usage(); return 2; }
    if (!parse_groups(groups_arg, groups, KW_SLIP39_MAX_GROUPS, &ngroups)) return 2;
    if (group_threshold < 0) group_threshold = (int)ngroups;
    if (group_threshold < 1 || (size_t)group_threshold > ngroups) {
        fprintf(stderr, "kw: --group-threshold must be between 1 and the %zu groups "
                        "given\n", ngroups);
        return 2;
    }

    if (bpass_arg) {
        bpass = read_secret(bpass_arg, "backup passphrase: ");
        if (!bpass) return 1;
    }

    /* One stride per share across every group, rather than the maximum: these
       pages are locked, and a 256-share buffer is 34 of them for a 3-share
       backup. */
    for (g = 0; g < ngroups; g++) bufn += groups[g].count;
    bufn *= KW_SLIP39_MNEMONIC_MAX;
    buf = (char *)malloc(bufn);
    if (!buf) { if (bpass) secret_free(bpass); fprintf(stderr, "kw: out of memory\n"); return 1; }
    kw_secure_keep(buf, bufn);

    kw_secure_keep(seed, sizeof seed);
    if (!open_seed(path, pass_arg, seed)) goto out;

    err = kw_slip39_split(seed, sizeof seed, bpass ? bpass : "", 0,
                          (uint8_t)group_threshold, groups, ngroups,
                          buf, KW_SLIP39_MNEMONIC_MAX, &nshares);
    if (err != KW_SLIP39_OK) {
        fprintf(stderr, "kw: cannot split: %s\n", kw_slip39_strerror(err));
        goto out;
    }

    /* Written to the descriptor rather than printf for the reason kw new does
       it: stdio's buffer is malloc'd once, wiped by nothing, and outlives every
       forget in the process. */
    for (g = 0; g < ngroups; g++) {
        char head[96];
        int ok = 1;

        snprintf(head, sizeof head, "\ngroup %zu, any %u of its %u shares:\n",
                 g + 1, groups[g].threshold, groups[g].count);
        ok = kw_write_secret(STDOUT_FILENO, head, strlen(head));

        for (i = 0; i < groups[g].count && ok; i++) {
            const char *m = buf + (base + i) * KW_SLIP39_MNEMONIC_MAX;
            char label[16];
            snprintf(label, sizeof label, "  %zu  ", i + 1);
            ok = kw_write_secret(STDOUT_FILENO, label, strlen(label)) &&
                 kw_write_secret(STDOUT_FILENO, m, strlen(m)) &&
                 kw_write_secret(STDOUT_FILENO, "\n", 1);
        }
        base += groups[g].count;

        if (!ok) {
            fprintf(stderr, "kw: could not write the shares, so stop here and run this "
                            "again: a partial set\n    restores nothing\n");
            goto out;
        }
    }

    {
        uint8_t h160[20], pub[33];
        kw_bip32_key master;

        kw_secure_keep(&master, sizeof master);
        if (kw_bip32_from_seed(seed, sizeof seed, cp->bip32, &master) &&
            kw_bip32_pubkey(&master, pub)) {
            kw_hash160(pub, 33, h160);
            printf("\nfingerprint %02x%02x%02x%02x, %zu shares, %d of the %zu groups "
                   "needed\n", h160[0], h160[1], h160[2], h160[3], nshares,
                   group_threshold, ngroups);
        }
        kw_secure_forget(&master, sizeof master);
    }

    fprintf(stderr, "\nkw: write each share down and keep them apart. Check them with\n"
                    "    kw backup combine --keystore /tmp/check.ks before you rely on "
                    "them,\n    and compare the fingerprint. kw has no way to tell a "
                    "wrong backup\n    passphrase from a different wallet.\n");
    rc = 0;

out:
    kw_secure_zero(buf, bufn);
    kw_secure_forget(buf, bufn);
    free(buf);
    kw_secure_forget(seed, sizeof seed);
    if (bpass) secret_free(bpass);
    return rc;
}

/* kw backup split --format codex32: the same seed as BIP-93 strings.
 *
 * What this buys over SLIP-39 is that the checksum and the Shamir arithmetic
 * are both over GF(32), small enough to verify with a pen and a printed table,
 * so a backup can be checked without trusting the machine that reads it. What
 * it costs is the passphrase, the digest over the reconstructed secret, and the
 * two-level grouping: one flat threshold, and a wrong set of otherwise valid
 * shares gives a wrong seed rather than an error. */
static int backup_split_codex32(const kw_chainparams *cp, const char *path,
                                const char *pass_arg, const char *groups_arg,
                                const char *id_arg)
{
    kw_slip39_group groups[KW_SLIP39_MAX_GROUPS];
    uint8_t seed[64];
    size_t ngroups = 0, nshares = 0, i, bufn;
    kw_codex32_err err;
    char *buf;
    int rc = 1;

    if (!path || !groups_arg) { usage(); return 2; }
    if (!parse_groups(groups_arg, groups, KW_SLIP39_MAX_GROUPS, &ngroups)) return 2;
    if (ngroups != 1) {
        fprintf(stderr, "kw: codex32 is one flat threshold with no groups, so --groups "
                        "takes a single TofN\n");
        return 2;
    }
    /* BIP-93 has no threshold of 1: an unshared secret is the seed itself in
       one string rather than a share of it. */
    if (groups[0].threshold < 2 || groups[0].threshold > 9) {
        fprintf(stderr, "kw: codex32 thresholds run from 2 to 9\n");
        return 2;
    }
    if (groups[0].count > KW_CODEX32_MAX_SHARES) {
        fprintf(stderr, "kw: codex32 share indices are bech32 letters, so at most %d "
                        "shares\n", KW_CODEX32_MAX_SHARES);
        return 2;
    }
    /* Checked here rather than left to the library so the message names the
       field and the four letters bech32 leaves out. */
    if (id_arg) {
        size_t k;
        if (strlen(id_arg) != 4) {
            fprintf(stderr, "kw: --id is exactly 4 characters\n");
            return 2;
        }
        for (k = 0; k < 4; k++) {
            if (!strchr("qpzry9x8gf2tvdw0s3jn54khce6mua7l", id_arg[k])) {
                fprintf(stderr, "kw: --id has no '%c': bech32 is lowercase and leaves "
                                "out b, i, o and 1\n", id_arg[k]);
                return 2;
            }
        }
    }

    bufn = (size_t)groups[0].count * KW_CODEX32_MAX_LEN;
    buf = (char *)malloc(bufn);
    if (!buf) { fprintf(stderr, "kw: out of memory\n"); return 1; }
    kw_secure_keep(buf, bufn);

    kw_secure_keep(seed, sizeof seed);
    if (!open_seed(path, pass_arg, seed)) goto out;

    err = kw_codex32_split(seed, sizeof seed, id_arg, groups[0].threshold,
                           groups[0].count, buf, KW_CODEX32_MAX_LEN, &nshares);
    if (err != KW_CODEX32_OK) {
        fprintf(stderr, "kw: cannot split: %s\n", kw_codex32_strerror(err));
        goto out;
    }

    {
        char head[96];
        int ok;

        snprintf(head, sizeof head, "\ncodex32, any %u of these %zu shares:\n",
                 groups[0].threshold, nshares);
        ok = kw_write_secret(STDOUT_FILENO, head, strlen(head));

        for (i = 0; i < nshares && ok; i++) {
            const char *m = buf + i * KW_CODEX32_MAX_LEN;
            char label[16];
            snprintf(label, sizeof label, "  %u  ", (unsigned)(i + 1));
            ok = kw_write_secret(STDOUT_FILENO, label, strlen(label)) &&
                 kw_write_secret(STDOUT_FILENO, m, strlen(m)) &&
                 kw_write_secret(STDOUT_FILENO, "\n", 1);
        }

        if (!ok) {
            fprintf(stderr, "kw: could not write the shares, so stop here and run this "
                            "again: a partial set\n    restores nothing\n");
            goto out;
        }
    }

    {
        uint8_t h160[20], pub[33];
        kw_bip32_key master;
        kw_codex32 c;
        char id[5] = "????";

        if (kw_codex32_decode(buf, &c) == KW_CODEX32_OK) kw_codex32_id(&c, id);
        kw_secure_zero(&c, sizeof c);

        kw_secure_keep(&master, sizeof master);
        if (kw_bip32_from_seed(seed, sizeof seed, cp->bip32, &master) &&
            kw_bip32_pubkey(&master, pub)) {
            kw_hash160(pub, 33, h160);
            printf("\nfingerprint %02x%02x%02x%02x, identifier %s, %u of %zu needed\n",
                   h160[0], h160[1], h160[2], h160[3], id, groups[0].threshold, nshares);
        }
        kw_secure_forget(&master, sizeof master);
    }

    fprintf(stderr, "\nkw: write each share down and keep them apart. Check them with\n"
                    "    kw backup combine --keystore /tmp/check.ks before you rely on "
                    "them,\n    and compare the fingerprint: codex32 carries no check "
                    "of its own that\n    a set reconstructs the seed it came from.\n");
    rc = 0;

out:
    kw_secure_zero(buf, bufn);
    kw_secure_forget(buf, bufn);
    free(buf);
    kw_secure_forget(seed, sizeof seed);
    return rc;
}

/* Shares come from a file or stdin, one per line and blank lines skipped, or
   from repeated prompts ended by a blank line. Each lands in its own locked
   allocation, since a share is a fraction of the seed. */
static size_t read_shares(const char *arg, char **out, size_t cap)
{
    int fd = -1, close_it = 0;
    size_t n = 0;

    if (arg && arg[0] == '@') {
        fd = open(arg + 1, O_RDONLY);
        if (fd < 0) { fprintf(stderr, "kw: cannot open %s\n", arg + 1); return 0; }
        close_it = 1;
    } else if (arg && !strcmp(arg, "-")) {
        fd = STDIN_FILENO;
    } else if (arg) {
        fprintf(stderr, "kw: pass the shares via @FILE or - , not on the command line\n");
        return 0;
    }

    while (n < cap) {
        char *line;

        if (fd >= 0) {
            ssize_t r;
            line = (char *)malloc(KW_SECRET_MAX);
            if (!line) break;
            kw_secure_keep(line, KW_SECRET_MAX);
            r = read_line_fd(fd, line, KW_SECRET_MAX);
            if (r < 0) { secret_free(line); break; }
            chomp(line);
        } else {
            char prompt[48];
            snprintf(prompt, sizeof prompt, "share %zu (blank when done): ", n + 1);
            line = read_secret(NULL, prompt);
            if (!line) break;
        }

        if (!line[0]) {
            secret_free(line);
            if (fd >= 0) continue;          /* a blank line in a file is spacing */
            break;                          /* at a prompt it is the end */
        }
        out[n++] = line;
    }

    if (close_it) close(fd);
    return n;
}

/* kw backup combine: a threshold of shares back into a keystore.
 *
 * It writes a wallet rather than printing the seed, which is the same rule the
 * mnemonic follows: there is no export. Point it at a scratch path to check a
 * set of shares, and compare the fingerprint it prints. */
static int backup_combine(const kw_chainparams *cp, const char *path, const char *pass_arg,
                          const char *shares_arg, const char *bpass_arg)
{
    char *lines[KW_SLIP39_MAX_TOTAL + 1];
    uint8_t seed[KW_SLIP39_MAX_SECRET];
    size_t nl = 0, seedlen = 0, i;
    char *bpass = NULL;
    kw_slip39_err err;
    int rc = 1, codex;

    if (!path) { usage(); return 2; }

    /* One over the cap, so a longer list is refused rather than cut short: a
       truncated set would be reported as not a threshold. */
    nl = read_shares(shares_arg, lines, KW_SLIP39_MAX_TOTAL + 1);
    if (nl == 0) { fprintf(stderr, "kw: no shares\n"); return 1; }
    if (nl > KW_SLIP39_MAX_TOTAL) {
        fprintf(stderr, "kw: at most %d shares\n", KW_SLIP39_MAX_TOTAL);
        goto out;
    }

    /* A codex32 string says what it is in its first three characters, so the
       format is read off the shares rather than named again on the command
       line: a flag that has to agree with the file is a flag that can disagree
       with it. */
    codex = strncmp(lines[0], "ms1", 3) == 0 || strncmp(lines[0], "MS1", 3) == 0;

    if (codex && bpass_arg) {
        fprintf(stderr, "kw: codex32 has no passphrase, so --backup-passphrase would "
                        "be ignored\n");
        goto out;
    }
    if (bpass_arg) {
        bpass = read_secret(bpass_arg, "backup passphrase: ");
        if (!bpass) goto out;
    }

    kw_secure_keep(seed, sizeof seed);
    if (codex) {
        kw_codex32_err cerr = kw_codex32_combine((const char *const *)lines, nl,
                                                 seed, sizeof seed, &seedlen);
        if (cerr != KW_CODEX32_OK) {
            fprintf(stderr, "kw: cannot combine those %zu codex32 shares: %s\n", nl,
                    kw_codex32_strerror(cerr));
            if (cerr == KW_CODEX32_GROUPING)
                fprintf(stderr, "kw: give exactly the threshold the shares name, with "
                                "distinct indices and\n    no spares, and none of them "
                                "the \"s\" string, which is the seed itself\n");
            goto out;
        }
    } else {
        err = kw_slip39_combine((const char *const *)lines, nl, bpass ? bpass : "",
                                seed, sizeof seed, &seedlen);
        if (err != KW_SLIP39_OK) {
            fprintf(stderr, "kw: cannot combine those %zu shares: %s\n", nl,
                    kw_slip39_strerror(err));
            if (err == KW_SLIP39_GROUPING)
                fprintf(stderr, "kw: give exactly the threshold, no duplicates and no "
                                "spares: as many groups as\n    the group threshold, "
                                "and within each of those its own member threshold\n");
            goto out;
        }
    }
    if (seedlen != 64) {
        fprintf(stderr, "kw: those shares hold a %zu-byte secret, and a koinu keystore "
                        "holds a 64-byte seed\n", seedlen);
        goto out;
    }

    if (codex)
        fprintf(stderr, "kw: codex32 carries no check that this is the seed the shares "
                        "came from, so\n    compare the address below against one you "
                        "know\n");
    else if (!bpass_arg)
        fprintf(stderr, "kw: no backup passphrase given. If the shares were made with "
                        "one, this is a\n    different wallet rather than an error, so "
                        "check the address below\n");

    rc = seal_and_report(cp, path, pass_arg, seed, NULL);

out:
    kw_secure_zero(seed, sizeof seed);
    kw_secure_forget(seed, sizeof seed);
    for (i = 0; i < nl; i++) secret_free(lines[i]);
    if (bpass) secret_free(bpass);
    return rc;
}

static int cmd_backup(const kw_chainparams *cp, const char *sub, const char *path,
                      int raw_seedpass,
                      const char *pass_arg, const char *seedpass_arg, const char *mnem_arg,
                      const char *groups_arg, int group_threshold,
                      const char *bpass_arg, const char *shares_arg,
                      const char *format_arg, const char *id_arg)
{
    int codex = 0;

    if (!sub) { usage(); return 2; }

    if (format_arg) {
        if (!strcmp(format_arg, "codex32")) codex = 1;
        else if (strcmp(format_arg, "slip39") != 0) {
            fprintf(stderr, "kw: --format is slip39 or codex32\n");
            return 2;
        }
    }

    if (!strcmp(sub, "verify"))
        return backup_verify(cp, path, raw_seedpass, pass_arg, seedpass_arg, mnem_arg);
    if (!strcmp(sub, "split")) {
        if (codex) return backup_split_codex32(cp, path, pass_arg, groups_arg, id_arg);
        if (id_arg) {
            fprintf(stderr, "kw: --id names a codex32 identifier, which SLIP-39 has "
                            "no field for\n");
            return 2;
        }
        return backup_split(cp, path, pass_arg, groups_arg, group_threshold, bpass_arg);
    }
    /* combine reads the format off the shares, so --format there would be a
       second place for it to be wrong. */
    if (!strcmp(sub, "combine"))
        return backup_combine(cp, path, pass_arg, shares_arg, bpass_arg);
    usage();
    return 2;
}

/* kw psbt build: the spend a watching machine can compose but not sign.
 *
 * This is the crossing the threat model wants. A machine with the account
 * public key and the utxo set scan wrote can choose the coins, pick the change
 * index, settle the fee and say exactly what the transaction pays, and it holds
 * nothing that could sign it. The psbt it prints carries the previous
 * transaction for every input, so the machine that does hold the seed takes the
 * amount and the script from bytes that hash to the outpoint rather than from
 * anything this side asserted.
 *
 * --xpub is the point of it. --keystore is accepted because a single-machine
 * wallet should not have to export an xpub to use the same path, and it buys no
 * boundary. */
static int psbt_build(const kw_chainparams *cp, const char *path, const char *pass_arg,
                      const char *xpub_arg, const char *utxos_arg, const char *to_arg,
                      const char *fee_arg, const char *feerate_arg, const char *maxfee_arg,
                      const char *change_arg, int gap)
{
    kw_bip32_key acct;
    kw_utxoset *us = NULL;
    kw_tx *tx = NULL;
    kw_psbt *p = NULL;
    kw_scan_addr *watch = NULL;
    uint8_t dspk[25], chspk[25];
    uint8_t seed[64];
    char tob[256], chaddr[64] = "";
    char jpath[4200], defpath[4100];
    const char *up = utxos_arg;
    uint64_t send_amt = 0, total_in = 0, rate = KW_MIN_RELAY_FEE_PER_KB, fee = 0, change = 0;
    size_t dl = 0, chl = 0;
    int rc = 1, have_us = 0, have_psbt = 0, nin = 0, derive_n, fixed_fee = (fee_arg != NULL);
    int immature = 0, exhausted = 0, with_change = 1;
    uint32_t scan_tip = 0, chidx = 0;
    int64_t hint = 0;
    int extent = 0;
    kw_utxoset_err uw = KW_UTXOSET_OK;
    char *f[2];

    if ((!path && !xpub_arg) || !to_arg) { usage(); return 2; }
    if (path && xpub_arg) {
        fprintf(stderr, "kw: --keystore and --xpub name two different wallets; pass one\n");
        return 2;
    }

    if ((size_t)snprintf(tob, sizeof tob, "%s", to_arg) >= sizeof tob) {
        fprintf(stderr, "kw: --to is too long\n");
        return 2;
    }
    if (!split_fields(tob, f, 2) || !addr_to_spk(cp, f[0], dspk, &dl)) {
        fprintf(stderr, "kw: --to wants ADDR:AMOUNT\n");
        return 1;
    }
    if (!kw_parse_doge(f[1], &send_amt) || send_amt < KOINU_DUST) {
        fprintf(stderr, "kw: --to amount is not a number, or below the dust limit\n");
        return 1;
    }

    if (!up) {
        if (!path) {
            fprintf(stderr, "kw: --xpub has no keystore to sit beside, so name the set "
                            "with --utxos\n");
            return 2;
        }
        snprintf(defpath, sizeof defpath, "%s.utxos", path);
        up = defpath;
    }
    snprintf(jpath, sizeof jpath, "%s.journal", up);

    us = kw_utxoset_new();
    if (!us) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    have_us = 1;
    if (!kw_utxoset_load(us, up, &uw)) {
        if (uw == KW_UTXOSET_NOFILE)
            fprintf(stderr, "kw: no utxo set at %s (run kw scan)\n", up);
        else
            fprintf(stderr, "kw: %s: %s\n", up, kw_utxoset_strerror(uw));
        goto out;
    }
    kw_scanmeta_read(up, &hint, &extent, &scan_tip);
    if (!feerate_arg) rate = peer_rate(rate, hint);
    else if (!kw_parse_doge(feerate_arg, &rate)) { fprintf(stderr, "kw: bad --feerate\n"); goto out; }
    if (fixed_fee && !kw_parse_doge(fee_arg, &fee)) { fprintf(stderr, "kw: bad --fee\n"); goto out; }

    derive_n = gap;
    if (extent > derive_n) derive_n = extent;

    /* The account public key, however it was reached. With --xpub nothing in
       this process ever holds a secret; with --keystore the seed goes as soon as
       the account key is out of it, since nothing below needs a private key. */
    if (xpub_arg) {
        if (!kw_bip32_parse(xpub_arg, cp->bip32, &acct)) {
            fprintf(stderr, "kw: --xpub is not an extended key for this network\n");
            goto out;
        }
        if (acct.is_private) {
            fprintf(stderr, "kw: that is an extended private key; --xpub wants the public "
                            "one that kw export xpub prints\n");
            kw_secure_zero(&acct, sizeof acct);
            goto out;
        }
    } else {
        kw_bip32_key master, prv;
        char apath[64];

        kw_secure_keep(seed, sizeof seed);
        if (!open_seed(path, pass_arg, seed)) { kw_secure_forget(seed, sizeof seed); goto out; }
        kw_secure_keep(&master, sizeof master);
        kw_secure_keep(&prv, sizeof prv);
        snprintf(apath, sizeof apath, "m/44'/%u'/%u'", cp->bip44_coin, g_account);
        if (!kw_bip32_from_seed(seed, sizeof seed, cp->bip32, &master) ||
            !kw_bip32_derive_path(&master, apath, &prv) ||
            !kw_bip32_neuter(&prv, &acct)) {
            fprintf(stderr, "kw: cannot derive the account key\n");
            kw_secure_forget(&prv, sizeof prv);
            kw_secure_forget(&master, sizeof master);
            kw_secure_forget(seed, sizeof seed);
            goto out;
        }
        kw_secure_zero(&prv, sizeof prv);
        kw_secure_zero(&master, sizeof master);
        kw_secure_forget(&prv, sizeof prv);
        kw_secure_forget(&master, sizeof master);
        kw_secure_zero(seed, sizeof seed);
        kw_secure_forget(seed, sizeof seed);
    }

    watch = derive_watch_pub(cp, &acct, derive_n);
    if (!watch) { fprintf(stderr, "kw: out of memory deriving addresses\n"); goto out; }

    /* The change address, by the same rule a keyed build uses. */
    if (change_arg) {
        if (!addr_to_spk(cp, change_arg, chspk, &chl)) {
            fprintf(stderr, "kw: bad --change-to address\n");
            goto out;
        }
        snprintf(chaddr, sizeof chaddr, "%s", change_arg);
    } else {
        chidx = kw_change_index_pub(&acct, cp, us, jpath, derive_n, &exhausted);
        if (exhausted)
            fprintf(stderr, "kw: every change address within %d is used, so this one "
                            "repeats\n", derive_n);
        {
            const kw_scan_addr *a = &watch[(size_t)derive_n + chidx];
            if (!a->ok) { fprintf(stderr, "kw: no change address at index %u\n", chidx); goto out; }
            memcpy(chspk, a->spk, 25);
            chl = 25;
            snprintf(chaddr, sizeof chaddr, "%s", a->addr);
        }
    }

    tx = kw_tx_new();
    if (!tx) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    for (size_t u = 0; u < kw_utxoset_count(us); u++) {
        const kw_utxo *e = kw_utxoset_at(us, u);
        char disphex[65];
        uint8_t disp[32];
        int j = -1, b;

        if (total_in >= send_amt + (fixed_fee ? fee : est_fee(nin, 2, rate))) break;
        if (e->spklen != 25 || e->spk[0] != 0x76 || e->spk[1] != 0xa9 || e->spk[2] != 0x14 ||
            e->spk[23] != 0x88 || e->spk[24] != 0xac) continue;
        if (!kw_utxo_mature(cp, e, scan_tip)) {
            if (!immature++)
                fprintf(stderr, "kw: skipping coinbase outputs that are not %u "
                                "confirmations deep yet\n",
                        kw_coinbase_maturity(cp, e->height));
            continue;
        }
        for (int t = 0; t < 2 * derive_n; t++)
            if (watch[t].ok && memcmp(watch[t].h160, e->spk + 3, 20) == 0) { j = t; break; }
        if (j < 0) continue;                       /* not this wallet's within the gap */
        if (nin >= KW_TX_MAX_IN) { fprintf(stderr, "kw: too many inputs, consolidate first\n"); goto out; }
        for (b = 0; b < 32; b++) disp[b] = e->txid[31 - b];
        kw_hex_encode(disp, 32, disphex, sizeof disphex);
        if (!kw_tx_add_input(tx, disphex, e->vout)) { fprintf(stderr, "kw: add input\n"); goto out; }
        total_in += e->value;
        nin++;
    }
    if (nin == 0) { fprintf(stderr, "kw: no inputs\n"); goto out; }

    if (!fixed_fee) fee = est_fee(nin, 2, rate);
    if (total_in < send_amt + fee) {
        fprintf(stderr, "kw: insufficient funds: have %llu, need %llu koinu\n",
                (unsigned long long)total_in, (unsigned long long)(send_amt + fee));
        goto out;
    }
    change = total_in - send_amt - fee;
    if (change < KOINU_DUST) {
        /* change below the dust limit goes to the fee rather than to an output
           the network will not relay */
        if (!fixed_fee) {
            uint64_t fee1 = est_fee(nin, 1, rate);
            if (total_in >= send_amt + fee1) fee = total_in - send_amt;
        } else {
            fee = total_in - send_amt;
        }
        change = 0;
        with_change = 0;
    }
    if (!fee_ok(fee, 10 + 148 * (size_t)nin + 34 * (with_change ? 2 : 1), maxfee_arg)) goto out;

    if (!kw_tx_add_output(tx, send_amt, dspk, dl)) { fprintf(stderr, "kw: add output\n"); goto out; }
    if (with_change && !kw_tx_add_output(tx, change, chspk, chl)) {
        fprintf(stderr, "kw: add change output\n");
        goto out;
    }

    p = kw_psbt_new();
    if (!p) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    have_psbt = 1;
    if (!kw_psbt_create(p, tx)) { fprintf(stderr, "kw: cannot wrap the transaction\n"); goto out; }
    /* Every input carries the transaction that funded it. Without this the
       signer has nothing to check the amount against, which is the whole of why
       the utxo set keeps them. */
    for (int i = 0; i < nin; i++) {
        const kw_utxo *e = NULL;
        uint8_t pid[32];
        uint32_t pvout = 0;
        kw_tx_input_prevout(tx, (size_t)i, pid, &pvout);
        for (size_t u = 0; u < kw_utxoset_count(us); u++) {
            const kw_utxo *c = kw_utxoset_at(us, u);
            if (c->vout == pvout && memcmp(c->txid, pid, 32) == 0) { e = c; break; }
        }
        if (!e || !e->prevtx) { fprintf(stderr, "kw: input %d has no transaction behind it\n", i); goto out; }
        if (!kw_psbt_set_utxo(p, (size_t)i, e->prevtx, e->prevtxlen)) {
            fprintf(stderr, "kw: input %d: the set's transaction is not the one being spent\n", i);
            goto out;
        }
    }

    {
        char *hex = psbt_hex(p);
        if (!hex) { fprintf(stderr, "kw: psbt too large to serialize\n"); goto out; }
        char amt[32];

        fmt_doge(send_amt, amt, sizeof amt);
        printf("pays    %s DOGE to %s\n", amt, f[0]);
        if (with_change) {
            fmt_doge(change, amt, sizeof amt);
            printf("change  %s DOGE to %s\n", amt, chaddr);
        } else {
            printf("change  none, it would have been dust\n");
        }
        fmt_doge(fee, amt, sizeof amt);
        printf("fee     %s DOGE over %d input(s)\n", amt, nin);
        printf("psbt    %s\n", hex);
        free(hex);
    }
    fprintf(stderr, "kw: nothing here can sign it. Carry it to the wallet and run\n"
                    "    kw psbt sign --psbt @FILE --keystore w.ks\n");
    rc = 0;

out:
    kw_tx_free(tx);
    if (have_psbt) kw_psbt_free(p);
    if (have_us) kw_utxoset_free(us);
    free(watch);
    kw_secure_zero(&acct, sizeof acct);
    return rc;
}

/* kw psbt sign: the other half, which opens no socket and reads no utxo set.
 *
 * It signs every input whose funding output pays an address this wallet derives
 * within (gap), taking the script and the amount from the transaction the psbt
 * carries. An input it has no key for is left alone and reported, since a psbt
 * is a thing several parties sign. */
static int psbt_sign_keystore(const kw_chainparams *cp, const char *path,
                              const char *pass_arg, const char *psbt_arg,
                              const char *maxfee_arg, int gap)
{
    uint8_t seed[64];
    uint8_t *raw = NULL;
    uint8_t *out_raw = NULL;
    size_t on = 0;
    kw_bip32_key master, *keys = NULL;
    uint8_t (*h160)[20] = NULL;
    int *hchg = NULL, *hidx = NULL;
    kw_psbt *p = NULL;
    const kw_tx *utx;
    kw_tx *prev = NULL;
    size_t n;
    uint64_t total_in = 0, total_out = 0, fee = 0;
    int rc = 1, have_psbt = 0, nkeys = 0, signed_n = 0, skipped = 0, m = 0;

    if (!path || !psbt_arg) { usage(); return 2; }
    /* Sized from the hex. A psbt carries the whole transaction behind each
       input, so a fixed buffer here decided which coins could be signed. */
    raw = read_hex_alloc(psbt_arg, "--psbt", &n);
    if (!raw) return 1;
    p = kw_psbt_new();
    if (!p) { free(raw); fprintf(stderr, "kw: out of memory\n"); return 1; }
    have_psbt = 1;
    if (!kw_psbt_parse(raw, n, p)) {
        fprintf(stderr, "kw: --psbt does not parse\n");
        free(raw);
        kw_psbt_free(p);
        return 1;
    }

    /* Both kept before the first thing that can jump to out:, which forgets
       them whether they were kept or not. A forget without a keep is not a
       no-op: the lock table counts per page, so it decrements whatever else
       sits on that page, and an open_seed failure here unlocked a page while
       the seed on it was still live. */
    kw_secure_keep(seed, sizeof seed);
    kw_secure_keep(&master, sizeof master);
    if (!open_seed(path, pass_arg, seed)) goto out;
    if (!kw_bip32_from_seed(seed, sizeof seed, cp->bip32, &master)) {
        fprintf(stderr, "kw: cannot derive the master key\n");
        goto out;
    }

    nkeys = 2 * gap;
    keys = (kw_bip32_key *)malloc((size_t)nkeys * sizeof *keys);
    /* Kept as soon as it exists, for the same reason: the allocations below can
       fail and jump to out:, which forgets keys whenever the pointer is set. */
    if (keys) kw_secure_keep(keys, (size_t)nkeys * sizeof *keys);
    h160 = malloc((size_t)nkeys * 20);
    /* The branch and index each hash came from, so an output paying this wallet
       is named by its derivation rather than guessed at by position: a psbt is
       built elsewhere and nothing says which output is the change. */
    hchg = (int *)malloc((size_t)nkeys * sizeof *hchg);
    hidx = (int *)malloc((size_t)nkeys * sizeof *hidx);
    if (!keys || !h160 || !hchg || !hidx) { fprintf(stderr, "kw: out of memory\n"); goto out; }
    for (int chg = 0; chg <= 1; chg++)
        for (int i = 0; i < gap; i++) {
            uint8_t pub[33];
            if (!kw_bip44_derive(&master, cp->bip44_coin, g_account, (uint32_t)chg, (uint32_t)i, &keys[m]))
                continue;
            if (!kw_bip32_pubkey(&keys[m], pub)) continue;
            kw_hash160(pub, 33, h160[m]);
            hchg[m] = chg;
            hidx[m] = i;
            m++;
        }

    /* The unsigned transaction is read through the accessor, so the psbt's own
       layout is none of this function's business. */
    utx = kw_psbt_unsigned_tx(p);
    prev = kw_tx_new();
    if (!prev) { fprintf(stderr, "kw: out of memory\n"); goto out; }

    /* Every input's amount, before anything is signed. The fee is what bounds
       what a builder can take and the transaction does not carry it: it is the
       inputs less the outputs, so an input whose amount is unknown leaves the
       fee unknown. An input whose attached transaction is not the one its
       outpoint names lets a hostile builder understate the inputs and so the
       fee, which is why the hash is checked here and not only for the inputs
       this wallet goes on to sign. Both are refusals: a cap that cannot be
       computed cannot be applied, and signing anyway is the whole attack. */
    for (size_t i = 0; i < kw_tx_nin(utx); i++) {
        const uint8_t *u = NULL;
        size_t ulen = 0;
        uint32_t vout = 0;
        uint8_t want[32], got[32];
        uint64_t v = 0;

        kw_tx_input_prevout(utx, i, want, &vout);
        if (!kw_psbt_utxo(p, i, &u, &ulen)) {
            fprintf(stderr, "kw: input %zu carries no transaction, so the fee cannot "
                            "be worked out; nothing signed\n", i);
            goto out;
        }
        kw_hash256(u, ulen, got);
        if (memcmp(want, got, 32) != 0) {
            fprintf(stderr, "kw: input %zu carries a transaction that is not the one "
                            "its outpoint names; nothing signed\n", i);
            goto out;
        }
        /* One output, not the whole transaction: kw_tx_parse's bounds are
           koinu's own and a coin paid as one of forty outputs is not koinu's
           to bound. The message also blamed the input for what was this
           wallet's limit. */
        if (!kw_tx_output_at(u, ulen, vout, &v, NULL, 0, NULL)) {
            fprintf(stderr, "kw: input %zu names an output its transaction does not "
                            "have; nothing signed\n", i);
            goto out;
        }
        if (v > KOINU_MAX_MONEY - total_in) {
            fprintf(stderr, "kw: the input amounts add up past every koinu there will "
                            "ever be\n");
            goto out;
        }
        total_in += v;
    }

    /* The fee, checked before a signature exists rather than after. Signing and
       then refusing to print leaves the signatures made; refusing here means
       they were never made at all. */
    for (size_t o = 0; o < kw_tx_nout(utx); o++) {
        uint64_t ov = 0;
        if (!kw_tx_output(utx, o, &ov, NULL, NULL)) continue;
        if (ov > KOINU_MAX_MONEY - total_out) {
            fprintf(stderr, "kw: the output amounts add up past every koinu there will "
                            "ever be\n");
            goto out;
        }
        total_out += ov;
    }
    if (total_out > total_in) {
        fprintf(stderr, "kw: the outputs are worth more than the inputs; nothing "
                        "signed\n");
        goto out;
    }
    fee = total_in - total_out;
    if (!fee_ok(fee, 10 + 148 * kw_tx_nin(utx) + 34 * kw_tx_nout(utx), maxfee_arg))
        goto out;

    for (size_t i = 0; i < kw_tx_nin(utx); i++) {
        const uint8_t *u = NULL;
        size_t ulen = 0;
        uint32_t vout = 0;
        int j = -1;

        kw_tx_input_prevout(utx, i, NULL, &vout);

        if (!kw_psbt_utxo(p, i, &u, &ulen)) {
            fprintf(stderr, "kw: input %zu carries no transaction, so its amount cannot "
                            "be checked and it is not signed\n", i);
            skipped++;
            continue;
        }
        {
            uint8_t sc[KW_TX_SCRIPT_MAX];
            size_t sl = 0;
            const uint8_t *ph;
            if (!kw_tx_output_at(u, ulen, vout, NULL, sc, sizeof sc, &sl)) { skipped++; continue; }
            ph = p2pkh_hash160(sc, sl);
            if (!ph) { skipped++; continue; }
            for (int t = 0; t < m; t++)
                if (memcmp(h160[t], ph, 20) == 0) { j = t; break; }
        }
        if (j < 0) { skipped++; continue; }
        /* kw_psbt_sign checks the transaction hashes to the outpoint and that
           the output pays this key before it signs. */
        if (kw_psbt_sign(p, i, keys[j].key + 1, KW_SIGHASH_ALL) != 1) {
            fprintf(stderr, "kw: input %zu would not sign\n", i);
            goto out;
        }
        /* A p2pkh input has one standard spelling, push the signature then the
           key, so this side finalizes it rather than leaving a psbt that needs
           a scriptSig handed to it. kw psbt finalize stays for the scripts that
           do not classify, which is what it exists for. */
        {
            uint8_t pub[33], sig[KW_EC_SIG_DER_MAX + 1], ss[KW_TX_SCRIPTSIG_MAX];
            size_t siglen = sizeof sig, sl = 0;

            /* The slot under this key: one planted under another key sits
               at 0 and is not a spend. */
            uint8_t mypub[33];
            size_t ns = kw_psbt_nsigs(p, i), slot;
            int have = 0;
            if (!kw_ec_pubkey(keys[j].key + 1, mypub)) goto out;
            for (slot = 0; slot < ns && !have; slot++) {
                siglen = sizeof sig;
                if (kw_psbt_get_sig(p, i, slot, pub, sig, &siglen) &&
                    memcmp(pub, mypub, 33) == 0) have = 1;
            }
            if (!have) {
                fprintf(stderr, "kw: input %zu signed and then had no signature\n", i);
                goto out;
            }
            if (siglen > 0xfc || 1 + siglen + 1 + 33 > sizeof ss) {
                fprintf(stderr, "kw: input %zu signature does not fit a scriptSig\n", i);
                goto out;
            }
            ss[sl++] = (uint8_t)siglen;
            memcpy(ss + sl, sig, siglen);
            sl += siglen;
            ss[sl++] = 33;
            memcpy(ss + sl, pub, 33);
            sl += 33;
            if (!kw_psbt_finalize(p, i, ss, sl)) {
                fprintf(stderr, "kw: input %zu would not finalize\n", i);
                goto out;
            }
        }
        signed_n++;
    }

    if (signed_n == 0) {
        fprintf(stderr, "kw: no input here pays an address this wallet derives within "
                        "%d; nothing signed\n", gap);
        goto out;
    }

    {
        /* Sized by asking rather than guessed at: a psbt carries the whole
           transaction behind each input, so a fixed buffer is a ceiling on which
           coins can be signed at all. Freed at out:, which every path below
           goes through. */
        on = kw_psbt_serialize(p, NULL, 0);
        out_raw = on ? (uint8_t *)malloc(on) : NULL;
        if (on && (!out_raw || kw_psbt_serialize(p, out_raw, on) != on)) {
            free(out_raw); out_raw = NULL; on = 0;
        }
        kw_psbt *back = NULL;
        const kw_tx *btx;
        uint64_t back_out = 0;
        char *hex;
        int bad = 0;

        if (!on) { fprintf(stderr, "kw: psbt too large to serialize\n"); goto out; }

        /* Read back what is about to be handed over, rather than reporting what
           was checked. Everything above is the request; from here the numbers
           come out of the serialized bytes, so a bug between the two is visible
           to the operator instead of being papered over by the summary agreeing
           with itself. The inputs are what the psbt carries and the fee is the
           one number no transaction holds, so it is stated here or not at all:
           without it a builder can pay a little to the address asked for and
           the rest to the miner, and the signer that never says so is the whole
           of the attack this readback exists to stop. */
        back = kw_psbt_new();
        if (!back) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        if (!kw_psbt_parse(out_raw, on, back)) {
            fprintf(stderr, "kw: the psbt just produced does not parse as one; "
                            "refusing to report it as signed\n");
            kw_psbt_free(back);
            goto out;
        }
        btx = kw_psbt_unsigned_tx(back);
        if (kw_tx_nin(btx) != kw_tx_nin(utx) || kw_tx_nout(btx) != kw_tx_nout(utx)) {
            fprintf(stderr, "kw: it carries %zu input(s) and %zu output(s), not the "
                            "%zu and %zu that were checked\n",
                    kw_tx_nin(btx), kw_tx_nout(btx), kw_tx_nin(utx), kw_tx_nout(utx));
            bad = 1;
        }

        for (size_t o = 0; !bad && o < kw_tx_nout(btx); o++) {
            uint64_t ov = 0;
            const uint8_t *ospk = NULL;
            size_t ol = 0;
            char addr[128], amt[32], mine[64];
            int j = -1;

            if (!kw_tx_output(btx, o, &ov, &ospk, &ol)) continue;
            back_out += ov;
            fmt_doge(ov, amt, sizeof amt);
            if (!spk_to_addr(cp, ospk, ol, addr, sizeof addr))
                snprintf(addr, sizeof addr, "an unrecognised script");

            /* An output paying an address this wallet derives is named by its
               path. Anything else pays someone else, which is the point: a
               builder sending the balance to itself shows up here as a payment
               to an address that is not one of these. */
            const uint8_t *oh = p2pkh_hash160(ospk, ol);
            if (oh)
                for (int t = 0; t < m; t++)
                    if (memcmp(h160[t], oh, 20) == 0) { j = t; break; }
            if (j >= 0)
                snprintf(mine, sizeof mine, " (this wallet, m/44'/%u'/%u'/%d/%d)",
                         cp->bip44_coin, g_account, hchg[j], hidx[j]);
            else
                mine[0] = 0;

            printf("out %zu %-5s %s DOGE to %s%s\n", o,
                   j >= 0 ? "mine" : "pays", amt, addr, mine);
        }

        if (!bad && back_out != total_out) {
            fprintf(stderr, "kw: its outputs are worth %llu koinu, not the %llu that "
                            "were checked\n",
                    (unsigned long long)back_out, (unsigned long long)total_out);
            bad = 1;
        }
        kw_psbt_free(back);
        if (bad) { fprintf(stderr, "kw: not reporting this as signed\n"); goto out; }

        printf("in      %llu koinu over %zu input(s)\n",
               (unsigned long long)total_in, kw_tx_nin(utx));
        printf("fee     %llu koinu, the inputs less the outputs\n",
               (unsigned long long)fee);

        hex = (char *)malloc(2 * on + 1);
        if (!hex) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        kw_hex_encode(out_raw, on, hex, 2 * on + 1);
        printf("signed  %d of %zu input(s)", signed_n, kw_tx_nin(utx));
        if (skipped) printf(", %d left for another signer", skipped);
        printf("\n");
        printf("psbt    %s\n", hex);
        free(hex);
    }
    rc = 0;

out:
    free(raw);
    free(out_raw);
    kw_tx_free(prev);
    if (keys) {
        kw_secure_zero(keys, (size_t)nkeys * sizeof *keys);
        kw_secure_forget(keys, (size_t)nkeys * sizeof *keys);
        free(keys);
    }
    free(h160);
    free(hchg);
    free(hidx);
    kw_secure_zero(&master, sizeof master);
    kw_secure_forget(&master, sizeof master);
    kw_secure_forget(seed, sizeof seed);
    if (have_psbt) kw_psbt_free(p);
    return rc;
}

static int cmd_psbt(const kw_chainparams *cp, const char *sub, const char *psbt_arg,
                    const char *tx_arg, const char *redeem_arg, const char *utxo_arg,
                    const char *wif_arg, const char *script_arg,
                    const char *const *extra, int nextra, int vin,
                    const char *path, const char *pass_arg, const char *xpub_arg,
                    const char *utxos_arg, const char *to_arg, const char *fee_arg,
                    const char *feerate_arg, const char *maxfee_arg,
                    const char *change_arg, int gap)
{
    if (!sub) { usage(); return 2; }

    /* The two halves of a spend that never share a process. build chooses the
       coins and says what they pay; sign holds the seed and nothing else. */
    if (!strcmp(sub, "build"))
        return psbt_build(cp, path, pass_arg, xpub_arg, utxos_arg, to_arg,
                          fee_arg, feerate_arg, maxfee_arg, change_arg, gap);
    /* sign with a keystore is a wallet signing its own inputs; sign with a wif
       is the co-signing path, which names one input and its redeem script. */
    if (!strcmp(sub, "sign") && path && !wif_arg)
        return psbt_sign_keystore(cp, path, pass_arg, psbt_arg, maxfee_arg, gap);

    uint8_t *raw = NULL;
    kw_psbt *p;

    /* 182kB of fixed arrays, so it is allocated rather than left on this frame.
       Allocated before the dispatch and freed on one path, since every branch
       below either uses it or returns through out:. */
    p = kw_psbt_new();
    if (!p) { fprintf(stderr, "kw: out of memory\n"); return 1; }

    if (!strcmp(sub, "create")) {
        size_t n = 0;
        raw = read_hex_alloc(tx_arg, "--tx", &n);
        kw_tx *tx = kw_tx_new();
        int crc = 1;

        if (!tx) { fprintf(stderr, "kw: out of memory\n"); goto out_create; }
        if (!raw || !n) goto out_create_tx;
        if (kw_tx_parse(raw, n, tx) != n) { fprintf(stderr, "kw: --tx is not a transaction\n"); goto out_create_tx; }
        if (!kw_psbt_create(p, tx)) { fprintf(stderr, "kw: --tx already carries a scriptSig\n"); goto out_create_tx; }
        /* the updater's job: the previous transaction each input spends, which is
           what lets a signer check that the redeem script it is handed is the one
           the coin is actually locked to */
        if (utxo_arg) {
            uint8_t u[16384];
            size_t un = read_hex_arg(utxo_arg, "--utxo", u, sizeof u);
            size_t at = vin < 0 ? 0 : (size_t)vin;
            if (!un || !kw_psbt_set_utxo(p, at, u, un)) {
                fprintf(stderr, "kw: --utxo is not a transaction this psbt has an input for\n");
                goto out_create;
            }
        }
        crc = print_psbt(p);
    out_create_tx:
        kw_tx_free(tx);
    out_create:
        free(raw);
        kw_psbt_free(p);
        return crc;
    }

    /* Every subcommand below this reads the psbt the same way, and raw is now
       sized from the hex rather than a fixed array: sizeof on it was a pointer
       after that change, which asan caught as extract returning nothing. */
    size_t n = 0;
    raw = read_hex_alloc(psbt_arg, "--psbt", &n);
    int rc = 1;
    if (!raw || !n) goto out;
    if (!kw_psbt_parse(raw, n, p)) { fprintf(stderr, "kw: --psbt is not a psbt kw can represent\n"); goto out; }
    if (!strcmp(sub, "tx")) {
        /* the unsigned transaction, so a signer can see what it is signing */
        uint8_t t[16384];
        size_t tn = kw_tx_serialize(kw_psbt_unsigned_tx(p), t, sizeof t);
        if (tn) {
            char hex[32770]; kw_hex_encode(t, tn, hex, sizeof hex);
            printf("%s\n", hex); rc = 0;
        }
    } else if (!strcmp(sub, "sign")) {
        /* Hoisted out of the block below so the checks after the key is decoded
           can see it: this is the co-signing path and it took any redeem script
           at all, including one naming no key of the signer's and one a single
           signature spends. */
        uint8_t r[KW_PSBT_SCRIPT_MAX];
        size_t rl = 0;
        if (vin < 0 || (size_t)vin >= kw_tx_nin(kw_psbt_unsigned_tx(p))) { fprintf(stderr, "kw: no input %d\n", vin); goto out; }
        if (redeem_arg) {
            rl = read_hex_arg(redeem_arg, "--redeem", r, sizeof r);
            if (!rl || !kw_psbt_set_redeem(p, (size_t)vin, r, rl)) goto out;
        }
        if (utxo_arg) {
            uint8_t u[16384];
            size_t un = read_hex_arg(utxo_arg, "--utxo", u, sizeof u);
            if (!un || !kw_psbt_set_utxo(p, (size_t)vin, u, un)) goto out;
        }
        uint8_t sk[32]; int comp = 0;
        kw_secure_keep(sk, sizeof sk);
        if (!wif_decode(cp, wif_arg, sk, &comp)) { kw_secure_forget(sk, sizeof sk); goto out; }

        /* Say what is being signed before signing it. This is the co-signing
           path, so unlike the keystore one it cannot insist on every input's
           transaction: the other parties' inputs are theirs to carry. The fee
           is capped when all of them are here and reported as unknown when they
           are not, which is the honest thing to print and still leaves the
           outputs visible either way. */
        {
            const kw_tx *stx = kw_psbt_unsigned_tx(p);
            kw_tx *sprev = kw_tx_new();
            uint8_t mypub[65], myh[20];
            uint64_t sin = 0, sout = 0;
            int known = 1;

            if (!sprev) { kw_secure_forget(sk, sizeof sk); fprintf(stderr, "kw: out of memory\n"); goto out; }
            if (!(comp ? kw_ec_pubkey(sk, mypub) : kw_ec_pubkey_uncompressed(sk, mypub))) {
                kw_tx_free(sprev); kw_secure_forget(sk, sizeof sk);
                fprintf(stderr, "kw: bad key\n"); goto out;
            }
            kw_hash160(mypub, comp ? 33 : 65, myh);

            /* The same three questions cosign asks of a redeem script, which
               this path never asked: does it name this key, does it need more
               than this key, and if it states a threshold is that threshold
               more than one. Without them a signer handed its own p2pkh script
               as a redeem signed with exit 0, and a 1-of-2 produced a complete
               spend out of the half of the split that exists to need two. */
            /* The effective script, not the argument. A psbt can already carry
               its redeem, in which case rl is zero and gating on it skipped
               every check: a 1-of-2 arriving inside the psbt got the one
               signature it needs. With no redeem at all this path signed an
               ordinary p2pkh input, which is a spend and not a co-signature.
               This command co-signs, so a redeem is required and the policy
               applies to whichever one the psbt will actually sign over. */
            {
                const uint8_t *er = NULL;
                size_t erl = 0;
                if (!kw_psbt_redeem(p, (size_t)vin, &er, &erl) || !erl) {
                    kw_tx_free(sprev); kw_secure_forget(sk, sizeof sk);
                    fprintf(stderr, "kw: psbt sign --wif co-signs a p2sh input and needs a "
                                    "redeem script;\n    this input carries none, and "
                                    "signing it would be a spend rather than a\n    "
                                    "co-signature\n");
                    goto out;
                }
                if (!comp || !cosign_script_ok(er, erl, mypub)) {
                    kw_tx_free(sprev); kw_secure_forget(sk, sizeof sk);
                    if (!comp)
                        fprintf(stderr, "kw: an uncompressed key cannot be named by a "
                                        "redeem script this checks\n");
                    goto out;
                }
            }

            for (size_t i = 0; i < kw_tx_nin(stx); i++) {
                const uint8_t *u = NULL;
                size_t ulen = 0;
                uint32_t pv = 0;
                uint8_t want[32], got[32];
                uint64_t v = 0;

                kw_tx_input_prevout(stx, i, want, &pv);
                if (!kw_psbt_utxo(p, i, &u, &ulen)) { known = 0; continue; }
                kw_hash256(u, ulen, got);
                if (memcmp(want, got, 32) != 0 ||
                    !kw_tx_output_at(u, ulen, pv, &v, NULL, 0, NULL)) { known = 0; continue; }
                if (v > KOINU_MAX_MONEY - sin) { known = 0; continue; }
                sin += v;
            }
            kw_tx_free(sprev);

            for (size_t o = 0; o < kw_tx_nout(stx); o++) {
                uint64_t ov = 0;
                const uint8_t *ospk = NULL;
                size_t ol = 0;
                char addr[128], amt[32];
                int mine;

                if (!kw_tx_output(stx, o, &ov, &ospk, &ol)) continue;
                if (ov > KOINU_MAX_MONEY - sout) { known = 0; break; }
                sout += ov;
                fmt_doge(ov, amt, sizeof amt);
                if (!spk_to_addr(cp, ospk, ol, addr, sizeof addr))
                    snprintf(addr, sizeof addr, "an unrecognised script");
                const uint8_t *oh = p2pkh_hash160(ospk, ol);
                mine = (oh && memcmp(oh, myh, 20) == 0);
                /* stderr, not stdout: this subcommand writes the psbt alone on
                   stdout so a caller can capture it, and a readback mixed into
                   that is a psbt its own tooling cannot read back. */
                fprintf(stderr, "out %zu %-5s %s DOGE to %s%s\n", o, mine ? "mine" : "pays",
                        amt, addr, mine ? " (this key)" : "");
            }

            if (known && sout <= sin) {
                uint64_t f = sin - sout;
                fprintf(stderr, "fee     %llu koinu, the inputs less the outputs\n",
                        (unsigned long long)f);
                if (!fee_ok(f, 10 + 148 * kw_tx_nin(stx) + 34 * kw_tx_nout(stx),
                            maxfee_arg)) {
                    kw_secure_forget(sk, sizeof sk);
                    goto out;
                }
            } else {
                fprintf(stderr, "kw: not every input carries the transaction it spends, "
                                "so the fee cannot be worked out and is not capped here; "
                                "the outputs above are what this signature commits to\n");
            }
        }

        int s = kw_psbt_sign(p, (size_t)vin, sk, KW_SIGHASH_ALL);
        kw_secure_forget(sk, sizeof sk);
        if (s != 1) {
            fprintf(stderr, s == -1 ? "kw: input already holds the maximum signatures\n"
                                    : "kw: sign failed; the input needs a --redeem script and "
                                      "the --utxo it spends, and the script must be the one that "
                                      "utxo pays\n");
            goto out;
        }
        rc = print_psbt(p);
    } else if (!strcmp(sub, "sigs")) {
        /* pubkey and signature per line, for a caller assembling its own
           scriptSig because its script does not classify */
        for (size_t i = 0; i < kw_tx_nin(kw_psbt_unsigned_tx(p)); i++) {
            if (vin >= 0 && (size_t)vin != i) continue;
            for (size_t k = 0;; k++) {
                uint8_t pk[33], sig[80]; size_t sl = sizeof sig;
                if (!kw_psbt_get_sig(p, i, k, pk, sig, &sl)) break;
                char ph[67], sh[161];
                kw_hex_encode(pk, 33, ph, sizeof ph);
                kw_hex_encode(sig, sl, sh, sizeof sh);
                printf("%zu %s %s\n", i, ph, sh);
            }
        }
        rc = 0;
    } else if (!strcmp(sub, "combine")) {
        for (int i = 0; i < nextra; i++) {
            /* Sized from the hex rather than into a fixed buffer: a psbt a
               counterparty hands back carries the same previous transactions,
               so what could not be written could not be read either. */
            size_t on = 0;
            uint8_t *o = read_hex_alloc(extra[i], "--psbt", &on);
            kw_psbt *q = kw_psbt_new();
            if (!q) { free(o); fprintf(stderr, "kw: out of memory\n"); goto out; }
            if (!o || !on || !kw_psbt_parse(o, on, q)) {
                fprintf(stderr, "kw: bad --psbt to combine\n");
                free(o); kw_psbt_free(q);
                goto out;
            }
            free(o);
            int okc = kw_psbt_combine(p, q);
            kw_psbt_free(q);
            if (!okc) { fprintf(stderr, "kw: those psbts describe different transactions\n"); goto out; }
        }
        rc = print_psbt(p);
    } else if (!strcmp(sub, "finalize")) {
        uint8_t ss[KW_TX_SCRIPT_MAX];
        size_t sl = read_hex_arg(script_arg, "--scriptsig", ss, sizeof ss);
        if (vin < 0 || (size_t)vin >= kw_tx_nin(kw_psbt_unsigned_tx(p))) { fprintf(stderr, "kw: no input %d\n", vin); goto out; }
        if (!sl || !kw_psbt_finalize(p, (size_t)vin, ss, sl)) goto out;
        rc = print_psbt(p);
    } else if (!strcmp(sub, "extract")) {
        kw_tx *t = kw_tx_new();
        if (!t) { fprintf(stderr, "kw: out of memory\n"); goto out; }
        if (!kw_psbt_extract(p, t)) {
            fprintf(stderr, "kw: every input needs a final scriptSig first\n");
            kw_tx_free(t);
            goto out;
        }
        uint8_t b[16384];
        size_t bn = kw_tx_serialize(t, b, sizeof b);
        kw_tx_free(t);
        if (bn) {
            char hex[32770]; kw_hex_encode(b, bn, hex, sizeof hex);
            printf("%s\n", hex); rc = 0;
        }
    } else { usage(); rc = 2; }

out:
    free(raw);
    kw_psbt_free(p);
    return rc;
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
        fprintf(stderr, "kw: %s\n", line);
    }
}

int main(int argc, char **argv)
{
    kw_log_set(log_to_stderr, NULL);          /* before anything can log */
    kw_no_core_dumps();                        /* before anything reads a secret */
    int net = 0, words = 12, change = 0, ninputs = 0, want_spk = 0, validate_pow = 0;
    int assume_yes = 0;
    int tor = 0, use_cf = 1, gap = 100, port = -1;
    uint32_t account = 0, index = 0;
    const char *path = NULL, *pass_arg = NULL, *seedpass_arg = NULL, *mnem_arg = NULL, *cmd = NULL;
    const char *xpub_arg = NULL;
    const char *to_arg = NULL, *fee_arg = NULL, *feerate_arg = NULL, *change_arg = NULL;
    const char *maxfee_arg = NULL;
    const char *node = "127.0.0.1", *utxos_arg = NULL, *wif_arg = NULL;
    const char *watch_arg = NULL, *outpoint_arg = NULL, *headers_arg = NULL, *tx_arg = NULL;
    const char *filters_arg = NULL, *daemon_arg = NULL, *redeem_arg = NULL, *utxo_arg = NULL;
    long cfbase_arg = 0;
    const char *daemon2_arg = NULL;
    long count_arg = 0;
    int want_filters = 0;
    const char *psbt_arg = NULL, *script_arg = NULL, *sub = NULL, *psbts[8];
    const char *groups_arg = NULL, *bpass_arg = NULL, *shares_arg = NULL;
    const char *format_arg = NULL, *id_arg = NULL;
    int group_threshold = -1;                  /* -1: every group given */
    int raw_only = 0;
    int npsbt = 0;
    long since = -1;
    long spacing = -1;
    kw_birthday birth = { 0, { 0 } };
    int have_birth = 0;
    int raw_seedpass = 0;
    int vin = -1, nsigs = 0, finish = 0, peers = 1;   /* -1: every input */
    const char *inputs[KW_TX_MAX_IN], *sigs[16];

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        #define NEXT() (++i < argc ? argv[i] : NULL)
        if      (!strcmp(a, "--testnet")) net = 1;
        else if (!strcmp(a, "--regtest")) net = 2;
        else if (!strcmp(a, "--keystore"))   path = NEXT();
        else if (!strcmp(a, "--passphrase")) pass_arg = NEXT();
        else if (!strcmp(a, "--seed-passphrase")) seedpass_arg = NEXT();
        else if (!strcmp(a, "--backup-passphrase")) bpass_arg = NEXT();
        else if (!strcmp(a, "--groups"))     groups_arg = NEXT();
        else if (!strcmp(a, "--shares"))     shares_arg = NEXT();
        else if (!strcmp(a, "--format"))     format_arg = NEXT();
        else if (!strcmp(a, "--id"))         id_arg = NEXT();
        else if (!strcmp(a, "--group-threshold")) {
            if (!arg_int("--group-threshold", NEXT(), 1, KW_SLIP39_MAX_GROUPS,
                         &group_threshold)) return 2; }
        else if (!strcmp(a, "--xpub"))       xpub_arg = NEXT();
        else if (!strcmp(a, "--mnemonic"))   mnem_arg = NEXT();
        else if (!strcmp(a, "--words"))    { if (!arg_int("--words", NEXT(), 12, 24, &words)) return 2; }
        else if (!strcmp(a, "--account"))  { if (!arg_u32("--account", NEXT(), KW_BIP32_HARDENED - 1, &account)) return 2; }
        else if (!strcmp(a, "--index"))    { if (!arg_u32("--index", NEXT(), KW_BIP32_HARDENED - 1, &index)) return 2; }
        else if (!strcmp(a, "--change"))     change = 1;
        else if (!strcmp(a, "--spk"))        want_spk = 1;
        else if (!strcmp(a, "--input"))    { const char *v = NEXT();
            /* dropping the extra ones quietly would sign a transaction spending less
               than was asked for, and the change output would absorb the difference */
            if (v && ninputs == KW_TX_MAX_IN) {
                fprintf(stderr, "kw: at most %d --input, consolidate first\n", KW_TX_MAX_IN);
                return 2;
            }
            if (v) inputs[ninputs++] = v; }
        else if (!strcmp(a, "--to"))         to_arg = NEXT();
        else if (!strcmp(a, "--fee"))        fee_arg = NEXT();
        else if (!strcmp(a, "--feerate"))    feerate_arg = NEXT();
        else if (!strcmp(a, "--maxfee"))     maxfee_arg = NEXT();
        else if (!strcmp(a, "--change-to"))  change_arg = NEXT();
        else if (!strcmp(a, "--node"))     { node = NEXT(); if (node && g_nnodes < 8) g_nodes[g_nnodes++] = node; }
        else if (!strcmp(a, "--port"))     { if (!arg_int("--port", NEXT(), 1, 65535, &port)) return 2; }
        else if (!strcmp(a, "--tor"))        tor = 1;
        else if (!strcmp(a, "--spv"))        use_cf = 0;
        else if (!strcmp(a, "--cf"))         use_cf = 1;
        else if (!strcmp(a, "--gap"))      { if (!arg_int("--gap", NEXT(), 1, 100000, &gap)) return 2; }
        else if (!strcmp(a, "--utxos"))      utxos_arg = NEXT();
        else if (!strcmp(a, "--wif"))        wif_arg = NEXT();
        else if (!strcmp(a, "--watch"))      watch_arg = NEXT();
        else if (!strcmp(a, "--outpoint"))   outpoint_arg = NEXT();
        else if (!strcmp(a, "--headers"))    headers_arg = NEXT();
        else if (!strcmp(a, "--filters"))    filters_arg = NEXT();
        else if (!strcmp(a, "--filters-base")) { uint32_t u = 0;
            if (!arg_u32("--filters-base", NEXT(), INT32_MAX, &u)) return 2;
            cfbase_arg = (long)u; }
        else if (!strcmp(a, "--since"))    { uint32_t u = 0;
            if (!arg_u32("--since", NEXT(), INT32_MAX, &u)) return 2;
            since = (long)u; }
        /* Only restore and backup verify read this, and cmd_new is not given
           it at all: a wallet derived from un-normalised bytes is one no other
           implementation can restore, and the point of refusing is that koinu
           stops making them. Reaching one that exists is a different act. */
        else if (!strcmp(a, "--seed-passphrase-bytes")) raw_seedpass = 1;
        else if (!strcmp(a, "--spacing")) { uint32_t u = 0;
            if (!arg_u32("--spacing", NEXT(), INT32_MAX, &u)) return 2;
            spacing = (long)u; }
        /* HEIGHT:HASH, both, because a height on its own names nothing a scan
           can check: with the hash it can say whether that block is on the
           chain it is syncing, and refuse a birthday from another network or
           one that was reorged out rather than start from a point that never
           existed. kw height --node HOST prints the pair. */
        else if (!strcmp(a, "--birthday")) {
            const char *v = NEXT();
            const char *colon = v ? strchr(v, ':') : NULL;
            uint32_t u = 0;
            char hbuf[16];
            if (!colon || (size_t)(colon - v) >= sizeof hbuf) {
                fprintf(stderr, "kw: --birthday wants HEIGHT:HASH, as kw height prints\n");
                return 2;
            }
            memcpy(hbuf, v, (size_t)(colon - v)); hbuf[colon - v] = 0;
            if (!arg_u32("--birthday", hbuf, INT32_MAX, &u)) return 2;
            if (!u) { fprintf(stderr, "kw: --birthday height 0 is the genesis block, "
                                      "which is the same as none\n"); return 2; }
            uint8_t disp[32];
            if (strlen(colon + 1) != 64 || !kw_hex_decode(colon + 1, 64, disp, sizeof disp)) {
                fprintf(stderr, "kw: --birthday hash is not 64 hex characters\n"); return 2;
            }
            /* kw height prints it the way a block explorer does, which is the
               reverse of how the header store holds it. */
            for (int k = 0; k < 32; k++) birth.hash[k] = disp[31 - k];
            birth.height = u;
            have_birth = 1;
        }
        else if (!strcmp(a, "--daemon")) {
            /* twice means two sources to compare, which is the only way the
               agreement cfcheck reports means anything */
            const char *v = NEXT();
            if (!daemon_arg) daemon_arg = v;
            else if (!daemon2_arg) daemon2_arg = v;
            else { fprintf(stderr, "kw: at most two --daemon sockets\n"); return 2; }
        }
        else if (!strcmp(a, "--with-filters")) want_filters = 1;
        else if (!strcmp(a, "--count"))    { uint32_t u = 0;
            if (!arg_u32("--count", NEXT(), 2000, &u)) return 2;
            count_arg = (long)u; }
        else if (!strcmp(a, "--tx"))         tx_arg = NEXT();
        else if (!strcmp(a, "--redeem"))     redeem_arg = NEXT();
        else if (!strcmp(a, "--utxo"))       utxo_arg = NEXT();
        else if (!strcmp(a, "--psbt"))     { const char *v = NEXT();
            /* Dropping the ninth would combine eight parties and report success,
               losing a signature nobody was told about. */
            if (!psbt_arg) psbt_arg = v;
            else if (npsbt == 8) { fprintf(stderr, "kw: at most %d --psbt to combine\n", 9); return 2; }
            else if (v) psbts[npsbt++] = v; }
        else if (!strcmp(a, "--scriptsig"))  script_arg = NEXT();
        else if (!strcmp(a, "--vin"))      { if (!arg_int("--vin", NEXT(), 0, KW_TX_MAX_IN - 1, &vin)) return 2; }
        else if (!strcmp(a, "--sig"))      { const char *v = NEXT();
            if (v && nsigs == 15) { fprintf(stderr, "kw: at most 15 --sig\n"); return 2; }
            if (v) sigs[nsigs++] = v; }
        else if (!strcmp(a, "--finish"))     finish = 1;
        else if (!strcmp(a, "--peers"))    { if (!arg_int("--peers", NEXT(), 1, 64, &peers)) return 2; }
        else if (!strcmp(a, "--validate-pow")) validate_pow = 1;
        else if (!strcmp(a, "--yes"))        assume_yes = 1;
        else if (!strcmp(a, "--raw"))        raw_only = 1;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (!strcmp(a, "--version")) { printf("kw %s\n", KW_VERSION); return 0; }
        else if (a[0] != '-' && !cmd)        cmd = a;
        else if (a[0] != '-' && !sub)        sub = a;
        else { usage(); return 2; }
        #undef NEXT
    }
    if (!cmd) { usage(); return 2; }
    if (gap < 1) gap = 1;

    /* Every derivation and signature needs the curve context, and it fails when the
       rng does. Without this check a machine with no getrandom, which is a seccomp
       filter and no /dev/urandom away, would run every command with the context down.
       kwui has always checked; this did not. */
    g_account = account;
    if (!kw_ec_start()) { fprintf(stderr, "kw: no entropy, so no curve context\n"); return 1; }
    const kw_chainparams *cp = chain_for(net);
    /* No --node: the dns seeds supply the peers. Gated on the command needing one
       rather than on --peers, which left every default invocation pointing at
       127.0.0.1 and failing there: --peers is 1 unless asked otherwise, so a plain
       kw height reached no network at all while the README said the seeds would
       supply it. Offline commands are excluded so making a key or signing does not
       announce itself with a dns lookup, and --daemon asks kwd rather than a peer. */
    /* sweep is two commands sharing a name and only one of them is networked.
       Naming it here resolved the seeds for the signing half too, so the run
       holding a private key announced itself with a dns lookup before it had
       even read the key, which is the thing the split exists to prevent.
       --watch is the half that finds coins; --wif opens nothing. */
    int wants_peer = (!strcmp(cmd, "scan") || !strcmp(cmd, "height") ||
                      (!strcmp(cmd, "sweep") && watch_arg) ||
                      !strcmp(cmd, "cfcheckpoints") ||
                      !strcmp(cmd, "send") ||
                      (!strcmp(cmd, "outpoint") && !daemon_arg));
    if (g_nnodes == 0 && wants_peer) {
        const char *sn = seed_nodes(cp, tor);
        if (sn) node = sn;
    }
    int rc;
    if      (!strcmp(cmd, "new"))     rc = cmd_new(cp, path, pass_arg, have_birth ? &birth : NULL, seedpass_arg, words);
    else if (!strcmp(cmd, "restore")) rc = cmd_restore(cp, path, have_birth ? &birth : NULL, pass_arg, seedpass_arg, mnem_arg, raw_seedpass);
    else if (!strcmp(cmd, "address")) rc = cmd_address(cp, path, pass_arg, account, (uint32_t)change, index, want_spk);
    else if (!strcmp(cmd, "scan"))    rc = cmd_scan(cp, path, pass_arg, xpub_arg, node, port, tor, use_cf, gap, utxos_arg, headers_arg, filters_arg, peers, validate_pow, since);
    else if (!strcmp(cmd, "sign"))    rc = cmd_sign(cp, path, pass_arg, (char **)inputs, ninputs, to_arg, fee_arg, feerate_arg, maxfee_arg, change_arg, utxos_arg, gap, raw_only);
    else if (!strcmp(cmd, "sweep"))   rc = cmd_sweep(cp, wif_arg, to_arg, watch_arg, node, port, tor, use_cf, fee_arg, feerate_arg, maxfee_arg, utxos_arg, headers_arg, filters_arg, peers, validate_pow);
    else if (!strcmp(cmd, "height"))  rc = cmd_height(cp, node, port, tor, headers_arg, peers, validate_pow);
    else if (!strcmp(cmd, "cfcheckpoints")) {
        /* --since means a start height everywhere else in this tool and meant a
           spacing only here, two lines apart in the same usage text. Refused
           rather than read as a spacing: --since 6400000 would have produced a
           one-entry table that looks like a generator failure. */
        if (since >= 0) {
            fprintf(stderr, "kw: cfcheckpoints takes --spacing, not --since; --since is a "
                            "start height\n    elsewhere and this would have been read as "
                            "a spacing of %ld\n", since);
            return 2;
        }
        rc = cmd_cfcheckpoints(cp, node, port, tor, headers_arg, peers, spacing, validate_pow);
    }
    else if (!strcmp(cmd, "cfcheck")) rc = cmd_cfcheck(cp, daemon_arg, daemon2_arg, since, count_arg, want_filters);
    else if (!strcmp(cmd, "cfbase"))  rc = cmd_cfbase(cp, filters_arg, cfbase_arg);
    else if (!strcmp(cmd, "outpoint")) rc = cmd_outpoint(cp, watch_arg, outpoint_arg, node, port, tor, use_cf, headers_arg, filters_arg, since, daemon_arg, peers, validate_pow);
    else if (!strcmp(cmd, "send"))    rc = cmd_send(cp, tx_arg, node, port, tor, assume_yes);
    else if (!strcmp(cmd, "backup"))  rc = cmd_backup(cp, sub, path, raw_seedpass, pass_arg, seedpass_arg, mnem_arg, groups_arg, group_threshold, bpass_arg, shares_arg, format_arg, id_arg);
    else if (!strcmp(cmd, "export"))  rc = cmd_export(cp, sub, path, pass_arg, account);
    else if (!strcmp(cmd, "psbt"))    rc = cmd_psbt(cp, sub, psbt_arg, tx_arg, redeem_arg, utxo_arg, wif_arg, script_arg, psbts, npsbt, vin, path, pass_arg, xpub_arg, utxos_arg, to_arg, fee_arg, feerate_arg, maxfee_arg, change_arg, gap);
    else if (!strcmp(cmd, "cosign"))  rc = cmd_cosign(cp, tx_arg, redeem_arg, utxo_arg, wif_arg, vin, sigs, nsigs, finish);
    else { usage(); rc = 2; }
    kw_ec_stop();
    return rc;
}
