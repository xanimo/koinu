/* koinu.dog - the wallet journal
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr */

#include "journal_internal.h"
#include "hex.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

kw_journal *kw_journal_new(void)
{
    return (kw_journal *)calloc(1, sizeof(kw_journal));
}

void kw_journal_free(kw_journal *j)
{
    if (!j) return;
    free(j->e);
    free(j);
}

size_t kw_journal_count(const kw_journal *j) { return j ? j->count : 0; }

const kw_journal_entry *kw_journal_at(const kw_journal *j, size_t i)
{
    if (!j || i >= j->count) return NULL;
    return &j->e[i];
}

char *kw_journal_path(const char *utxos, char *out, size_t cap)
{
    snprintf(out, cap, "%s.journal", utxos ? utxos : "wallet.utxos");
    return out;
}

static int push(kw_journal *j, const kw_journal_entry *e)
{
    if (j->count == j->cap) {
        size_t want = j->cap ? j->cap * 2 : 32;
        kw_journal_entry *n = (kw_journal_entry *)realloc(j->e, want * sizeof *n);
        if (!n) return 0;
        j->e = n; j->cap = want;
    }
    j->e[j->count++] = *e;
    return 1;
}

int kw_journal_add(kw_journal *j, const kw_journal_entry *e)
{
    return push(j, e);
}

int kw_journal_load(kw_journal *j, const char *path)
{
    if (!j || !path) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 1;                       /* nothing has happened yet */

    char line[512];
    int ok = 1;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '\n' || line[0] == '#') continue;
        /* A last line with no newline is an append cut short, not an entry. */
        if (!strchr(line, '\n') && feof(f)) break;
        kw_journal_entry e;
        memset(&e, 0, sizeof e);
        char dir[8], txid[80];
        unsigned long long when, amount, fee;
        unsigned vout, height;
        if (sscanf(line, "%llu %7s %79s %u %u %llu %llu %79s",
                   &when, dir, txid, &vout, &height, &amount, &fee, e.addr) != 8)
            { ok = 0; break; }
        if (strlen(txid) != 64 || !kw_hex_decode(txid, 64, e.txid, 32)) { ok = 0; break; }
        if      (!strcmp(dir, "in"))  e.dir = KW_JOURNAL_IN;
        else if (!strcmp(dir, "out")) e.dir = KW_JOURNAL_OUT;
        else { ok = 0; break; }
        e.when = when; e.vout = vout; e.height = height;
        e.amount = amount; e.fee = fee;
        if (!push(j, &e)) { ok = 0; break; }
    }
    fclose(f);
    return ok;
}

int kw_journal_append(const char *path, const kw_journal_entry *e)
{
    if (!path || !e) return 0;
    char txid[65];
    if (!kw_hex_encode(e->txid, 32, txid, sizeof txid)) return 0;

    char line[512];
    int n = snprintf(line, sizeof line, "%llu %s %s %u %u %llu %llu %s\n",
                     (unsigned long long)e->when,
                     e->dir == KW_JOURNAL_OUT ? "out" : "in",
                     txid, e->vout, e->height,
                     (unsigned long long)e->amount, (unsigned long long)e->fee,
                     e->addr[0] ? e->addr : "-");
    if (n <= 0 || (size_t)n >= sizeof line) return 0;

    /* O_EXCL first so we know whether this call created the file. fsyncing the
       data makes the bytes durable but not the name, and on the spend that
       creates the journal a crash in that window leaves no journal at all, which
       kw_change_index reads as "no index used" and answers 0. Only the creating
       write pays for the directory sync. */
    int created = 1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0600);
    if (fd < 0) {
        /* An existing journal has to be ours, a regular file, and private. */
        struct stat st;
        created = 0;
        fd = open(path, O_RDWR | O_APPEND | O_NOFOLLOW);
        if (fd < 0) return 0;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
            ((st.st_mode & 077) && fchmod(fd, 0600) != 0)) {
            close(fd);
            return 0;
        }
        /* Cut a torn last line off, or this entry would be glued to it. */
        if (st.st_size > 0) {
            char tail[512];
            off_t from = st.st_size > (off_t)sizeof tail ? st.st_size - (off_t)sizeof tail : 0;
            ssize_t got = pread(fd, tail, (size_t)(st.st_size - from), from);
            if (got <= 0) { close(fd); return 0; }
            if (tail[got - 1] != '\n') {
                ssize_t k = got;
                while (k > 0 && tail[k - 1] != '\n') k--;
                if ((k == 0 && from > 0) || ftruncate(fd, from + k) != 0) { close(fd); return 0; }
            }
        }
    }
    size_t off = 0, len = (size_t)n;
    int ok = 1;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w <= 0) { ok = 0; break; }
        off += (size_t)w;
    }
    /* A lost entry is not lost money, it is a change address handed out twice,
       since kw_change_index reads this to know an index was used. Cheap to make
       durable at one entry per spend. */
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;

    if (ok && created) {
        char dir[4200];
        snprintf(dir, sizeof dir, "%s", path);
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0'; else snprintf(dir, sizeof dir, ".");
        int dfd = open(dir, O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) { if (fsync(dfd) != 0) ok = 0; close(dfd); }
    }
    return ok;
}

int kw_journal_has(const kw_journal *j, const uint8_t txid[32], uint32_t vout, int dir)
{
    if (!j) return 0;
    for (size_t i = 0; i < j->count; i++)
        if (j->e[i].dir == dir && j->e[i].vout == vout &&
            memcmp(j->e[i].txid, txid, 32) == 0) return 1;
    return 0;
}

int kw_journal_record(const char *path, const kw_journal_entry *e)
{
    if (!path || !e) return 0;
    kw_journal *j = kw_journal_new();
    if (!j) return 0;
    if (!kw_journal_load(j, path)) { kw_journal_free(j); return 0; }
    int have = kw_journal_has(j, e->txid, e->vout, e->dir);
    kw_journal_free(j);
    return have ? 1 : kw_journal_append(path, e);
}
