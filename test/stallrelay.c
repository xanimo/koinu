/* koinu.dog - a tcp relay that stops mid-message on request
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 bluezr
 *
 * usage: stallrelay LISTEN_PORT NODE_PORT TRIGGER_FILE [once|dribble|long|unread]
 *
 * Passes both directions untouched until TRIGGER_FILE appears. From then on the
 * connection open at that moment is told nothing the node says, and is sent the
 * first byte of a ping instead ("once") or the whole 32 bytes one at a time
 * ("dribble"). Later connections pass untouched, so kwd can still redial.
 *
 * "long" sends the header of a one-megabyte inv and then its payload a byte
 * every fifty milliseconds: bytes that never stop arriving, each inside any
 * read timeout longer than that, on a message that never ends. "unread" sends
 * whole pings without pause and reads nothing kwd says from then on, so the
 * pongs back up until kwd's send blocks.
 *
 * In C because the suite has no interpreter but the shell, and a byte-at-a-time
 * relay in bash cannot keep up with a headers sync.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Regtest magic, the command, the length, the checksum of eight 0x01 bytes,
   then the payload. For "once" and "dribble" what it says does not matter, only
   that it never finishes, and the checksum here was not the payload's for as
   long as that was all it was used for. "unread" needs kwd to take each one
   whole and answer it. */
static const unsigned char PING[32] = {
    0xfa, 0xbf, 0xb5, 0xda,
    'p', 'i', 'n', 'g', 0, 0, 0, 0, 0, 0, 0, 0,
    0x08, 0x00, 0x00, 0x00,
    0x72, 0x83, 0x38, 0xd9,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
};

/* The header of a message a node sends unasked, announcing a megabyte. The
   checksum is never reached. */
static const unsigned char LONG_HDR[24] = {
    0xfa, 0xbf, 0xb5, 0xda,
    'i', 'n', 'v', 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x00, 0x00, 0x10, 0x00,
    0x00, 0x00, 0x00, 0x00
};

static int listen_on(int port)
{
    struct sockaddr_in a;
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    if (s < 0) return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 4) < 0) {
        close(s);
        return -1;
    }
    return s;
}

static int dial(int port)
{
    struct sockaddr_in a;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
        close(s);
        return -1;
    }
    return s;
}

static int all(int fd, const unsigned char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return 0;
        p += w;
        n -= (size_t)w;
    }
    return 1;
}

int main(int argc, char **argv)
{
    int lport, nport, dribble, longmsg, unread, srv, first = 1;
    const char *trigger;

    if (argc < 4) {
        fprintf(stderr, "usage: %s LISTEN_PORT NODE_PORT TRIGGER_FILE [once|dribble|long|unread]\n",
                argv[0]);
        return 2;
    }
    lport = atoi(argv[1]);
    nport = atoi(argv[2]);
    trigger = argv[3];
    dribble = argc > 4 && !strcmp(argv[4], "dribble");
    longmsg = argc > 4 && !strcmp(argv[4], "long");
    unread = argc > 4 && !strcmp(argv[4], "unread");

    signal(SIGPIPE, SIG_IGN);
    if ((srv = listen_on(lport)) < 0) {
        fprintf(stderr, "stallrelay: cannot listen on %d: %s\n", lport, strerror(errno));
        return 1;
    }
    printf("stallrelay: %d -> %d, %s\n", lport, nport,
           dribble ? "dribble" : longmsg ? "long" : unread ? "unread" : "once");
    fflush(stdout);

    for (;;) {
        struct stat st;
        int kwd = accept(srv, NULL, NULL), node, mine, held = 0, sent = 0;

        if (kwd < 0) continue;
        if ((node = dial(nport)) < 0) {
            close(kwd);
            continue;
        }
        /* Only the first connection is stalled, since the redial after a drop
           has to work or this measures a dead peer rather than a slow one. */
        mine = first;
        first = 0;

        for (;;) {
            struct pollfd fd[2] = { { kwd, POLLIN, 0 }, { node, POLLIN, 0 } };
            unsigned char buf[65536];
            ssize_t r;

            if (mine && !held && stat(trigger, &st) == 0) held = 1;
            if (held) fd[1].events = 0;   /* the node backs up where it stands */

            /* Short either way. Waiting on traffic meant the trigger was not
               noticed until the next byte moved, and a kwd that has gone idle
               sends none, so nothing was ever stalled and the test passed
               against the defect it was written for. */
            if (held && unread) fd[0].events = 0;   /* and kwd's words back up too */
            if (poll(fd, 2, held && (longmsg || unread) ? 0 : 200) < 0) break;

            if (held && longmsg) {
                static const unsigned char zero = 0;
                struct timespec ts = { 0, 50 * 1000 * 1000 };
                if (!sent) { if (!all(kwd, LONG_HDR, sizeof LONG_HDR)) break; sent = 1; }
                else if (!all(kwd, &zero, 1)) break;
                nanosleep(&ts, NULL);
            } else if (held && unread) {
                /* blocks once kwd stops reading, which is while its own send is
                   blocked on the pongs nobody takes */
                if (!all(kwd, PING, sizeof PING)) break;
            } else if (held && sent < (dribble ? (int)sizeof PING : 1)) {
                if (!all(kwd, PING + sent, 1)) break;
                sent++;
                /* A tenth of a second rather than the review's ten: all 32
                   bytes must still be outstanding when kwd is next asked. */
                if (dribble) {
                    struct timespec ts = { 0, 100 * 1000 * 1000 };
                    nanosleep(&ts, NULL);
                }
            }

            if (fd[0].revents & POLLIN) {
                r = read(kwd, buf, sizeof buf);
                if (r <= 0) break;
                if (!all(node, buf, (size_t)r)) break;
            }
            if ((fd[1].revents & POLLIN) && !held) {
                r = read(node, buf, sizeof buf);
                if (r <= 0) break;
                if (!all(kwd, buf, (size_t)r)) break;
            }
        }
        close(kwd);
        close(node);
    }
}
