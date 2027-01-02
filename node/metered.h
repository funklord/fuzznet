/*
 * A CONNECTION PAID BY AMOUNT, project.md sec 2400: whether this host's is,
 * by whose word, and what waits for another because of it.
 *
 * WHOSE WORD: a person's (the setting net/metered), then a program's here that
 * the device's own system told (`say`, as on a phone), then the machine's
 * network manager's (`node/netman.h`). Nobody's word is a connection that is
 * not metered: most are not, and a file held back on a guess is a copy nobody
 * has and nobody is told of.
 *
 * WHAT WAITS: a file larger than a size that nobody asked for in person, in
 * either direction. What somebody asked for never does.
 *
 * NO CLOCK AND NO I/O: the caller says what time it is, in milliseconds of a
 * clock that only goes on.
 */
#ifndef FZN_NODE_METERED_H
#define FZN_NODE_METERED_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"

/* What one that may know says, in the order of node/metered_wire.situ. */
typedef enum {
	FZN_METERED_UNKNOWN = 0,
	FZN_METERED_FREE = 1,
	FZN_METERED_PAID = 2
} fzn_metered_word_t;

typedef enum {
	FZN_METERED_BY_NOBODY = 0,
	FZN_METERED_BY_SYSTEM = 1,
	FZN_METERED_BY_PROGRAM = 2,
	FZN_METERED_BY_CHOICE = 3
} fzn_metered_why_t;

typedef struct {
	fzn_metered_word_t chosen, program, system;
	int now;           /* a person chose not to wait, until the connection is another */
	int metered;       /* as last judged by `fzn_metered_judge` */
	uint64_t since_ms; /* when that last changed; 0 before the first judging */
} fzn_metered_t;

/* WHETHER THE CONNECTION IS METERED by what is known, and whose word it is
 * (`why` may be NULL). */
int fzn_metered_by(const fzn_metered_t *m, fzn_metered_why_t *why);

/* JUDGED NOW: 1 where it changed since it last was. A connection that is no
 * longer metered ends a person's choice not to wait, which was about this one. */
int fzn_metered_judge(fzn_metered_t *m, uint64_t now_ms);

/* WHETHER FILES WAIT at all: metered, and nobody chose not to. */
int fzn_metered_holding(const fzn_metered_t *m);

/* WHETHER A FILE OF `length` BYTES WAITS: nobody asked for it in person, and
 * it is larger than `limit`. */
int fzn_metered_waits(const fzn_metered_t *m, uint64_t length, uint64_t limit, int in_person);

/* ---- hosts, each until a time ----
 *
 * TWO LISTS OF THESE: the hosts that said their connection is metered, asked
 * for nothing large by itself until `at_ms`; and the hosts this one told so,
 * owed a word when it is over, next tried at `at_ms`. Grown as they come. */
typedef struct {
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t at_ms;
	unsigned tries;
} fzn_metered_host_t;

typedef struct {
	fzn_metered_host_t *rows;
	size_t count, room;
} fzn_metered_hosts_t;

/* `key` NOTED until `at_ms`: 1 where it was not there, 0 where it was and its
 * time is this one now, -1 for no memory. */
int fzn_metered_hosts_note(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN], uint64_t at_ms);
/* `key`'s row, or NULL. Not past the next note or forgetting. */
fzn_metered_host_t *fzn_metered_hosts_of(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN]);
/* `key` FORGOTTEN: 1 where it was there. */
int fzn_metered_hosts_forget(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN]);
/* THOSE WHOSE TIME IS OVER forgotten: how many were. */
size_t fzn_metered_hosts_expire(fzn_metered_hosts_t *h, uint64_t now_ms);
void fzn_metered_hosts_free(fzn_metered_hosts_t *h);

#endif /* FZN_NODE_METERED_H */
