/*
 * THE ESTATE'S PEERS AS PLAIN ROWS, in C (fuzznet sec 1825): what
 * gui/estate_tree shows, gathered through a node by a program that links no
 * Qt Widgets -- raidcfgd's daemon, netcfgd's -- and written down a line a
 * peer for a tray that is not the node's user to read back.
 *
 * WORDS as the tree's (sec 1820): a MACHINE is the computer, what
 * `host/machine` groups; a PEER is one host key.
 *
 * NO CAP: the caller gives the room, and is told how many there are.
 */
#ifndef FZN_LOCAL_ESTATE_H
#define FZN_LOCAL_ESTATE_H

#include "rpc.h"
#include "rpc_err.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A SETTING'S VALUE as stored, at most 256 bytes (state/setting.h's
 * FZN_SETTING_VALUE_MAX), and the terminator. */
#define FZN_RPC_ESTATE_TEXT_MAX 256u

typedef struct fzn_rpc_estate_row {
	char machine[17]; /* host/machine's 16 hex digits; empty for a peer naming none */
	char peer[65];    /* the peer's key, 64 hex digits */
	char name[FZN_RPC_ESTATE_TEXT_MAX + 1u];    /* its host/name; empty for none */
	char program[FZN_RPC_ESTATE_TEXT_MAX + 1u]; /* its host/program; empty for none */
	char address[FZN_RPC_PEER_ADDRESS_MAX + 1]; /* where it is reached, as listed */
	int64_t heard_s;     /* seconds since its machine was heard; -1 never */
	int self;            /* this peer */
	int unlinked;
	uint32_t holds;      /* holds standing on it now */
	uint64_t held_until; /* seconds since 1970; 0 none */
	uint64_t idle_off_s; /* its host/idle-off; 0 never switched off */
	int wakeable;        /* its host/wake is set */
	uint32_t alarms;     /* alarms standing on it */
	char worst[9];       /* the worst one's level word; empty for none */
	int lost;            /* marked lost or stolen on this device (sec 1831) */
	int keeps_place;     /* its location/enabled (sec 2190): 1 on, 0 off, -1 it says nothing; in no line below */
	int beside;          /* another here is on its machine by the word of both, each having heard the other there (sec 2194); in no line */
	int ring_refused;    /* it makes this device ring no more (sec 2194): FZN_RPC_RING_REFUSED or _BARRED, 0 it may; in no line */
	int out;             /* out of the estate as the node judges it (sec 2198): taken out, or lost here; in no line */
	char groups[FZN_RPC_ESTATE_TEXT_MAX + 1u]; /* the groups it is in (group/member, sec 868), one space between; in no line */
	char version[33];    /* the fuzznet it runs, as 0.60 (host/version, sec 2355); empty from one that does not say; in no line */
	char acts_as[65];    /* the key it is in charge as (host/acts-as, sec 1949); empty for its own; in no line */
} fzn_rpc_estate_row_t;

/* THE ROWS, through the node: this peer first, then each sibling, into
 * `rows`, room for `cap`. `*n` how many there are: FZN_RPC_OK when all were
 * written, FZN_RPC_ERR_BUFFER_TOO_SMALL with the first `cap` when there are
 * more -- ask again with `*n` rows' room; `cap` 0 asks how many alone. Else the node's failure, `*n` 0. */
int fzn_rpc_estate_rows(fzn_rpc_t *c, fzn_rpc_estate_row_t *rows, size_t cap, size_t *n);

/* ONE ROW AS ONE LINE, without its newline, for a file a tray reads back:
 *
 *   PEER MACHINE NAME PROGRAM ADDRESS HEARD SELF UNLINKED HOLDS HELD_UNTIL
 *   IDLE_OFF WAKE ALARMS WORST LOST
 *
 * the texts %XX-escaped (local/escape.h), `-` for empty and `%2d` for a lone
 * `-`; HEARD `-` for never; flags 0 or 1; LOST left out of a line written
 * before it was known, and read as 0. The length, or 0 when `cap` is
 * short (FZN_RPC_ESTATE_LINE_MAX is always enough). */
#define FZN_RPC_ESTATE_LINE_MAX (64u + 17u + 3u * (2u * 3u * FZN_RPC_ESTATE_TEXT_MAX) + 9u * 21u + 9u + 32u)
size_t fzn_rpc_estate_row_line(const fzn_rpc_estate_row_t *r, char *out, size_t cap);
/* AND BACK: 1 with `*r`, 0 for a line that is not one. */
int fzn_rpc_estate_row_read(const char *line, size_t len, fzn_rpc_estate_row_t *r);

#ifdef __cplusplus
}
#endif

#endif /* FZN_LOCAL_ESTATE_H */
