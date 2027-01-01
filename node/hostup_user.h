/*
 * HOSTUP FOR A MACHINE'S OWN USERS, project.md sec 1944: the procedure a program that serves a
 * machine's node (netcfgd, diskcfgd, any to come) offers the people logged in to that machine,
 * who are no members of its estate and so have none of the node's verbs. Each program carried
 * a copy and the copies drifted (netcfgd's note of 2026-12-23); this is the one.
 *
 *     hold MACHINE SECONDS [WHY]   held 1 to 604800 s, as `NAME-UID_WHY`
 *     release MACHINE [WHY]        that hold let go
 *     on MACHINE, off MACHINE      the plain switch (sec 1827)
 *     get MACHINE                  as `get hostup`
 *     list [FROM]                  as `list hostup`, each row with the two hosts' names after it,
 *                                  `ROW,TARGET_NAME,HOLDER_NAME`, `-` for a host the estate does
 *                                  not name; as many rows as fit FZN_HOSTUP_USER_PAGE_MAX, MORE
 *                                  1 where there are others, to be asked for from FROM + SHOWN
 *     switch-off                   whether the program serving this machine's store switches the
 *                                  machine off, sec 2070: `ok yes BY IDLE VERSION PID`, `ok no -
 *                                  IDLE VERSION PID`, or `ok unknown` where its face says nothing
 *                                  (a build older than sec 2070); asked of `ask` as the line
 *                                  FZN_HOSTUP_USER_SWITCH_OFF_ASK
 *
 * MACHINE is `self`, a host's name, or the start of its key, four hex digits or more: a start
 * shorter than fuzznet's sixteen is made whole among the estate's hosts, and one two hosts
 * share is refused rather than chosen between, as a hold may wake a machine.
 *
 * A HOST'S NAME, sec 2094, is UTF-8 that draws (sec 2087), as `host/name` holds it: 1 to 32
 * bytes there, "\xc3\x85sas telefon". On the line, MACHINE and each name `list` writes are one
 * word in the local grammar's escape (`local/escape.h`): a byte up to a space, a `%`, a comma or
 * DEL as `%` and two lower-case hex digits, every byte past ASCII as it stands --
 * "\xc3\x85sas%20telefon". A reader unescapes a listed name, which is at most
 * FZN_HOSTUP_USER_NAME_SHOWN_MAX bytes so written; one that does not unescape, draw or fit is
 * never listed, `-` in its place. Before sec 2094 a name was letters, digits, `.`, `_` and `-`
 * alone, and a host named past ASCII was `-` and could not be held by its name.
 *
 * WHO MAY is the serving program's: `may` is asked with the kind and whether the machine is
 * another, and answers NULL for yes or the sentence of its refusal. The tag is made from the
 * caller's uid, name and number both, so `a.b` and `a_b`, `Root` and `root`, are not one owner
 * who could let another's hold go (diskcfgd's review, 2026-12-14).
 *
 * The answer ends at its last word: a reader comparing "ok" read "ok\n" as a refusal.
 */
#ifndef FZN_NODE_HOSTUP_USER_H
#define FZN_NODE_HOSTUP_USER_H

#include <stddef.h>
#include <sys/types.h>

/* A MACHINE word's bytes unescaped at most, a key's 64 hex digits; and a listed name's, written
 * escaped, three bytes for each. */
#define FZN_HOSTUP_USER_NAME_MAX 64u
#define FZN_HOSTUP_USER_NAME_SHOWN_MAX (3u * FZN_HOSTUP_USER_NAME_MAX)

/* A PAGE OF `list`, escaped once more, as a procedure's answer is for a caller in text: under
 * FZN_DAEMON_CALL_ESCAPED_MAX, 1020, past which such a caller gets a refusal and no list. */
#define FZN_HOSTUP_USER_PAGE_MAX 1000u

typedef enum fzn_hostup_user_kind {
	FZN_HOSTUP_USER_READ = 0, /* get, list */
	FZN_HOSTUP_USER_HOLD = 1, /* hold, release, on */
	FZN_HOSTUP_USER_OFF = 2   /* off: a machine nothing holds may be somebody's at its keyboard */
} fzn_hostup_user_kind_t;

/* NULL to let it be, or why not, in a sentence the caller is shown. */
typedef const char *(*fzn_hostup_user_may_t)(void *ctx, fzn_hostup_user_kind_t kind, int other_machine);

/* One of the node's lines asked, `said` its answer: the length, 0 for none. */
typedef size_t (*fzn_hostup_user_ask_t)(void *ctx, const char *line, char *said, size_t cap);

/* THE ANSWER to `line`, `len` bytes, from the user `uid`, into `reply`: its length, the line end
 * stripped. Over `ask`, the node's own verbs. */
size_t fzn_hostup_user(const char *line, size_t len, uid_t uid, fzn_hostup_user_may_t may, void *may_ctx,
                       fzn_hostup_user_ask_t ask, void *ask_ctx, char *reply, size_t cap);

/* ---- THE FACE'S WAY OFF, beside its claim, sec 2070 ----------------------------------
 *
 * A store has one face (sec 132, 1886), and only the face switches its machine off (sec 1943):
 * the programs following it run no hostup. An older face may have no way off where a newer
 * follower has one -- netcfgd 0.94-003 before diskcfgd (diskcfgd, 20261225T1401Z) -- and
 * nothing said so. So the face writes, in its store beside `claim`, whether it can, by what,
 * the idle time it acts on, how much of the node it carries, its fuzznet version and its pid:
 *
 *     switches-off yes|no
 *     by --switch-off=|start.conf|found|-
 *     idle-off SECONDS
 *     carries N
 *     version V
 *     pid P
 *
 * One line a key, in any order, an unknown key passed over, so the file can grow. */
#define FZN_FACE_OFF_FILE "face-switch-off"
#define FZN_HOSTUP_USER_SWITCH_OFF_ASK "face switch-off"

typedef struct fzn_face_off {
	int switches_off;              /* 1 where the face has a way to switch the machine off */
	char by[16];                   /* where its way off came from, one word; "-" for none */
	unsigned long long idle_off_s; /* the idle time it acts on, 0 for none */
	unsigned carries;              /* of the node's parts, as sec 1886 counts them */
	char version[16];              /* fuzznet's, of the face's build */
	long pid;
} fzn_face_off_t;

/* HOW MUCH OF THE NODE A PROGRAM CARRIES, sec 1886 and 2070: one, each part its build has, one
 * for its own verbs, and one for a way to switch its machine off; `fewer` taken away (a test's). */
unsigned fzn_face_carries(unsigned parts, int own_verbs, int way_off, unsigned fewer);

/* WRITTEN into DIR, whole or not at all (a file beside it, renamed over): 1 written. */
int fzn_face_off_write(const char *dir, const fzn_face_off_t *off);

/* READ from DIR: 1 read, its process running; 0 none there, or its process gone (a face that
 * ended unclean); -1 there and not read. */
int fzn_face_off_read(const char *dir, fzn_face_off_t *off);

/* THE `switch-off` ANSWER for what fzn_face_off_read returned: its length, 0 where it would not
 * fit. */
size_t fzn_face_off_said(int read, const fzn_face_off_t *off, char *out, size_t cap);

#endif
