/*
 * FUZZNETD'S NODE AS A CALL, sec 666 stage 3 (sec 670): everything fuzznetd
 * does -- its options, its store, the claim and the face or follower it
 * makes this process, the local and remote hops and the rounds -- behind
 * one function, so another daemon of the same identity's work (fzpd, sec
 * 666) runs this node rather than a copy of it. fuzznetd's own main is a
 * call to it with no extension.
 *
 * ONCE PER PROCESS, and it does not return while it serves, unless asked to
 * by `fzn_daemon_stop`: it reads its options from `argv` as fuzznetd's
 * command line, keeps `argv` to start again in place (sec 638), installs
 * signal handlers and an atexit, and answers the process's exit status.
 */
#ifndef FZN_NODE_DAEMON_H
#define FZN_NODE_DAEMON_H

#include <stddef.h>
#include <stdint.h>

#include "hostup_user.h"
#include "presets.h"
#include "../chain/authz.h"
#include "../chain/chain.h"
#include "../local/peer.h"
#include "../local/vocabulary.h"
#include "../state/schema.h"

/* AN OPTION A DAEMON TAKES BESIDE FUZZNET'S, sec 673: `name` as it is
 * typed, `--profile`; with `takes_value`, given as `--profile=VALUE`, and
 * without it, alone. `help` is its line in the usage text, or NULL. */
typedef struct fzn_daemon_option {
	const char *name;
	int takes_value;
	const char *help;
} fzn_daemon_option_t;

/* A PROCEDURE, sec 853, a generic remote procedure call: a NAME of a-z and
 * 0-9, 1 to 32 bytes, and what answers it. `caller` is the calling host's
 * key, an estate member's -- fuzznet calls no procedure for anybody else --
 * or NULL for a local caller, whose credentials are `peer` (this node's
 * own user, or one `local/permit/NAME` grants `x`, sec 852). The answer's
 * length in `answer`, at most `cap`, or 0 for one that failed. The bytes
 * are the procedure's own: fuzznet carries them and reads none of them.
 *
 * A daemon that FOLLOWS the face (sec 666) offers its procedures to the
 * face, which forwards a call for a name it has none of (sec 853 step 3).
 * A forwarded local caller's `peer` carries its uid and primary gid and no
 * group list (`groups_known` 0): the face judged the caller already. */
/* THE MOST AN ANSWER CARRIES TO ITS CALLER, sec 863, escaped: a caller
 * reads `ok ANSWER` on one local reply line (sec 843 keeps the local
 * protocol to one line), ANSWER `%XX`-escaped (`local/escape.h`), so an
 * answer reaches its caller -- here or on another host -- only where its
 * escaped form is at most this many bytes. A byte outside `A-Z a-z 0-9
 * -._~` escapes to three, so JSON costs about double. A longer answer is
 * paged by the procedure's own arguments, as every listing here pages.
 * `fzn_daemon_call_fits` asks the question for an answer in hand. */
#define FZN_DAEMON_CALL_ESCAPED_MAX (FZN_REPLY_MAX - 4u)

/* 1 when `answer`, `len` bytes, reaches a caller: its escaped form within
 * FZN_DAEMON_CALL_ESCAPED_MAX. */
int fzn_daemon_call_fits(const uint8_t *answer, size_t len);

/* THE ROOM THIS CALL'S CALLER READS AS BYTES, sec 2082, while a procedure runs:
 * the most its answer may be and reach the caller whole, unescaped -- a local
 * caller in binary, or another host that asked for a wide answer, up to its
 * setting `rrpc/answer-max` (64 KiB), carried in pieces sent at once. 0 where
 * the answer is escaped onto one reply line, as FZN_DAEMON_CALL_ESCAPED_MAX
 * says: a local caller in text, or a host from before sec 2082, which may be
 * one's go-between. A procedure that pages pages by this when it is not 0,
 * and a status that took eight calls takes one. Never more than the `cap` the
 * procedure was given. */
size_t fzn_daemon_call_room(void);

/* THE MOST AN ANSWER CARRIES BETWEEN HOSTS where both ask and answer wide,
 * sec 2082: `rrpc/answer-max`'s ceiling. A host from before takes 4096. */
#define FZN_DAEMON_CALL_WIDE_MAX 65536u

/* WHO ASKED, AS THE CALLING NODE SAYS, sec 1824: during a procedure's call from
 * another host, the local user that host read from its socket -- "funk", or
 * "#1001" where it has no name -- and NULL where it said none (an older host,
 * or none to say). A claim by an estate member, which a procedure may log and
 * cap by; the caller's key is what is proved. */
const char *fzn_daemon_call_claimed_user(void);

/* WHO IS ASKING, WHERE IT IS A VISITOR, sec 1835: while a verb runs for somebody
 * logged in here from elsewhere, the principal they logged in as, as
 * `login:alice` -- proved by their login, which a claimed user is not -- and
 * NULL otherwise. */
const char *fzn_daemon_visitor(void);

/* AND WHAT THEY MAY DO, sec 1840; NULL when nobody visiting asks. A procedure
 * they call is called with neither a `caller` nor a `peer`, as nothing of theirs
 * is this machine's or the estate's: one that reads both missing as its own user
 * would serve a stranger as root, so it reads this first. Good until the call
 * returns.
 *
 * OR A HOST OF THE ESTATE'S LET TO LESS THAN MANAGE by the estate's rules, sec 1899: called
 * the same way, `principal` the machine or the person whose rule it is, `level` how much.
 * One let nothing never gets here, and one no rule speaks of, or let to manage, is an
 * ordinary `caller`. */
typedef struct fzn_daemon_visiting {
	const char *principal;  /* as `login:alice`, `fuzznet:KEY` for a contact, `machine:HEX` */
	const char *audience;	/* what their login is for */
	const char *attributes; /* the login's, this program's words, as `zone=lab`; "" for none */
	int admin;		/* `visit/admin` names them: everything */
	int may_read;		/* `r` and `w` in `visit/permit/SUBJECT`, SUBJECT the */
	int may_change;		/* procedure's name or the verb's; both for an admin */
	/* AND ON ONE LADDER, sec 1871: 1 to look, 2 to use, 3 to manage, the most that any
	 * rule or setting gives. One who may use and not manage has `may_change` 0: a
	 * program that asks no more than that lets them look. */
	int level;
	/* A HOST OF THIS ESTATE, sec 1912, let to `level` by the estate's rules, and no visitor:
	 * a program that opens a machine to its own estate judges it so, lowered to `level`. 0 for
	 * a visitor, a login or a contact. A follower is told it by a face of this build or later. */
	int member;
} fzn_daemon_visiting_t;
const fzn_daemon_visiting_t *fzn_daemon_visiting(void);

/* WHETHER `host`, a `caller`, IS ITS MACHINE'S OWN, sec 1900: a member of the estate and
 * nobody's device, as a server's host is where the estate says so (`host/machine-own`). A
 * program that lets its person's devices do more than any member asks this. 1 or 0; -1 where
 * it cannot be said -- before the node serves, or in a follower whose face is from before
 * this or does not answer -- which is to be taken as 1. */
int fzn_daemon_machine_own(const uint8_t host[32]);

/* THIS DAEMON TAKES VISITORS, sec 1840, in the procedures `names` lists, ended by
 * NULL, and in its own local verbs where `local` is 1: said before
 * fzn_daemon_main, by a program that reads `fzn_daemon_visiting` in each. EVERY
 * OTHER REFUSES A VISITOR before it is reached, whatever the host's settings
 * grant, so a program that never heard of visits is never asked by one. Whether
 * anybody may visit at all is still the host's setting, off as it comes. `names`
 * must outlive the daemon. */
void fzn_daemon_welcome_visitors(const char *const *names, int local);

typedef struct fzn_daemon_procedure {
	const char *name;
	size_t (*call)(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
	               const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap);
	/* WHO MAY CALL IT FROM ANOTHER HOST where no rule on this host says, sec 921, in
	 * `remote/permit`'s words: a shell's is `none`, so nobody has one until a host
	 * says so. NULL is the host's own default, then `member`. Held to by the face for a
	 * follower's procedure too (sec 1899; before, only where the face had it itself). The
	 * estate's rules come first: `nothing` for a machine or a person refuses it every
	 * procedure here. */
	const char *rule;
} fzn_daemon_procedure_t;

/* WHAT A DAEMON ADDS TO THE NODE (sec 666 stage 4, as sec 672 rewrote it):
 * the shape of commands on their way into fuzznet, so that one moving in
 * changes nothing for a client.
 *
 *   - Options are parsed by fuzznet's one parser: fuzznet's own first, so
 *     an option fuzznet comes to take is fuzznet's from then on, and then
 *     these. One neither takes is refused, as before.
 *   - Local verbs reach `local` only when fuzznet's own handlers decline
 *     them, so a verb fuzznet comes to answer is fuzznet's from then on
 *     and the extension's copy is dead. That holds only for a verb spelled
 *     in fuzznet's grammar -- the vocabulary's verbs, a subject, escaped
 *     words -- answering in its reply vocabulary (`fzn_reply_t`): a reply
 *     that is not one is answered `error` in its place.
 *   - Remote requests reach `remote` only when their CMD is
 *     FZN_CMD_EXTENSION (`wire/cmd.h`, sec 1085), every SUBCMD of which is
 *     the extension's. A SUBCMD an extension uses is listed in
 *     `node/types.h` with its owner, so that moving into fuzznet it keeps its
 *     number. One that no extension takes is answered `unsupported`.
 *   - Journal records of the consumer half of kinds (1 to 127,
 *     `wire/bytes.h`) reach `apply` from every host's estate stream this
 *     node follows; `fzn_daemon_journal_append` writes them into this
 *     host's. A host that does not know a kind keeps and serves its
 *     records all the same, so a kind that moves into fuzznet finds its
 *     history already in each journal.
 *
 * Every member may be NULL or 0; a NULL extension is fuzznetd. */
typedef struct fzn_daemon_ext {
	void *ctx;
	const fzn_daemon_option_t *options;
	size_t n_options;
	/* One of `options` given: `value` NULL for an option that takes none.
	 * NULL to take it, or why it is refused, which ends the start. */
	const char *(*option)(void *ctx, const char *name, const char *value);
	/* A local verb fuzznet's handlers declined, `origin` as fuzznet judged
	 * the caller: the reply's length in `reply`, at most `cap`, ending in
	 * a newline; 0 for one this extension does not answer either, which
	 * is then `unsupported`. */
	size_t (*local)(void *ctx, fzn_origin_t origin, const fzn_request_t *request, char *reply,
	                size_t cap);
	/* A remote request of an extension's type, from `sender`, a member of
	 * this estate or -- `contact` nonzero -- a contact granted the share
	 * capability alone: the reply's length in `reply`, at most `cap`; 0
	 * for one it does not answer, which is then `unsupported`. */
	size_t (*remote)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], int contact,
	                 const uint8_t *request, size_t request_len, uint8_t *reply, size_t cap);
	/* A journal record of a consumer-half kind, `body` its object --
	 * FZN_SIGNED_VERSION, then the kind, then the extension's own bytes --
	 * written by `signer`, a host whose stream this node follows: 1
	 * applied, 0 refused, -1 to wait for a later round. Records are handed
	 * over again at every start, the journal replaying from the beginning,
	 * so applying must be idempotent. */
	int (*apply)(void *ctx, uint32_t kind, const uint8_t *body, size_t len,
	             const uint8_t signer[FZN_PUBKEY_LEN]);
	/* THE SETTINGS IT READS, declared, sec 686: listed by `list schema`
	 * after fuzznet's and checked by `set setting` as fuzznet's are. A key
	 * fuzznet declares, or one declared twice, ends the start: a cell has
	 * one owner, and keeps its key when it moves into fuzznet. */
	const fzn_schema_entry_t *settings;
	size_t n_settings;
	/* ITS OWN DESCRIPTORS, sec 831: up to FZN_NODE_OWN_FDS_MAX named into
	 * `out` each pass of the node's loop -- the count -- polled beside the
	 * node's, and `ready` told of each one readable or hung up. One loop,
	 * the node's, owns the process's descriptors, so a daemon's own work
	 * waits in it rather than in a loop or thread of its own. NULL for none.
	 *
	 * POLLED IN A WAIT IN TURN TOO, sec 835: while a round's step waits on
	 * a peer, up to 3 s, `fds` is asked again and `ready` called for each
	 * one readable, so a descriptor waits no longer there than on a pass.
	 * So `ready` may run in the middle of a step, and must do no more than
	 * take its descriptor's input into the daemon's own memory, from a
	 * descriptor that does not block (sec 1739): of
	 * fuzznet's calls only `fzn_daemon_stop`, `fzn_daemon_due` and
	 * `fzn_daemon_local`'s reads are allowed in it.
	 *
	 * AND IN A FOLLOWER, sec 838: a process that finds another holding the
	 * face follows it, and still polls these and ticks, so the daemon's
	 * own work goes on while it does. One given no socket, or the face's
	 * own path -- two daemons told no `--socket` both take the default --
	 * follows with no socket of its own, its clients the face's (sec
	 * 841); fuzznetd itself, with no extension, then has nothing to follow
	 * for and exits 1, as before. */
	size_t (*fds)(void *ctx, int *out, size_t cap);
	void (*ready)(void *ctx, int fd);
	/* WORK ON A TIMER, sec 831: called after EVERY pass of the node's loop,
	 * however short -- so readies gathered in a pass are followed by one
	 * call -- and at least about once a second, with this host's wall clock
	 * in seconds. NEVER IN THE MIDDLE OF A STEP, sec 835: a round waiting
	 * in turn on a peer holds it back, up to 3 s a wait. So `tick` may call
	 * `fzn_daemon_local`, `fzn_daemon_journal_append` and `fzn_daemon_stop`.
	 * A tick that must come at a time says so first: `fzn_daemon_due`.
	 * NULL for none. */
	void (*tick)(void *ctx, uint64_t now);
	/* WHAT A RESTART EXECUTES, sec 835: a join, or a follower taking the
	 * claim, starts the process again in place, and executes this argv --
	 * the daemon's own options with fuzznet's -- where `fzn_daemon_main`
	 * was handed only fuzznet's. NULL-terminated; NULL for the argv given
	 * to `fzn_daemon_main`. */
	char *const *restart_argv;
	/* `local`, handed the caller's credentials as the socket read them
	 * (`local/peer.h`: uid, gid and the groups with their tri-state), so a
	 * daemon whose own tiers name users and groups can apply them (sec
	 * 849). Asked in place of `local` where set; NULL asks `local`. A
	 * caller reaches it only as fuzznet admits it: this node's own user,
	 * or with `--group` a member of that group. */
	size_t (*local_from)(void *ctx, fzn_origin_t origin, const fzn_peer_t *peer,
	                     const fzn_request_t *request, char *reply, size_t cap);
	/* ITS PROCEDURES, sec 853: what fuzznet calls by name, from this
	 * host's clients (`rrpc NAME ARGS`) and from the estate's other hosts
	 * (`rrpc NAME at HOST ARGS` there). NULL and 0 for none. A name the node
	 * has itself is the node's (`builtin_procedures`), said at the start: give
	 * them a word of the program's own. */
	const struct fzn_daemon_procedure *procedures;
	size_t n_procedures;
	/* ITS PROFILE, sec 908: a preset's name (`node/presets.h`), NULL for none,
	 * and values of its own applied over it, `preset_revision` moved when they
	 * change. `--preset=` wins over `preset`. */
	const char *preset;
	const fzn_preset_value_t *preset_values;
	size_t n_preset_values;
	uint32_t preset_revision;
	/* SAID IN A SESSION, sec 935: `len` bytes from `host`, a member a rule lets in,
	 * as `remote/permit/said` says, or `remote/permit`. No answer goes back but
	 * what `fzn_daemon_say` sends. Order is the frames' and none is resent: what
	 * must arrive is the daemon's to ask again for. NULL drops them.
	 *
	 * FROM ONE LET TO LESS THAN MANAGE by the estate's rules, sec 1952: heard only
	 * where the program welcomes visitors to `said` (fzn_daemon_welcome_visitors),
	 * with fzn_daemon_visiting() saying who and how much while this runs; dropped
	 * otherwise, as nothing would judge it.
	 *
	 * IN A FOLLOWER TOO, sec 1904: where the face's own program hears nothing, the
	 * last follower to start that does is handed what is said; from its socket, so
	 * between its other work. One that does not keep up loses some. */
	void (*said)(void *ctx, const uint8_t host[FZN_PUBKEY_LEN], const uint8_t *bytes, size_t len);
} fzn_daemon_ext_t;

/* RUN THE NODE as fuzznetd with `argc` and `argv`, and what `ext` adds,
 * NULL for nothing: the exit status, as fuzznetd's main would return it.
 * `ext` must outlive the call. */
int fzn_daemon_main(int argc, char **argv, const fzn_daemon_ext_t *ext);

/* NO HUGE PAGES, FROM BEFORE main, sec 862: refuse transparent huge pages
 * for this process and, where one is already held -- faulted in the bss
 * before main ran, which no call inside main can undo -- execute this
 * program again, once, `argv` its arguments. The refusal is inherited over
 * exec, so the program runs again holding none: about 2 MB less resident
 * on a machine whose huge pages are "always".
 *
 * fuzznetd's main gets this from `fzn_daemon_main`. A daemon with an
 * extension calls it FIRST in its own main, before it opens anything: an
 * exec keeps every descriptor not marked close-on-exec, and its main runs
 * again from the top. Returns when nothing needed doing, or the exec
 * failed; a kernel without the refusal keeps its default. */
void fzn_daemon_refuse_huge_pages(char *const *argv);

/* WRITE AN EXTENSION'S RECORD into this host's estate stream, signed as
 * this host, from inside one of the extension's calls while the node
 * serves: `object`, `len` bytes, opening with FZN_SIGNED_VERSION and a
 * consumer-half kind. 1 written, 0 for a node keeping no journal, a kind
 * of the library's, or a store that refused it. The node's next round
 * applies it here and carries it to the hosts that follow this one. */
int fzn_daemon_journal_append(const uint8_t *object, size_t len);

/* ASK THE NODE A LOCAL REQUEST IN-PROCESS, sec 835: `line`, a request line
 * without its newline, answered by the handlers the local socket's are, as
 * this node's own user -- so a daemon running inside the node speaks the
 * verbs it would send to the socket, which its own thread serves and could
 * not answer while blocked writing to it. The reply's length in `reply`,
 * less than `cap`, ending in a newline and then a 0; 0 when it cannot be asked: before
 * the node serves, inside a wait in turn (from `ready`) unless it is a read,
 * `list` or `get`, in a wait that answers the socket's clients too, as a
 * round's longest do (sec 1925), inside another
 * such request, or with a line that is too long or no request. In a
 * follower it is asked of the face, over its socket, within 5 s (sec 838), and
 * the face's calls of this daemon's procedures are answered meanwhile (sec
 * 1837): a procedure may run while `tick` waits here, as in a face it may. From
 * a procedure the face is waiting on, it is asked back along that call, within
 * the 3 s the call has, and answered as in a face (sec 2325); a face from
 * before that refuses it at once, and it is 0. */
size_t fzn_daemon_local(const char *line, char *reply, size_t cap);

/* HOSTUP FOR THIS MACHINE'S OWN USERS, sec 1944: `line` from the user `uid` at the serving
 * program's own socket, `hold|release|on|off|get|list ...` (node/hostup_user.h), answered over
 * this node's verbs; who may is `may`'s. The length, the line end stripped. So netcfgd,
 * diskcfgd and any other program serving a machine carry no copy of their own. */
size_t fzn_daemon_hostup_user(const char *line, size_t len, uid_t uid, fzn_hostup_user_may_t may, void *may_ctx,
                              char *reply, size_t cap);

/* A HOST SETTING THIS PROGRAM DERIVES, sec 1944, kept unless another wrote it: `key` (this host's
 * own cell) set to `value` where it is unset, or where it still holds what this call last wrote
 * -- netcfgd's `host/wake` from a device's Wake-on-LAN, say. One a person or another program set
 * since is theirs and is left. What was last written is kept beside it as a digest and this
 * program's name, `derived/KEY` (the last part of the argv[0] given to fzn_daemon_main, so give it
 * the same one each time, and one of the program's own); an empty `value` takes it back where it is
 * still this program's. ONE ANOTHER PROGRAM OF THIS NODE DERIVED is that one's, sec 2207: neither
 * taken back nor changed here, and the log says which value stands. 1 written
 * or taken back, 0 left as it is (said why in `why`, NULL for none wanted), -1 not
 * asked. Over `fzn_daemon_local`, so from wherever that answers. */
int fzn_daemon_setting_derived(const char *key, const char *value, const char **why);

/* TELL THE NODE'S SUBSCRIBERS, sec 843: `event SUBJECT NAME` to every
 * client holding `get events` open (sec 669), as fuzznet's own changes are
 * told -- SUBJECT lower-case letters and hyphens, at most 16; NAME lower-
 * case hex, at most 64, or NULL for `-`. For a change of the daemon's own
 * that no verb made (a verb an extension answers `ok` already publishes,
 * sec 825): a client re-reads on it, so a stream of its state is pages read
 * when told, not a reply that grows. From `tick` only. The subscribers it
 * reached; 0 for none, a word refused, or a follower, whose clients are
 * the face's (sec 838). */
size_t fzn_daemon_publish(const char *subject, const char *name);

/* THE VALUE IN FORCE HERE for `key`, sec 877: `fzn_node_settings_here` on
 * the node's own store -- this host's own cell, else its first group's
 * that sets it, else the estate's, a value sealed to this host opened (sec
 * 874) -- into `value` (`cap` bytes), `*len` long. 1, 0 for none set (the
 * caller's default stands) or a value past `cap`, -1 for one sealed to a
 * key this host lacks. Only reads, so it is safe from `tick`, `ready` and a
 * procedure alike, where `fzn_daemon_local` is refused. 0 before the node
 * serves. A FOLLOWER ASKS ITS FACE (sec 882), whose node opens what is
 * sealed, within 5 s and 2 s inside a procedure; -1 when the face does not
 * answer, so a caller's default never stands in for a value not read. */
int fzn_daemon_setting_here(const uint8_t *key, size_t key_len, uint8_t *value, size_t cap,
                            size_t *len);

/* STOP THE NODE, sec 835: once the pass or the step under way ends,
 * `fzn_daemon_main` closes and removes its local socket, removes the
 * `face` file, releases the claim on the core directory and returns 0, so
 * a follower takes over the face at once. A follower closes and removes
 * its socket and returns 0 (sec 838). Safe from `ready`, `tick` and a
 * signal handler; only a flag is set. */
void fzn_daemon_stop(void);

/* A TICK WANTED IN `ms` MILLISECONDS, sec 1923, at that time and not up to some waits after it:
 * the loop wakes for it, and until it has been called no round begins a wait in turn that
 * could run past it, and one under way ends at it. ONE AT A TIME, the last said standing; 0 takes it back; it is spent by the
 * tick it brings. ROUNDS GO ON ALL THE SAME: past ten seconds held back in one round this is
 * passed over until the next, so what is asked for without end holds nothing for ever. A call
 * of another host's procedure that a client makes meanwhile still has its 3 s (sec 1834).
 * Safe from `ready`, `tick` and a procedure; only a time is set. */
void fzn_daemon_due(unsigned ms);

/* SPEAK FIRST, sec 935: `len` bytes to `host` in the session it holds here, to where
 * it was last heard. A device's light with nothing to poll, a terminal's output.
 * 1 sent, which says nothing of arriving; 0 when `host` holds no session, or
 * the bytes are past FZN_SESSION_FRAME_PAYLOAD_MAX. With none, one is asked, and
 * the next word finds it.
 *
 * A HOST STARTED AGAIN holds no session, and this end is not told: what is said in
 * one nothing has come back in for 15 s has it asked anew, sec 1904, so words are
 * lost for that long and no longer. Two programs that only ever speak one way
 * pay an ask each 15 s of speaking.
 *
 * A follower's goes by the face, over its socket, within 2 s (sec 1904). */
int fzn_daemon_say(const uint8_t host[FZN_PUBKEY_LEN], const uint8_t *bytes, size_t len);

#endif /* FZN_NODE_DAEMON_H */
