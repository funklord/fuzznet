/* Who is on the other end of a local socket, and whether we could tell.
 *
 * project.md sec 2 is the requirement and it is stated there because it was
 * got wrong first: a root daemon serving a group needs the peer's
 * SUPPLEMENTARY groups, and `SO_PEERCRED` does not carry them.
 *
 * `SO_PEERCRED` reports pid, uid and the PRIMARY gid. A user's primary
 * group is normally their own, so a gate comparing a `disk`- or `raid`-style
 * group against it denies nearly everybody it was written to admit while
 * reading as correctly configured. Measured on the machine this family is
 * developed on: primary gid 1000 is the owner's own group, and `netdev`,
 * `cdrom` and `sudo` are supplementary only. netcfgd hit this first and
 * carries the warning in its own `peer.rs`.
 *
 * THE TRI-STATE IS THE WHOLE POINT. sec 2: an empty group list means
 * "could not tell", not "none". The two are safe to conflate only because
 * both deny, and flattening a failed read into an empty list in the
 * PERMISSIVE direction turns a read that failed into an allow -- on a
 * socket whose group is root for that group, which is the hazard raidcfgd
 * raised arriving through the back door. So membership is three-valued and
 * a caller cannot accidentally treat "unknown" as "no": the enum has no
 * boolean reading.
 *
 * THE POLICY IS PURE AND THE I/O IS THIN, which is the division every
 * module here uses -- chain.h takes a signed region it did not read,
 * freshness.h takes a clock it did not call. Everything that decides
 * anything operates on a `fzn_peer_t` the caller filled, and can be tested
 * exhaustively without a socket, a process, or /proc. `fzn_peer_from_fd` is
 * the only function here that touches the system, and it does no deciding.
 */

#ifndef FZN_PEER_H
#define FZN_PEER_H

#include <stddef.h>
#include <stdint.h>

/* How many supplementary groups a peer may have before this gives up.
 *
 * A process can hold far more than this -- Linux allows thousands -- so the
 * bound will be reached by something eventually. What matters is what
 * happens then, and it is NOT truncation: a truncated list that reports
 * "not a member" is a wrong DEFINITE answer, and definite wrong answers are
 * exactly what the tri-state exists to prevent. Overflow marks the list
 * unknown instead, which denies while staying honest about why. */
#define FZN_PEER_MAX_GROUPS 64

typedef struct fzn_peer {
	int64_t pid;
	uint32_t uid;
	/* From SO_PEERCRED. Kept because it is real information, and named
	 * `primary_gid` rather than `gid` so that nobody gates on it by
	 * reaching for the obvious field name. */
	uint32_t primary_gid;
	uint32_t groups[FZN_PEER_MAX_GROUPS];
	size_t group_count;
	/* Zero when the supplementary list could not be established -- the
	 * read failed, the format was not understood, or there were more
	 * groups than FZN_PEER_MAX_GROUPS. `group_count` is then meaningless
	 * and must not be read. */
	int groups_known;
} fzn_peer_t;

/* Three values, and deliberately not a bool or an errno.
 *
 * The numbering is chosen so that a caller who writes
 * `if (fzn_peer_in_group(...))` -- the mistake this type exists to make
 * hard -- gets a TRUE for UNKNOWN as well as for MEMBER and will see it in
 * their first test rather than in production. There is no assignment of
 * values to these three that makes the careless reading safe; making it
 * loudly wrong is the next best thing. */
typedef enum fzn_peer_verdict {
	FZN_PEER_NOT_MEMBER = 0,
	FZN_PEER_MEMBER = 1,
	FZN_PEER_UNKNOWN = 2,
} fzn_peer_verdict_t;

/* Parse the supplementary groups out of the text of `/proc/<pid>/status`.
 *
 * Pure, and separate from reading the file, because this is where every
 * decision about a malformed or surprising line gets made and it should be
 * testable without a process to point at. `text` need not be
 * null-terminated; `len` bounds it.
 *
 * Fills `groups`, `group_count` and `groups_known`, leaving the rest of
 * `peer` alone. On anything it does not understand it sets `groups_known`
 * to 0 and returns 0 -- there is no partial success, because a partial
 * group list is the wrong definite answer described above.
 *
 * A `Groups:` line with no entries is a REAL empty membership and sets
 * `groups_known` to 1 with a count of 0. A missing `Groups:` line is not:
 * that is "could not tell". Those two look identical in a naive parser and
 * are the reason this function exists rather than a sscanf at the call
 * site.
 *
 * `text` MUST HOLD WHOLE LINES, AND THAT IS THE CALLER'S TO GUARANTEE. A
 * `Groups:` line running to `len` with no newline after it is parsed as a
 * complete line, so a caller that hands over a buffer its read merely
 * FILLED gets every gid before the cut, `groups_known` set, and possibly a
 * half-read number at the end -- 250 as 25 -- which is a definite
 * FZN_PEER_NOT_MEMBER for a real member. Exactly what the tri-state exists
 * to prevent, arriving through the caller rather than the parser.
 *
 * It is stated rather than checked because it CANNOT be checked here: `len`
 * does not say whether it means "the whole file" or "as much as fitted",
 * and only the caller knows which. A caller reading into a fixed buffer
 * trims to the last newline first, with `fzn_peer_whole_lines` below;
 * `fzn_peer_from_fd` does. A caller
 * holding the whole of a short text passes it as it is, and an unterminated
 * last line is then genuinely the last line -- which is why this is a
 * precondition and not a bug to fix by refusing.
 *
 * Written down because its absence reads as an oversight. A reader who
 * finds the truncation hazard and no statement beside it concludes the
 * hazard was missed, which is the more expensive mistake of the two. */
int fzn_peer_groups_parse(const char *text, size_t len, fzn_peer_t *peer);

/* How much of `text` is whole lines: the length up to and including the last
 * newline, or 0 if there is none.
 *
 * The precondition above, made satisfiable. A caller that read into a fixed
 * buffer cannot pass what it got straight to the parser, and telling it to
 * "trim to the last newline" while leaving it to write the loop is the shape
 * that gets written differently in three consumers and wrongly in one.
 *
 * Call it ONLY when the read may have been cut -- when it filled the buffer.
 * Applied to a whole file that happens to lack a final newline it discards a
 * real last line, which is why this is a separate call rather than something
 * the parser does for itself: whether the text is complete is the caller's
 * knowledge and this is the caller's tool for acting on it.
 *
 * 0 for a NULL `text`, and 0 when no newline is present -- which is "none of
 * this is known to be whole", and the parser answers "could not tell" for
 * it. */
size_t fzn_peer_whole_lines(const char *text, size_t len);

/* What do we know about this peer's membership of `gid`? Checks the
 * supplementary list AND the primary gid, because a group can legitimately
 * be somebody's primary one and refusing that would be the mirror of the
 * bug this module is about.
 *
 * Returns FZN_PEER_UNKNOWN when the supplementary list is not known and the
 * primary gid does not match -- because the answer genuinely is not known,
 * not because it is no.
 *
 * NAMED `verdict` RATHER THAN `in_group`, WHICH IS WHAT IT WAS. The
 * numbering above makes the careless `if (...)` loudly wrong, but raidcfgd
 * pointed out that this is an argument against relying on the numbering:
 * if no ordering makes the boolean reading safe, the ordering is not the
 * lever. **The name was.** `in_group` reads as a predicate while returning
 * a verdict, so `if (fzn_peer_in_group(...))` was not carelessness -- it
 * was the name being taken at its word. `verdict` does not read that way,
 * so the mistake looks wrong at the call site rather than only in a test. */
fzn_peer_verdict_t fzn_peer_group_verdict(const fzn_peer_t *peer, uint32_t gid);

/* The honestly boolean one, for the caller who was going to write `if`
 * anyway: 1 for MEMBER, 0 for NOT_MEMBER and 0 for UNKNOWN.
 *
 * It exists because the shortcut will be taken, and the useful response is
 * to put the SAFE default behind the name that invites it rather than to
 * forbid it. Deny-on-unknown is not always the right policy -- a caller who
 * must tell "could not tell" from "not a member", to log it or to retry,
 * is by definition thinking about it and will reach for the verdict.
 *
 * raidcfgd's suggestion, and a better answer than the numbering trick it
 * replaces: this one cannot be misread, because there is nothing to
 * misread. */
int fzn_peer_is_member(const fzn_peer_t *peer, uint32_t gid);

/* Fill a peer from a connected `AF_UNIX` socket: `SO_PEERCRED` for pid, uid
 * and primary gid, then `/proc/<pid>/status` for the supplementary list.
 *
 * The only function here that touches the system, and it decides nothing.
 * Returns 0 on success. A failure to read the supplementary list is NOT a
 * failure of this call -- it succeeds with `groups_known` clear, because
 * "we know who they are and not what groups they hold" is a real state a
 * caller must be able to act on. Only a failure to get the credentials at
 * all is an error.
 *
 * Declared here and compiled only on Linux, since `SO_PEERCRED` and
 * `/proc/<pid>/status` are both Linux's. sec 2 has this module optional and
 * last; a port is somebody's later problem and is not pretended at here. */
int fzn_peer_from_fd(int fd, fzn_peer_t *peer);

/* A PROGRAM REPLACED UNDER ITS PROCESS: whether the process at the other end
 * of the connected `AF_UNIX` socket `fd` runs a program whose file has been
 * deleted since it started, and another file stands at that name now -- what
 * an upgrade leaves while the daemon it upgraded has not been started again.
 * 1 when so, with the name in `path` (at most `cap` bytes, terminated); 0
 * when not, or when it cannot be told: no credentials, another user's
 * process whose /proc entry is not ours to read, or a platform without
 * `/proc/<pid>/exe`. A file deleted and not put back is 0: that is a
 * program removed, not one upgraded. Decides nothing; a client says it. */
int fzn_peer_program_replaced(int fd, char *path, size_t cap);

/* A short name for `fzn_peer_verdict_t`, for a log line or a message to a user.
 *
 * NEVER NULL, including for a value that is not one of the enumerators, so
 * that a caller may pass the result straight to a printf without a check.
 * An unrecognised value renders as "unknown", which is deliberately not any
 * real code's text -- a caller that cannot tell "we do not know" from a
 * genuine answer is the failure this whole library is careful about
 * elsewhere.
 *
 * The strings are lowercase, carry no trailing punctuation and name the
 * condition rather than restating the constant, on the same reasoning as
 * strerror: the caller supplies the sentence, this supplies the noun. */
const char *fzn_peer_verdict_str(fzn_peer_verdict_t verdict);

#endif /* FZN_PEER_H */
