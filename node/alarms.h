/*
 * ALARMS, project.md sec 1817: what is wrong on a machine, standing, said to
 * the whole estate until it is not. The holder's, 2026-12-13: an alarm where a
 * machine that should have switched itself off did not, and hundreds more
 * from what the code already notices; cleared "automatically [when we]
 * detect that the problem is gone", never by a person.
 *
 * AN ALARM IS A MEMBER OF THE RESERVED LIST `alarm` (sec 854), keyed
 * `HOST.DIGEST` -- the first eight bytes of the raising host's key and of the
 * SHA-256 of the subject, in hex: a key of one length whatever the subject --
 * valued `LEVEL SINCE SUBJECT TEXT`, the subject what is wrong in words a-z 0-9
 * `.` `_` `-`, and then:
 * c, e, w or n (critical, error, warning, note, as a log line's), when it was
 * first raised in ms, and a sentence for a person. Carried to every host as
 * records are; out once its raiser clears it.
 *
 * FUZZNET'S OWN ARE `fzn.` SUBJECTS, raised by the daemon's checks each pass
 * (`fzn_node_alarms_pass_*`); one of its own not raised in a pass is cleared,
 * so a check that no longer finds it, or a build without the check, clears
 * it. Any other subject is a program's -- `raidcfgd.array` -- raised and
 * cleared by that program's own checks through the verbs.
 *
 * A CONDITION, NOT AN EVENT. Each is raised while a check holds and cleared
 * the first time it does not; a one-off -- a refused request, a lost packet --
 * stays a log line, as nothing could ever tell that it ended. A host writes
 * only a change: raised, its level or sentence changed, or cleared. So a check
 * run every pass writes nothing while nothing moves.
 *
 * SEEN is a person's, and quiets an alarm without clearing it: a member of
 * `seen`, the same key, valued the SINCE it saw. Raised again later, it
 * has a new SINCE and is unseen again.
 */
#ifndef FZN_NODE_ALARMS_H
#define FZN_NODE_ALARMS_H

#include <stddef.h>
#include <stdint.h>

#include "records.h"

#define FZN_NODE_ALARM_LIST "alarm"
/* SHORT, AS THE KEY MUST HOLD IT: `list/seen/`, 16 hex digits, `.` and a
 * subject fit a record's 64-byte key at every subject's length; `alarm-seen`
 * did not past 31 (raidcfgd, inbox 20261213T1730Z). */
#define FZN_NODE_ALARM_SEEN_LIST "seen"
#define FZN_NODE_ALARM_ID_LEN 8u
/* NO CAP OF ITS OWN (the holder: no arbitrary limits, 2026-12-13). The record is
 * keyed by the subject's digest, so its key never grows; the subject and the
 * sentence share the record's value (FZN_SETTING_VALUE_MAX, 256 bytes), the
 * one real limit, checked at the write. These bound the buffers alone. */
#define FZN_NODE_ALARM_SUBJECT_MAX FZN_SETTING_VALUE_MAX
#define FZN_NODE_ALARM_TEXT_MAX FZN_SETTING_VALUE_MAX

typedef enum fzn_node_alarm_level {
	FZN_NODE_ALARM_CLEAR = 0,
	/* THE LETTER A RECORD CARRIES, as a number: the enum gate reads literals. */
	FZN_NODE_ALARM_CRITICAL = 99, /* 'c' */
	FZN_NODE_ALARM_ERROR = 101,   /* 'e' */
	FZN_NODE_ALARM_WARNING = 119, /* 'w' */
	FZN_NODE_ALARM_NOTE = 110     /* 'n' */
} fzn_node_alarm_level_t;

typedef struct fzn_node_alarms {
	const fzn_node_records_t *records;
	const uint8_t *self; /* this host's key */
	void (*changed)(void); /* told of an alarm written here; may be NULL */
	/* HOW OLD A PASS'S SENTENCE GROWS before its figures alone, moved, are
	 * written again, ms; 0 at once. A word or a level moved never waits. */
	uint64_t figures_ms;
} fzn_node_alarms_t;

typedef struct fzn_node_alarm {
	uint8_t host[FZN_NODE_ALARM_ID_LEN];
	char subject[FZN_NODE_ALARM_SUBJECT_MAX + 1u];
	fzn_node_alarm_level_t level;
	uint64_t since; /* ms */
	char text[FZN_NODE_ALARM_TEXT_MAX + 1u];
	int seen;
} fzn_node_alarm_t;

/* RAISED HERE: written only when it was not, or its level or sentence moved
 * (SINCE kept then). 1 written, 0 nothing to write, -1 refused or not kept. */
int fzn_node_alarm_raise(const fzn_node_alarms_t *a, const char *subject,
                         fzn_node_alarm_level_t level, const char *text);
/* CLEARED HERE: written only when it stood. 1, 0, -1 as raise. */
int fzn_node_alarm_clear(const fzn_node_alarms_t *a, const char *subject);
/* RAISED OR CLEARED as `level` says, CLEAR for the check finding nothing. */
int fzn_node_alarm_set(const fzn_node_alarms_t *a, const char *subject,
                       fzn_node_alarm_level_t level, const char *text);

/* A PASS OF THE DAEMON'S CHECKS: begun, each finding said, then ended --
 * which raises what was said and clears every `fzn.` alarm of this host not
 * said. The findings are held between, so a check need not write. */
void fzn_node_alarms_pass_begin(void);
void fzn_node_alarms_pass_say(const char *subject, fzn_node_alarm_level_t level, const char *fmt, ...)
#if defined(__GNUC__)
        __attribute__((format(printf, 3, 4)))
#endif
        ;
/* OF THE ONE SAID LAST: another host may have said it before this one, sec 2166.
 * Raised here, it keeps the oldest SINCE of any host's standing for the same
 * subject and later than `after` -- when it was last known not to be so -- so
 * that a person who has seen it is not told again as another host says it. */
void fzn_node_alarms_pass_since(uint64_t after);
/* How many were written. `clear` 0 raises only: right after a start, while a
 * check that runs on a longer timer has not yet looked, its silence is not
 * the problem gone -- clearing then would write a clear and a raise each
 * restart, and lose how long the alarm has stood. */
size_t fzn_node_alarms_pass_end(const fzn_node_alarms_t *a, int clear);

int fzn_node_alarms_each(const fzn_node_alarms_t *a,
                         void (*each)(void *ctx, const fzn_node_alarm_t *x), void *ctx);

/*     list alarm [FROM]                ok FROM SHOWN MORE, then HOST,SUBJECT,LEVEL,SINCE,SEEN,TEXT
 *                                      (TEXT %XX-escaped); what several hosts say alike once
 *     add alarm SUBJECT LEVEL TEXT...  raised here by a program that checks for itself
 *     remove alarm SUBJECT             cleared here, by the same
 *     set alarm HOST SUBJECT seen      a person has seen it */
size_t fzn_node_alarms_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                             char *reply, size_t reply_cap);

#endif
