/* Causes on the wire: a request carrying the names of the log entries it
 * was made for. sec 462, step 4 of sec 456's order, which the holder asked
 * for with the format rather than later.
 *
 * WHY: across an estate the wall clocks disagree, so ordering lines by time
 * alone lies about which answered which (sec 428). A host asking another
 * names the entry it logged for the work -- its CAUSE -- and the entry where
 * that work began -- its ORIGIN -- and the answering host logs what it did
 * with those names. One grep for the instance field of the origin then
 * reads the work from both ends.
 *
 * THE ENVELOPE, `log/cause.situ`: version 3, the two names in the log
 * record's own form, then the request as it would have gone bare. Version 3
 * is the dispatch, beside notes sync's 2 and the spool's 1.
 *
 * AND THE RULE A REQUEST IS MADE FOR, sec 2068: version 28, the rule's id,
 * then the request -- itself a version 3 envelope where the round is named
 * -- so the host answering counts its work against the rule.
 * `fzn_cause_unwrap` takes both off: every consumer that reads the names
 * reads a rule's request unchanged.
 *
 * A WIRE BREAK, recorded rather than negotiated (sec 462): a host built
 * before this answers an envelope as a request it does not know. The only
 * consumers are in this workspace, which is why the holder had it go in now.
 */

#ifndef FZN_LOG_CAUSE_H
#define FZN_LOG_CAUSE_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "entry.h"

/* The length of a rule's id, sec 2068: what `node/rule_load.h` makes. */
#define FZN_CAUSE_RULE_LEN 8u

/* An envelope's overhead at most: the version, two names, the length --
 * and a rule's version, id and length round it (sec 2068). */
#define FZN_CAUSE_OVERHEAD_MAX (1u + (2u * FZN_ENTRY_NAME_RECORD_MAX) + 2u + 1u + FZN_CAUSE_RULE_LEN + 2u)

/* Counting down from OK as every status here does; NONE is no failure but
 * the answer for a bare request, which is handled as it is. */
typedef enum fzn_cause_err {
	FZN_CAUSE_OK = 0,
	FZN_CAUSE_NONE = -1,            /* the payload is not an envelope */
	FZN_CAUSE_ERR_MALFORMED = -2,   /* a null, or an envelope that does not read */
	FZN_CAUSE_ERR_ROOM = -3         /* the envelope does not fit `cap` */
} fzn_cause_err_t;

const char *fzn_cause_err_str(fzn_cause_err_t err);

/* `inner` wrapped with `cause` and `origin` into `out`; its length in
 * `*len`. An empty request, or one past a u16, is MALFORMED. */
fzn_cause_err_t fzn_cause_wrap(const fzn_entry_name_t *cause, const fzn_entry_name_t *origin,
                               const uint8_t *inner, size_t inner_len, uint8_t *out, size_t cap,
                               size_t *len);

/* THE ENVELOPE TAKEN OFF: NONE, with nothing written, for a payload whose
 * first byte is not the version -- a bare request, to be handled as it is;
 * OK with the two names and the request inside, which points into
 * `payload`; MALFORMED for an envelope that does not read, every byte of
 * it accounted for. */
fzn_cause_err_t fzn_cause_unwrap(const uint8_t *payload, size_t len, fzn_entry_name_t *cause,
                                 fzn_entry_name_t *origin, const uint8_t **inner,
                                 size_t *inner_len);

/* A RULE'S REQUEST, sec 2068: `inner` -- a request, or a version 3 envelope
 * round one -- after the version 28 and the rule's id, into `out`; its
 * length in `*len`. An empty request, or one past a u16, is MALFORMED. A
 * caller may wrap what already sits in `out`'s tail. */
fzn_cause_err_t fzn_cause_wrap_rule(const uint8_t rule[FZN_CAUSE_RULE_LEN], const uint8_t *inner,
                                    size_t inner_len, uint8_t *out, size_t cap, size_t *len);

/* BOTH ENVELOPES TAKEN OFF, sec 2068: as `fzn_cause_unwrap`, and a rule's
 * request read too -- its id into `rule` and `*ruled` 1, `*ruled` 0 where
 * none came. `*named` says whether `cause` and `origin` were given: a rule's
 * request made outside a named round carries none, and both are then
 * zeroed. NONE for a payload in neither envelope, nothing written. */
fzn_cause_err_t fzn_cause_open(const uint8_t *payload, size_t len, uint8_t rule[FZN_CAUSE_RULE_LEN],
                               int *ruled, fzn_entry_name_t *cause, fzn_entry_name_t *origin,
                               int *named, const uint8_t **inner, size_t *inner_len);

#endif /* FZN_LOG_CAUSE_H */
