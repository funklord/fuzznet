/* One cell of the estate's configuration, as a signed object. project.md
 * sec 540, stage 2 of sec 535.
 *
 * A SETTING names a scope (`state/scope.h`), what it is about -- a host's
 * key for a host scope, the estate's root for the estate -- a key, and
 * either a value or a clear, at a version, signed by its setter:
 *
 *     setting  version | object | setter[32] | scope | about[32] |
 *              version_no[8] | key_len | key | op | value_len[2] | value |
 *              signature
 *
 * The CELL is (scope, the scoped subject of `about`, key). Every admin node is
 * a source for every cell, and every node that follows the estate holds every
 * cell: the holder's distributed configuration, each node a backup of the
 * others' (sec 535).
 *
 * WHICH SETTING STANDS IS DECIDED IN TWO STEPS, the holder's of 2026-10-08:
 * RANK FIRST -- a root over an admin over the host itself -- then, within a
 * rank, the higher version, a tie going to the greater setter key. A rank is
 * not in the object: it is what the setter's standing is judged to be where
 * the object is applied (`node/settings.h`), so no setter can claim one.
 *
 * ONE LAYER PER RANK, so a clear withdraws its own rank's value and no more:
 * an admin clearing a host's cell leaves the host's own value in force again,
 * rather than a tombstone that outranks the host for ever. Within a rank a
 * clear is a tombstone, as `state/state.h`'s is: a clear at version 7 refuses
 * a set at version 6 afterwards, so a replay cannot bring a value back.
 *
 * KEYS are 1 to FZN_SETTING_KEY_MAX bytes of a-z, 0-9 and `._/-`, so a key is
 * one word on the admin grammar and in any listing. VALUES are UTF-8 that
 * draws (sec 2087), at most FZN_SETTING_VALUE_MAX bytes: what is configured
 * here is text a person reads and writes, a retention rule's line among them,
 * and a name in their own language -- `fzn_setting_value_ok`. Printable ASCII
 * alone until sec 2087, so a host of before refuses a setting past it as
 * malformed.
 */

#ifndef FZN_STATE_SETTING_H
#define FZN_STATE_SETTING_H

#include <stddef.h>
#include <stdint.h>

#include "scope.h"
#include "../chain/chain.h"
#include "../wire/drawable.h"

#define FZN_SETTING_KEY_MAX 64u
#define FZN_SETTING_VALUE_MAX 256u

#define FZN_SETTING_OFF_SETTER 2u
#define FZN_SETTING_OFF_SCOPE (FZN_SETTING_OFF_SETTER + FZN_PUBKEY_LEN)
#define FZN_SETTING_OFF_ABOUT (FZN_SETTING_OFF_SCOPE + 1u)
#define FZN_SETTING_OFF_VERSION (FZN_SETTING_OFF_ABOUT + FZN_SUBJECT_LEN)
#define FZN_SETTING_OFF_KEY_LEN (FZN_SETTING_OFF_VERSION + 8u)
#define FZN_SETTING_OFF_KEY (FZN_SETTING_OFF_KEY_LEN + 1u)
/* The shortest object, a clear of a one-byte key, and the longest. */
#define FZN_SETTING_MIN (FZN_SETTING_OFF_KEY + 1u + 1u + 2u + (size_t)FZN_SIG_LEN)
/* One more for the rank its setter states (sec 728), after the value and
 * before the signature. A setting without it, the shape before sec 728, is
 * a byte shorter and still opens. */
#define FZN_SETTING_MAX (FZN_SETTING_OFF_KEY + FZN_SETTING_KEY_MAX + 1u + 2u \
                         + FZN_SETTING_VALUE_MAX + 1u + (size_t)FZN_SIG_LEN)

/* A setter's standing, judged where a setting is applied. Higher wins. */
typedef enum fzn_setting_rank {
	FZN_SETTING_RANK_HOST = 0,
	FZN_SETTING_RANK_ADMIN = 1,
	FZN_SETTING_RANK_ROOT = 2
} fzn_setting_rank_t;

#define FZN_SETTING_RANKS 3u

typedef enum fzn_setting_err {
	FZN_SETTING_OK = 0,
	FZN_SETTING_ERR_MALFORMED = -1,  /* a null, or a key or value out of shape */
	FZN_SETTING_ERR_SHAPE = -2,      /* bytes that are not a setting */
	FZN_SETTING_ERR_SIGNATURE = -3,  /* its setter did not sign it */
	FZN_SETTING_ERR_SCOPE = -4       /* a scope with no cell, or one not yet served */
} fzn_setting_err_t;

const char *fzn_setting_err_str(fzn_setting_err_t err);

/* WHETHER `value`, `len` BYTES, IS ONE A SETTING CARRIES, sec 2087: at most
 * FZN_SETTING_VALUE_MAX bytes of well-formed UTF-8 (no overlong form, no
 * surrogate) with no control character -- C0, DEL or C1 -- and nothing that
 * draws nothing or turns the direction of writing (wire/drawable.h's
 * fzn_text_hides, sec 2071), outside an emoji's joiner and flag tags. What
 * is written and what is opened alike. Empty is one. Inline, so
 * state/schema.c's words, which link no setting, hold to the same rule. */
static inline int fzn_setting_value_ok(const uint8_t *value, size_t len)
{
	if (len > FZN_SETTING_VALUE_MAX || (len && !value))
		return 0;
	/* TEXT THAT DRAWS AND HIDES NOTHING, sec 2087: a name past ASCII --
	 * "\xc3\x85sas telefon" -- where it was printable ASCII alone, and
	 * never a control a terminal acts on or an override that turns how the
	 * rest reads. */
	return !len || (fzn_text_drawable(value, len) && !fzn_text_hides(value, len));
}

/* A setting opened: views into the bytes it was opened from. */
typedef struct fzn_setting {
	const uint8_t *setter;
	fzn_scope_t scope;
	const uint8_t *about;
	uint64_t version;
	const uint8_t *key;
	size_t key_len;
	int set;          /* 1: `value` is the cell's; 0: a clear */
	const uint8_t *value;
	size_t value_len;
	/* THE RANK ITS SETTER STATES (an fzn_setting_rank_t), or -1 for a
	 * setting of the shape before sec 728, which states none. A claim, not
	 * a standing: the node applying it confirms the setter held it. */
	int rank;
} fzn_setting_t;

/* Whether `key`, `len` bytes, is a key: 1 to FZN_SETTING_KEY_MAX of a-z, 0-9
 * and `._/-`. */
int fzn_setting_key_ok(const uint8_t *key, size_t len);

/*
 * SIGN A SETTING into `out` (FZN_SETTING_MAX bytes), `*out_len` of them:
 * `set` 1 with `value` (`value_len` printable bytes), or 0 for a clear with
 * no value. The scopes served are FZN_SCOPE_HOST and FZN_SCOPE_ESTATE;
 * another is SCOPE.
 */
fzn_setting_err_t fzn_setting_issue(const uint8_t setter[FZN_PUBKEY_LEN],
                                    const fzn_sign_ops_t *sign, fzn_scope_t scope,
                                    const uint8_t about[FZN_SUBJECT_LEN], uint64_t version,
                                    const uint8_t *key, size_t key_len, int set,
                                    const uint8_t *value, size_t value_len, uint8_t *out,
                                    size_t *out_len);

/* THE SAME, STATING THE RANK THE SETTER WRITES AT, sec 728: `rank` an
 * fzn_setting_rank_t, signed with the rest, so a node applying the setting
 * files it there once it confirms the setter held that standing -- and
 * waits until it can, rather than filing it at whatever it knew of the
 * setter on arrival. MALFORMED for a rank out of range. */
fzn_setting_err_t fzn_setting_issue_ranked(const uint8_t setter[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign, fzn_scope_t scope,
                                           const uint8_t about[FZN_SUBJECT_LEN],
                                           uint64_t version, const uint8_t *key, size_t key_len,
                                           int set, const uint8_t *value, size_t value_len,
                                           fzn_setting_rank_t rank, uint8_t *out,
                                           size_t *out_len);

/* OPEN `bytes`: its shape and its setter's signature, into `out`. Both
 * shapes open: with a stated rank, and without (`out->rank` -1). */
fzn_setting_err_t fzn_setting_open(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign,
                                   fzn_setting_t *out);

/* The cell `s` is a setting of, named under `hash`, into `cell`. */
int fzn_setting_cell(const fzn_setting_t *s, const fzn_hash_ops_t *hash,
                     uint8_t cell[FZN_SUBJECT_LEN]);

/* The same, from its parts. */
int fzn_setting_cell_of(fzn_scope_t scope, const uint8_t about[FZN_SUBJECT_LEN],
                        const uint8_t *key, size_t key_len, const fzn_hash_ops_t *hash,
                        uint8_t cell[FZN_SUBJECT_LEN]);

/* WHETHER `a` STANDS OVER `b` WITHIN ONE RANK: the higher version, or at one
 * version the greater setter key. 0 for the same setting. */
int fzn_setting_supersedes(const fzn_setting_t *a, const fzn_setting_t *b);

#endif /* FZN_STATE_SETTING_H */
