/* Who a person is, or an estate: a set of trusted keys, k of which change it.
 * project.md sec 1863, the first step of sec 1862.
 *
 * A FOUNDING RECORD begins one and its id is the set's name for good. A CHANGE
 * states the whole set as it is after -- its members and their k -- and follows the
 * record whose id it carries. It is signed by members of the set it follows and is
 * nothing with fewer than that set's k. No key is the person: a first machine goes
 * as any other does.
 *
 * THE JUDGE reads the records held and nothing of when they came: from the founding,
 * from each record to the change that follows it. Where several do,
 *
 *   - two are AT ODDS when one leaves out a member who signed the other;
 *   - where any are, the one signed by most goes, and of two with as many the one that
 *     leaves the other's signer out: a device taken out that had made a change nobody
 *     had heard is an ordinary day. Two that leave EACH OTHER's out are a FIGHT: the set
 *     stays where it was, in doubt, until somebody else signs;
 *   - where none are, the later round goes, then the lower id. Who signed another
 *     offers it again on top.
 *
 * So with k = 1 a device changes the set alone, and in a fight the others are
 * counted. A thief who put devices of their own in is answered from before that, by a
 * change leaving them out: all that followed theirs goes with it.
 *
 * WHAT A HOST LET STAND, some days after it heard it, is SETTLED by its word and not
 * gone back on: else the keys of devices long sold could sign another history.
 *
 * A HALT, sec 1931, is a person's button: a record that follows like a change, keeps
 * the set as it is -- its members and k -- and names in `gone` each member with the
 * last of its acts that stands. While one follows the record in force the set is in
 * doubt and every member without a say, and nothing that follows goes but a LIFT: a
 * change signed by more than one device can give, two at k 1 and k above, or the
 * halt's own signers taking it back with the set as it was.
 *
 * A node keeps one and judges its roots by it: `node/trusted.h`. Allocates nothing, keeps nothing and logs nothing; every answer is
 * the caller's to say something about. `tool/auth_set.py` is the same judge as a
 * model, and `make model` holds the two to each other.
 */
#ifndef FZN_TRUSTED_SET_H
#define FZN_TRUSTED_SET_H

#include <stddef.h>
#include <stdint.h>

#include "chain.h"
#include "../session/commitment.h"

#define FZN_TRUSTED_SET_ID_LEN 32u
#define FZN_TRUSTED_SIGNATURE_LEN (FZN_PUBKEY_LEN + (size_t)FZN_SIG_LEN)

typedef enum fzn_trusted_set_err {
	FZN_TRUSTED_SET_OK = 0,
	/* A null argument, or a list the caller gave that is none: a key twice. */
	FZN_TRUSTED_SET_ERR_MALFORMED = -1,
	/* The bytes are no record, or ask for more signatures than there are members. */
	FZN_TRUSTED_SET_ERR_SHAPE = -2,
	/* A signature in it is not the key's it stands beside. */
	FZN_TRUSTED_SET_ERR_SIGNATURE = -3,
	/* The record, or one more signature, does not fit the room given. */
	FZN_TRUSTED_SET_ERR_ROOM = -4,
	/* The signer or the hash would not run. */
	FZN_TRUSTED_SET_ERR_CRYPTO = -5
} fzn_trusted_set_err_t;

const char *fzn_trusted_set_err_str(fzn_trusted_set_err_t err);

/* A member that went, and the last of its acts that stands; all-zero for none. */
typedef struct fzn_trusted_gone {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t cut[FZN_TRUSTED_SET_ID_LEN];
} fzn_trusted_gone_t;

/* WHAT A RECORD IS TO SAY. At most 255 of each, which is what its counts hold. */
typedef struct fzn_trusted_set_draft {
	int founding;			/* `follows` is then 32 random bytes */
	int halt;			/* a halt and no change, sec 1931 */
	uint8_t follows[FZN_TRUSTED_SET_ID_LEN];
	uint8_t round, k;
	uint8_t (*members)[FZN_PUBKEY_LEN];	/* put in order where they lie */
	size_t member_count;
	fzn_trusted_gone_t *gone;		/* likewise */
	size_t gone_count;
	/* MEMBERS THAT ARE FALLBACKS, sec 1939: a machine's own keys, whose changes alone are slow.
	 * None writes the first version, as every record did before. */
	uint8_t (*fallbacks)[FZN_PUBKEY_LEN];	/* likewise, each a member */
	size_t fallback_count;
} fzn_trusted_set_draft_t;

/* The bytes a record of so many takes, and one with fallbacks, which is of the second version. */
size_t fzn_trusted_set_len(size_t members, size_t gone, size_t signatures);
size_t fzn_trusted_set_len_with(size_t members, size_t gone, size_t fallbacks, size_t signatures);

/* WRITE `draft`, signed by nobody yet, into `out`: `*len` its bytes. */
fzn_trusted_set_err_t fzn_trusted_set_write(const fzn_trusted_set_draft_t *draft, uint8_t *out, size_t cap, size_t *len);

/* ADD `key`'s signature to the record of `*len` bytes at `record`, which grows within
 * `cap`. One already there is left as it is. Not asked: whether `key` is a member of
 * the set it follows, which the judge asks. */
fzn_trusted_set_err_t fzn_trusted_set_sign(uint8_t *record, size_t cap, size_t *len, const uint8_t key[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign);

/* TAKE INTO `record` the signatures of `other`, the same record signed by others, each
 * having gathered their own. MALFORMED for two that are not the same. */
fzn_trusted_set_err_t fzn_trusted_set_gather(uint8_t *record, size_t cap, size_t *len, const uint8_t *other, size_t other_len);

/* A RECORD READ: its id, and where its parts lie in the bytes, which must outlive it. */
typedef struct fzn_trusted_set_record {
	uint8_t id[FZN_TRUSTED_SET_ID_LEN];
	int founding;
	int halt;
	/* THE HOST'S OWN WORD, 0 as read: let stand, and not gone back on. */
	int settled;
	uint8_t round, k;
	const uint8_t *follows;
	const uint8_t *members; /* FZN_PUBKEY_LEN each */
	size_t member_count;
	const uint8_t *gone; /* a key and a cut each */
	size_t gone_count;
	const uint8_t *signatures; /* FZN_TRUSTED_SIGNATURE_LEN each */
	size_t signature_count;
	const uint8_t *fallbacks; /* FZN_PUBKEY_LEN each, sec 1939 */
	size_t fallback_count;
	/* THE BYTES SIGNED, and the count of signatures after them: what a signature is put in
	 * after, whichever version. */
	size_t body_len;
	/* STOOD A WEEK where it is judged, 1 as read: the judge's caller says otherwise. What
	 * fallbacks alone signed goes only where this is 1 and nobody else answered it. */
	int aged;
	/* WHERE AMONG THOSE JUDGED the one it follows was found, plus one; 0 as read, and then it
	 * is looked for. Asked again each time, so one that lies no more spoils nothing. */
	size_t after;
} fzn_trusted_set_record_t;

/* Read one and check every signature in it. */
fzn_trusted_set_err_t fzn_trusted_set_open(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign,
                                           const fzn_hash_ops_t *hash, fzn_trusted_set_record_t *out);

/* THE PARTS ALONE, of one whose signatures were checked when it was kept: no id. */
fzn_trusted_set_err_t fzn_trusted_set_read(const uint8_t *bytes, size_t len, fzn_trusted_set_record_t *out);

int fzn_trusted_set_member(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN]);
/* A MEMBER THAT IS A FALLBACK in it, sec 1939. */
int fzn_trusted_set_fallback(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN]);

/* THE k TO OFFER somebody whose change leaves `members`, where it has been `k`: the
 * holder's, 2026-12-16. k begins at 1 and goes up by a person's choice alone, so this
 * never answers more than `k`. It answers less where the loss of one more device would
 * leave nobody able to change the set: at most one fewer than the members, and 1 for
 * one or two. 0 for no members.
 *
 * TO BE OFFERED with the change and not done behind it, and only to somebody whose set
 * is not in doubt. It opens nothing to a thief: the lower k is in the record of the
 * change, which wants the k it was, like any other. */
uint8_t fzn_trusted_set_k_offered(uint8_t k, size_t members);

/* THE SET NAMED `founding`, from the `count` records held, in any order, each held once
 * (`fzn_trusted_set_gather`): the record in force, or NULL where its founding is not
 * among them or is not signed by its own k. `*in_doubt` is 1 in a fight, the record
 * answered being the last before it. */
const fzn_trusted_set_record_t *fzn_trusted_set_judge(const fzn_trusted_set_record_t *records, size_t count,
                                                      const uint8_t founding[FZN_TRUSTED_SET_ID_LEN], int *in_doubt);

/* WHOM A FIGHT LEAVES WITHOUT A SAY, `now` being the record it is about: 1 for a member of
 * it that one of those most signed leaves out, `*out` then that one. Until somebody settles
 * it neither side acts, as a thief is one of the two and nobody can say which. Under a halt,
 * every member, `*out` the halt. */
int fzn_trusted_set_suspended(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now,
                              const uint8_t key[FZN_PUBKEY_LEN], const fzn_trusted_set_record_t **out);

/* THE HALT ON `now` among those held, the first, or NULL: what a fight's silence is told
 * apart from by. */
const fzn_trusted_set_record_t *fzn_trusted_set_halted(const fzn_trusted_set_record_t *records, size_t count,
                                                       const fzn_trusted_set_record_t *now);

/* THE CUT `record` KEEPS `key`'s ACTS TO, where it is the one that let it go; NULL where it
 * did not. */
const uint8_t *fzn_trusted_set_cut(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN]);

/* THE RECORD `record` FOLLOWS among those held, or NULL: a founding follows none. */
const fzn_trusted_set_record_t *fzn_trusted_set_before(const fzn_trusted_set_record_t *records, size_t count,
                                                       const fzn_trusted_set_record_t *record);

#endif /* FZN_TRUSTED_SET_H */
