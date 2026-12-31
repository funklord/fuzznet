/* A fuzz harness for the capability chain and its canonical encoding.
 *
 * project.md sec 4.2 is what this is protecting. A chain arrives from the
 * network entire -- hop count, every key, every date, and the revocations
 * offered alongside it -- so all of it is a stranger's to choose.
 *
 * WHAT IT ASSERTS IS DIFFERENT FROM THE REASSEMBLY HARNESS, and the
 * difference is worth stating because it decides what this is worth.
 * chain.c owns no buffers, so there is nothing here for a canary to guard;
 * a bug in it is not an overrun, it is an ACCEPTANCE. So the invariants are
 * the security properties the header claims, checked against every verdict:
 *
 *   - a chain that verifies is rooted at the pinned root, links end to
 *     end, is single-capability, and has no hop whose grant was revoked;
 *   - a chain that verifies reports the last hop's grantee, and an expiry
 *     that is the soonest real one across its hops;
 *   - a REFUSED chain leaves *out untouched, so a caller cannot half-read
 *     a rejected chain -- a claim chain.h makes and nothing else measures
 *     over arbitrary input;
 *   - verification never costs more signature checks than there are hops;
 *   - the PARSER accepts a byte string exactly when the layout says it
 *     should, and a chain that survives a container round trip verifies to
 *     the same verdict it did before.
 *
 * The fourth is a denial-of-service property rather than a correctness one:
 * signature verification is the expensive operation, and a chain that could
 * buy more of them than it has hops would be a way to spend a receiver's CPU
 * for the price of one datagram.
 *
 * HOPS ARE REAL BYTES NOW (2026-08-27). This harness used to fill structs
 * and point every hop's `signed_region` at one shared string literal, which
 * was possible only because nothing related a hop's bytes to its fields --
 * and that gap was a total authorization bypass, invisible here across
 * 200000 cases per run. Every hop below is encoded and signed over its own
 * body, so a field this harness sets is a field the verifier reads out of
 * the bytes.
 *
 * Bounded and seeded exactly as chunk/test/reassembly_fuzz.c is, and for
 * the reasons given there at length. It counts what it reached and refuses
 * to report success below a floor, because that harness reported success
 * over 200000 cases while reaching almost nothing.
 */

#include "../chain.h"
/* For the store's definition, which `fzn_chain_verify` takes now. */
#include "../revocation.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 20000u

/* THE FLOOR BELOW WHICH THIS HARNESS REFUSES TO REPORT SUCCESS AT ALL.
 *
 * `floor_of` below was fixed to never return zero, which closed CASES=1: a run
 * that demanded nothing could no longer pass by demanding nothing. It did not
 * close the case above it. A floor of ONE is cleared by luck -- the rarest
 * branch these harnesses reach occurs about once in 130 cases, so a 199-case
 * run hits it once and every counter then reports a real, honest, meaningless
 * number. Measured before this: `receive_fuzz 199` and `peer_fuzz 199` both
 * exited 0 with plausible counts.
 *
 * So this is a bound on the RUN rather than on the counters, and it lives in
 * the harness rather than in the Makefile deliberately. The Makefile is not
 * what somebody runs when they are chasing a crash under a sanitizer -- they
 * run this binary directly, with a small number, and read the exit code. A
 * bound that exists only in the thing that invokes the binary is not a bound
 * on the binary.
 *
 * 1000 is chosen against the floors themselves, which ask for one occurrence
 * per 200 cases: below that, every floor in this file collapses to the single
 * hit luck supplies. A run under it is not a shorter version of the campaign,
 * it is a different and much weaker claim, so it is refused rather than
 * reported. */
#define FUZZ_MIN_CASES 1000u
#define MAX_HOPS FZN_CHAIN_MAX_HOPS
#define MAX_REVS 4

/* The same toy MAC the unit tests use: an answer that depends on every byte
 * of the message and on who signed. A stub that ignored either could not
 * tell a verifier which reads the signed bytes from one which reads a struct
 * beside them, and telling those apart is what this file is now for. */
static void mac(uint8_t out[FZN_SIG_LEN], uint8_t identity, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull;

	h ^= (uint64_t)identity;
	h *= 0x100000001b3ull;
	for (size_t i = 0; i < len; i++) {
		h ^= (uint64_t)msg[i];
		h *= 0x100000001b3ull;
	}
	for (size_t i = 0; i < FZN_SIG_LEN; i++) {
		h ^= (uint64_t)i + 1u;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

/* ONE CONTEXT FOR BOTH HALVES OF THE SEAM, and this is not tidiness.
 *
 * `fzn_sign_ops_t` carries a single `ctx` shared by `verify` and `sign`, so
 * a harness that gave the signer its own struct and swapped `ctx` before
 * delegating handed that struct to the VERIFIER as well -- `fzn_chain_delegate`
 * re-verifies the chain before signing anything. The verifier then read a
 * four-byte counter out of a one-byte struct. AddressSanitizer caught it on
 * the first sanitized run of this file; a plain -Os build had reported 20000
 * clean cases. `identity` lives here for that reason.
 *
 * It is set per case, because a delegation is signed by the chain's current
 * grantee and a keyed verifier will not accept anybody else's signature. */
struct stub {
	int calls;
	uint8_t identity;
};

static int stub_verify(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg,
                       size_t msg_len, const uint8_t sig[FZN_SIG_LEN])
{
	struct stub *s = (struct stub *)ctx;
	uint8_t want[FZN_SIG_LEN];

	s->calls++;
	if (!msg || msg_len == 0)
		return 0;
	mac(want, pubkey[0], msg, msg_len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t msg_len)
{
	struct stub *s = (struct stub *)ctx;

	if (!msg || msg_len == 0)
		return 0;
	mac(sig, s->identity, msg, msg_len);
	return 1;
}

/* Expand a one-byte identity into a full-length value.
 *
 * BYTE 0 IS THE SEED, because the stub above keys its MAC off `pubkey[0]`
 * and `signature_is_good` below indexes the good set by the same byte. Every
 * later byte varies with its position.
 *
 * IT USED TO BE THIRTY-TWO COPIES OF THE SEED, and that made every length
 * constant in chain.c unobservable: a value of one repeated byte answers any
 * prefix exactly as it answers the whole, so `memeq(a, b, 1)` and
 * `memeq(a, b, FZN_PUBKEY_LEN)` were the same function over everything this
 * harness generates. Measured against the tree as it stood: cutting
 * `hop_is_revoked`'s issuer comparison to one byte left 20000 cases here,
 * and the rest of `make test`, green. */
static void expand(uint8_t *out, size_t len, uint8_t seed)
{
	out[0] = seed;
	for (size_t i = 1; i < len; i++)
		out[i] = (uint8_t)(seed ^ (uint8_t)i);
}

/* The same value with only its LAST byte changed -- the pair a comparison's
 * LENGTH decides, and the reason position-varying values are not enough on
 * their own: two built from equal seeds are equal everywhere, so a truncated
 * comparison still answers what a full one would. A near miss agrees on
 * every byte a short read reaches and differs on one it does not, settling
 * every truncation from one byte to thirty-one at once.
 *
 * Identity is untouched, so a near miss is still signed and verified by the
 * stub and reaches the structural comparison under test rather than being
 * refused earlier for a bad signature. */
static void expand_near(uint8_t *out, size_t len, uint8_t seed)
{
	expand(out, len, seed);
	out[len - 1] = (uint8_t)(out[len - 1] ^ 0xffu);
}

/* And the same, from a value rather than a seed, for the cases whose
 * reference is a key already built -- the previous hop's grantee, or the
 * pinned root. */
static void copy_near(uint8_t *out, const uint8_t *from, size_t len)
{
	memcpy(out, from, len);
	out[len - 1] = (uint8_t)(out[len - 1] ^ 0xffu);
}

struct coverage {
	unsigned long verified_ok;
	unsigned long refused;
	unsigned long delegated_ok;
	unsigned long shape_ok;
	unsigned long shape_refused;
	unsigned long near_miss;
	unsigned long ancestor_bite;
};

/* WHOSE SIGNATURE IS GOOD, decided by the generator and consulted by the
 * model.
 *
 * `good` is a set of identities, indexed by the low five bits of the key.
 * Every identity this generator mints carries its seed in byte 0 (see
 * `expand`), so those bits ARE the identity. A hop whose grantor is in the
 * set is signed correctly; one whose grantor is not gets a signature that
 * will not verify.
 * The model asks the same question of `fzn_hop_grantor` that chain.c should
 * be asking of the verifier, and when the two disagree the harness says so.
 *
 * The verdict is a function of the KEY and of the BYTES, never of the call
 * number. This harness used to answer from a call counter, so which
 * signature was good depended on WHEN it was checked rather than on whose it
 * was -- and the two total bypasses in chain.c were invisible across 200000
 * cases apiece. */
static int signature_is_good(uint32_t good, const uint8_t *pubkey)
{
	return (int)((good >> (pubkey[0] & 31u)) & 1u);
}

/* Re-derive, from the hops themselves, whether this chain should have been
 * accepted. Deliberately a SECOND implementation of the rules rather than a
 * call into the first: a checker that asked chain.c whether chain.c was
 * right would agree with it always, including when both are wrong. */
static int ought_to_verify(const fzn_chain_hop_t *hops, size_t n, const uint8_t *root,
                           const fzn_cap_id_t *cap, uint64_t now, const fzn_revocation_t *revs,
                           size_t nrevs, uint32_t good)
{
	if (n == 0 || n > MAX_HOPS)
		return 0;
	if (memcmp(fzn_hop_grantor(hops[0]), root, FZN_PUBKEY_LEN) != 0)
		return 0;

	for (size_t i = 0; i < n; i++) {
		/* Each hop signed by the grantor giving its authority away, and
		 * by nobody else. */
		if (!signature_is_good(good, fzn_hop_grantor(hops[i])))
			return 0;
		if (memcmp(fzn_hop_capability(hops[i]), cap, FZN_CAP_ID_LEN) != 0)
			return 0;
		if (i > 0) {
			if (memcmp(fzn_hop_grantor(hops[i]), fzn_hop_grantee(hops[i - 1]),
			           FZN_PUBKEY_LEN) != 0)
				return 0;
			if (!fzn_hop_delegable(hops[i - 1]))
				return 0;
		}
		if (fzn_hop_expires_at(hops[i]) != FZN_NO_EXPIRY) {
			if (fzn_hop_expires_at(hops[i]) <= fzn_hop_issued_at(hops[i]))
				return 0;
			if (fzn_hop_expires_at(hops[i]) <= now)
				return 0;
		}
		for (size_t r = 0; r < nrevs; r++) {
			int entitled = 0;

			/* WHO MAY WITHDRAW THIS HOP, AND THE NAIVE FORM IS THE
			 * POINT. The entitled issuers for hop `i` are the root
			 * and hop `i`'s ancestors in this chain, and the root
			 * is `fzn_hop_grantor(hops[0])` -- the pin above has
			 * already refused any chain where it is not. So the
			 * whole rule is this quadratic walk.
			 *
			 * chain.c writes it HOISTED, one pass over the store
			 * placing each entry once, because the naive form is
			 * O(hops^2 * R) against a table that only grows. Two
			 * shapes of one rule is exactly what a model is for:
			 * if the hoisting ever stopped agreeing with the
			 * definition, this is what says so. */
			for (size_t j = 0; j <= i; j++) {
				if (memcmp(revs[r].issuer, fzn_hop_grantor(hops[j]),
				           FZN_PUBKEY_LEN) == 0) {
					entitled = 1;
					break;
				}
			}
			if (!entitled)
				continue;

			if (memcmp(revs[r].capability.b, fzn_hop_capability(hops[i]),
			           FZN_CAP_ID_LEN) == 0 &&
			    memcmp(revs[r].grantee, fzn_hop_grantee(hops[i]), FZN_PUBKEY_LEN) == 0)
				return 0;
		}
	}
	return 1;
}

/* The soonest real expiry, recomputed independently. */
static uint64_t ought_expiry(const fzn_chain_hop_t *hops, size_t n)
{
	uint64_t soonest = FZN_NO_EXPIRY;

	for (size_t i = 0; i < n; i++) {
		if (fzn_hop_expires_at(hops[i]) == FZN_NO_EXPIRY)
			continue;
		if (soonest == FZN_NO_EXPIRY || fzn_hop_expires_at(hops[i]) < soonest)
			soonest = fzn_hop_expires_at(hops[i]);
	}
	return soonest;
}

/* The constants this second implementation restates, named and asserted
 * against the header rather than written as bare literals inside the
 * predicate below.
 *
 * WHY IT IS WORTH THE FOUR LINES. Written as literals, a deliberate change
 * to either byte does not fail the build; it fails a fuzz case, and it fails
 * it as "the parser and the layout disagree at offset 43" on some seed --
 * a report about the parser, for an edit in a header, pointing at neither.
 * Measured: renumbering the object tag produced exactly that message, and
 * `record/test/record_fuzz.c` -- which already keeps its oracle this way,
 * as WANT_OBJECT and a _Static_assert -- failed at the line needing the
 * edit and named it. Two oracles for the same kind of fact, and only one
 * of them was pointing at itself.
 *
 * The oracle must still restate the value rather than read the enum: an
 * oracle that says `!= FZN_OBJECT_HOP` agrees with the parser by
 * construction and is a second copy of it, not a second implementation. So
 * the number is written out and the assert is what keeps the copy honest. */
#define WANT_HOP_VERSION 1u
#define WANT_HOP_OBJECT  128u

_Static_assert(WANT_HOP_VERSION == (unsigned)FZN_SIGNED_VERSION,
               "oracle: the version byte moved");
_Static_assert(WANT_HOP_OBJECT == (unsigned)FZN_OBJECT_HOP,
               "oracle: the object byte moved");

/* The shape rules, as a second implementation. `fzn_hop_open` must accept
 * exactly this set -- no more, which would be a canonicality hole, and no
 * less, which would refuse hops a correct peer produces. */
static int shape_is_ours(const uint8_t *bytes, size_t len)
{
	if (len != FZN_HOP_LEN)
		return 0;
	if (bytes[FZN_HOP_OFF_VERSION] != WANT_HOP_VERSION)
		return 0;
	if (bytes[FZN_HOP_OFF_OBJECT] != WANT_HOP_OBJECT)
		return 0;
	if (bytes[FZN_HOP_OFF_DELEGABLE] > 1u)
		return 0;
	return 1;
}

static int fuzz_one(const uint8_t *data, size_t len, struct coverage *cov)
{
	uint8_t hop_bytes[MAX_HOPS + 1][FZN_HOP_LEN];
	fzn_chain_hop_t hops[MAX_HOPS + 1];
	fzn_revocation_t revs[MAX_REVS];
	/* `fzn_chain_verify` takes the store now, so the harness holds one over
	 * the same array. `capacity` is the array's real length rather than
	 * `nrevs`, which is what the old (array, count) signature had no way to
	 * be told -- see chain.h. */
	/* The NULL after the counts is the log added in sec 211, and the 0
	 * after it the generation; the empty tail is the admins, the roots,
	 * the confirmations, the act log and the records kept. A positional
	 * initialiser names every field or the compiler says so -- once, in the
	 * build after the header changes, which is how five fields went unnamed
	 * here, and three more. */
	fzn_revocation_store_t rev_store = { revs, MAX_REVS, 0, NULL, 0,
	                                     1, 0, { { 0 } }, NULL, 0, 0, NULL, NULL,
	                                     NULL, 0, 0, NULL, NULL, NULL, 0, 0 };
	uint8_t root[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	struct stub stub = { 0, 0 };
	fzn_sign_ops_t sign;
	fzn_chain_t out, before;
	size_t n, nrevs, built;
	uint64_t now;
	uint32_t good = 0xffffffffu;
	fzn_chain_err_t err;
	size_t pos = 0;

	if (len < 8)
		return 0;

	sign.verify = stub_verify;
	sign.sign = stub_sign;
	sign.ctx = &stub;

	expand(root, FZN_PUBKEY_LEN, data[0] & 0x03u);
	expand(cap.b, FZN_CAP_ID_LEN, data[1] & 0x03u);
	now = data[2] * 100u;
	/* Usually every signature is good, sometimes none is. */
	good = (data[3] & 0x0fu) != 0 ? 0xffffffffu : 0u;
	/* And sometimes exactly ONE identity's signature is bad, which is the
	 * case that separates a correct verifier from either bypass. It is
	 * chosen from the bytes this generator actually mints identities from
	 * -- roots are 0..3 and grantees 0x10..0x17 -- because a bit picked
	 * uniformly out of 32 would usually name a key no hop presents, and a
	 * mask that decides nothing tests nothing. */
	if ((data[4] & 0x07u) == 0) {
		static const uint8_t IDENTITIES[] = { 0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13,
			                              0x14, 0x15, 0x16, 0x17 };

		good &= ~(1u << (IDENTITIES[(data[4] >> 3) % (sizeof(IDENTITIES) /
		                                              sizeof(IDENTITIES[0]))] &
		                 31u));
	}
	n = 1u + (data[5] % (MAX_HOPS + 1u)); /* sometimes one past the ceiling */
	nrevs = data[6] % (MAX_REVS + 1u);
	pos = 8;

	/* Hops are built to LINK most of the time. A chain assembled from
	 * uniform random keys never links past hop 0, so every rule beyond
	 * the first would be unreachable -- the failure the reassembly
	 * harness was rebuilt to avoid. */
	built = n <= MAX_HOPS ? n : MAX_HOPS + 1u;
	for (size_t i = 0; i < built; i++) {
		uint8_t b = (pos + 4 <= len) ? data[pos] : (uint8_t)i;
		uint8_t linked = (pos + 4 <= len) ? (data[pos + 1] & 0x07u) : 1u;
		uint8_t grantor[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
		fzn_cap_id_t hop_cap;

		/* A NEAR MISS: the value that ought to match, with only its
		 * last byte changed. It is what decides a comparison's LENGTH
		 * -- see `expand_near` -- and every key here used to be one
		 * byte repeated, so no length in chain.c was decided by
		 * anything. Rare on purpose, since the accept path is what
		 * this harness is expensive to reach. */
		uint8_t near = (pos + 4 <= len) ? (uint8_t)(data[pos + 3] & 0x07u) : 1u;

		if (i == 0) {
			/* Usually the pinned root, sometimes NOT -- and the
			 * "sometimes not" is the whole value of this line. An
			 * earlier version always rooted hop 0 correctly, so a
			 * chain rooted elsewhere never occurred, and deleting
			 * the pinning check in chain.c changed no outcome and
			 * was invisible to 200000 cases. A generator that
			 * cannot produce the input a check rejects cannot test
			 * that check. */
			if ((pos + 4 <= len) && (data[pos + 2] & 0x07u) == 0)
				expand(grantor, FZN_PUBKEY_LEN, (uint8_t)(0xd0u + b));
			else if (near == 0) {
				copy_near(grantor, root, FZN_PUBKEY_LEN);
				cov->near_miss++;
			} else
				memcpy(grantor, root, FZN_PUBKEY_LEN);
		}
		else if (linked) {
			if (near == 0) {
				copy_near(grantor, fzn_hop_grantee(hops[i - 1]),
				          FZN_PUBKEY_LEN);
				cov->near_miss++;
			} else
				memcpy(grantor, fzn_hop_grantee(hops[i - 1]), FZN_PUBKEY_LEN);
		}
		else
			expand(grantor, FZN_PUBKEY_LEN, b);

		expand(grantee, FZN_PUBKEY_LEN, (uint8_t)(0x10u + i));
		if ((b & 0x0fu) == 0)
			expand(hop_cap.b, FZN_CAP_ID_LEN, b);
		else if (near == 1) {
			copy_near(hop_cap.b, cap.b, FZN_CAP_ID_LEN);
			cov->near_miss++;
		} else
			memcpy(hop_cap.b, cap.b, FZN_CAP_ID_LEN);

		if (fzn_hop_encode(hop_bytes[i], grantor, grantee, &hop_cap, 100,
		                   ((b >> 4) & 1u) ? 0u : (uint64_t)b * 50u,
		                   (linked & 1u) ? 1 : 0) != FZN_CHAIN_OK) {
			printf("  INVARIANT: the generator could not encode a hop\n");
			return 1;
		}

		/* Signed correctly exactly when the grantor's identity is in
		 * the good set, which is what the model consults. */
		if (signature_is_good(good, grantor))
			mac(hop_bytes[i] + FZN_HOP_OFF_SIGNATURE, grantor[0], hop_bytes[i],
			    FZN_HOP_BODY_LEN);
		else
			memset(hop_bytes[i] + FZN_HOP_OFF_SIGNATURE, 0x5a, FZN_SIG_LEN);

		if (fzn_hop_open(hop_bytes[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK) {
			printf("  INVARIANT: a canonically encoded hop would not open\n");
			return 1;
		}
		pos += 4;
	}

	for (size_t r = 0; r < nrevs; r++) {
		/* Two bits per entry, choosing which of its three fields is a
		 * NEAR MISS of the value that would match. That is what makes
		 * `hop_is_revoked`'s three comparison LENGTHS testable: an
		 * entry differing from a real match in one byte at the far end
		 * must not bite, and a comparison reading a prefix says it
		 * does. Every value here used to be one byte repeated, so all
		 * three lengths could be cut to 1 unnoticed. */
		uint8_t near = (pos + r < len) ? (uint8_t)(data[pos + r] & 0x03u)
		                               : (uint8_t)(r & 0x03u);
		/* Two more bits of the same byte, choosing WHO the entry says
		 * withdrew it -- see the issuer block below. */
		uint8_t who = (pos + r < len) ? (uint8_t)((data[pos + r] >> 2) & 0x03u)
		                              : (uint8_t)((r >> 2) & 0x03u);

		memset(&revs[r], 0, sizeof(revs[r]));

		if (near == 1) {
			copy_near(revs[r].capability.b, cap.b, FZN_CAP_ID_LEN);
			cov->near_miss++;
		} else
			memcpy(revs[r].capability.b, cap.b, FZN_CAP_ID_LEN);

		if (near == 2) {
			expand_near(revs[r].grantee, FZN_PUBKEY_LEN,
			            (uint8_t)(0x10u + (r % MAX_HOPS)));
			cov->near_miss++;
		} else
			expand(revs[r].grantee, FZN_PUBKEY_LEN,
			       (uint8_t)(0x10u + (r % MAX_HOPS)));

		/* Usually the pinned root, sometimes a root this chain has
		 * nothing to do with, and sometimes the root with one byte
		 * changed at the far end -- and the "sometimes not" is what
		 * makes the issuer comparison testable, on the same reasoning
		 * the grantor of hop 0 above carries. Always naming the root
		 * would put a term in the model that no input can decide.
		 *
		 * AND SOMETIMES AN ANCESTOR'S KEY, which is the case the whole
		 * of grantor-revokes-descendant lives in and which this
		 * generator could not produce until 2026-08-28. Grantees here
		 * are `0x10 + i`, so a linked hop's grantor is `0x10 + (i-1)`;
		 * naming one of those is naming a key that IS in the chain.
		 * Without it the widened rule's whole branch was a term no
		 * input could decide, and deleting it would have changed no
		 * outcome in any number of cases -- which is precisely how the
		 * root pin escaped this file once already.
		 *
		 * The near miss beside it is what decides that comparison's
		 * LENGTH: an entry naming an ancestor's key in every byte but
		 * the last must not bite. */
		if ((data[7] >> (r % 8u)) & 1u)
			expand(revs[r].issuer, FZN_PUBKEY_LEN, (uint8_t)(0xe0u + r));
		else if (near == 3) {
			copy_near(revs[r].issuer, root, FZN_PUBKEY_LEN);
			cov->near_miss++;
		} else if (who == 1)
			expand(revs[r].issuer, FZN_PUBKEY_LEN,
			       (uint8_t)(0x10u + (r % MAX_HOPS)));
		else if (who == 2) {
			expand_near(revs[r].issuer, FZN_PUBKEY_LEN,
			            (uint8_t)(0x10u + (r % MAX_HOPS)));
			cov->near_miss++;
		} else
			memcpy(revs[r].issuer, root, FZN_PUBKEY_LEN);
	}

	/* DID THE WIDENED RULE ACTUALLY DECIDE ANYTHING? Counted from the
	 * generated inputs rather than from the verdict, because the verdict
	 * cannot say WHY a chain was refused -- an expired hop and an
	 * ancestor's revocation are the same `err != FZN_CHAIN_OK` from out
	 * here. An entry that is not the root's, whose issuer IS a grantor of
	 * this chain, and which names a hop at or after that grantor's, is one
	 * the old root-only rule would have ignored and this one honours.
	 *
	 * It is floored below, for the reason `near_miss` is: a generator that
	 * stopped producing them would report the same accept and refuse
	 * counts, and the branch could be deleted in silence. */
	if (n <= MAX_HOPS) {
		for (size_t r = 0; r < nrevs; r++) {
			if (memcmp(revs[r].issuer, root, FZN_PUBKEY_LEN) == 0)
				continue;
			for (size_t j = 0; j < n; j++) {
				if (memcmp(revs[r].issuer, fzn_hop_grantor(hops[j]),
				           FZN_PUBKEY_LEN) != 0)
					continue;
				for (size_t i = j; i < n; i++) {
					if (memcmp(revs[r].capability.b,
					           fzn_hop_capability(hops[i]),
					           FZN_CAP_ID_LEN) == 0 &&
					    memcmp(revs[r].grantee, fzn_hop_grantee(hops[i]),
					           FZN_PUBKEY_LEN) == 0)
						cov->ancestor_bite++;
				}
				break;
			}
		}
	}

	memset(&out, 0xab, sizeof(out));
	before = out;

	rev_store.used = nrevs;
	err = fzn_chain_verify(hops, n, root, &cap, now, &sign, nrevs ? &rev_store : NULL, NULL,
	                       &out);

	if (err == FZN_CHAIN_OK) {
		cov->verified_ok++;

		if (n == 0 || n > MAX_HOPS) {
			printf("  INVARIANT: accepted a chain of %zu hops\n", n);
			return 1;
		}
		if (!ought_to_verify(hops, n, root, &cap, now, nrevs ? revs : NULL, nrevs,
		                     good)) {
			printf("  INVARIANT: accepted a chain the rules refuse\n");
			return 1;
		}
		if (memcmp(out.grantee, fzn_hop_grantee(hops[n - 1]), FZN_PUBKEY_LEN) != 0) {
			printf("  INVARIANT: reported the wrong grantee\n");
			return 1;
		}
		if (out.hop_count != n) {
			printf("  INVARIANT: hop_count %zu, wanted %zu\n", out.hop_count, n);
			return 1;
		}
		if (out.expires_at != ought_expiry(hops, n)) {
			printf("  INVARIANT: expiry %llu, wanted %llu\n",
			       (unsigned long long)out.expires_at,
			       (unsigned long long)ought_expiry(hops, n));
			return 1;
		}
	} else {
		cov->refused++;

		/* chain.h claims a refused chain leaves *out untouched. */
		if (memcmp(&before, &out, sizeof(before)) != 0) {
			printf("  INVARIANT: a refused chain wrote into *out\n");
			return 1;
		}
		/* And that a chain the rules accept is not refused -- the
		 * other direction, which catches an over-eager refusal that
		 * would look like safety. */
		if (n <= MAX_HOPS &&
		    ought_to_verify(hops, n, root, &cap, now, nrevs ? revs : NULL, nrevs, good)) {
			printf("  INVARIANT: refused a chain the rules accept (err %d)\n",
			       (int)err);
			return 1;
		}
	}

	if ((size_t)stub.calls > n) {
		printf("  INVARIANT: %d signature checks for %zu hops\n", stub.calls, n);
		return 1;
	}

	/* THE CONTAINER MUST NOT CHANGE A VERDICT. A framing that loses or
	 * reorders a byte turns every chain into a bad signature, and one that
	 * quietly tolerates a length mismatch is how a stranger appends
	 * padding a receiver has to store. */
	if (n <= MAX_HOPS) {
		uint8_t packed[FZN_CHAIN_MAX_LEN];
		fzn_chain_hop_t reopened[FZN_CHAIN_MAX_HOPS];
		fzn_chain_t again;
		size_t packed_len = 0, reopened_n = 0;

		if (fzn_chain_pack(hops, n, packed, sizeof(packed), &packed_len) !=
		    FZN_CHAIN_OK) {
			printf("  INVARIANT: could not pack a chain of %zu hops\n", n);
			return 1;
		}
		if (fzn_chain_open(packed, packed_len, reopened, &reopened_n) != FZN_CHAIN_OK ||
		    reopened_n != n) {
			printf("  INVARIANT: a packed chain did not open as itself\n");
			return 1;
		}
		memset(&again, 0xab, sizeof(again));
		stub.calls = 0;
		if (fzn_chain_verify(reopened, reopened_n, root, &cap, now, &sign,
		                     nrevs ? &rev_store : NULL, NULL, &again) != err) {
			printf("  INVARIANT: the container changed the verdict\n");
			return 1;
		}
	}

	/* THE PARSER, over a valid hop with one byte rewritten. Random 179-byte
	 * strings are never our shape, so a harness that only fed those would
	 * report a parser that refuses everything as correct. Mutating one byte
	 * of something valid is what produces both answers. */
	{
		uint8_t probe[FZN_HOP_LEN];
		fzn_chain_hop_t view;
		size_t off = (size_t)data[7] % FZN_HOP_LEN;
		size_t probe_len = ((data[7] & 0x80u) != 0) ? FZN_HOP_LEN
		                                            : FZN_HOP_LEN - (data[6] & 0x03u);
		int accepted;

		memcpy(probe, hop_bytes[0], FZN_HOP_LEN);
		probe[off] = (uint8_t)(probe[off] ^ (data[3] | 1u));
		accepted = fzn_hop_open(probe, probe_len, &view) == FZN_CHAIN_OK;
		if (accepted != shape_is_ours(probe, probe_len)) {
			printf("  INVARIANT: the parser and the layout disagree at offset %zu\n",
			       off);
			return 1;
		}
		if (accepted) {
			cov->shape_ok++;
			if (view.base != probe) {
				printf("  INVARIANT: an opened view does not address its "
				       "own bytes\n");
				return 1;
			}
		} else {
			cov->shape_refused++;
		}
	}

	/* Delegation, on a chain that verified. The signer has to be the
	 * chain's current grantee, or a keyed verifier refuses the hop it
	 * produces -- which is the seam telling the truth. */
	if (err == FZN_CHAIN_OK && n < MAX_HOPS) {
		uint8_t fresh[FZN_HOP_LEN];
		fzn_chain_hop_t fresh_view;
		uint8_t grantee[FZN_PUBKEY_LEN];

		expand(grantee, FZN_PUBKEY_LEN, 0xf0u);
		stub.identity = fzn_hop_grantee(hops[n - 1])[0];
		if (fzn_chain_delegate(hops, n, root, &cap, now, grantee, 0, 0, &sign,
		                       nrevs ? &rev_store : NULL, fresh) == FZN_CHAIN_OK) {
			cov->delegated_ok++;

			if (!fzn_hop_delegable(hops[n - 1])) {
				printf("  INVARIANT: delegated from a chain that forbids it\n");
				return 1;
			}
			if (fzn_hop_open(fresh, FZN_HOP_LEN, &fresh_view) != FZN_CHAIN_OK) {
				printf("  INVARIANT: a delegated hop does not open\n");
				return 1;
			}
			if (out.expires_at != FZN_NO_EXPIRY &&
			    (fzn_hop_expires_at(fresh_view) == FZN_NO_EXPIRY ||
			     fzn_hop_expires_at(fresh_view) > out.expires_at)) {
				printf("  INVARIANT: delegation widened the expiry\n");
				return 1;
			}
		}
	}

	return 0;
}

#ifdef FZN_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct coverage cov = { 0, 0, 0, 0, 0, 0, 0 };

	(void)fuzz_one(data, size, &cov);
	return 0;
}
#else

static uint32_t next(uint32_t *state)
{
	*state = (*state * 1103515245u) + 12345u;
	return (*state >> 16) & 0xffffu;
}


/* THE FLOOR A COUNTER MUST CLEAR, AND IT IS NEVER ZERO.
 *
 * These floors were written as `floor_of(cases, 200u)` directly. Integer division
 * makes that ZERO for any run under 200 cases, and `unsigned < 0` is never
 * true -- so every coverage floor in this file switched itself off silently,
 * exactly when somebody lowered CASES. Which is precisely what one does when
 * running under a sanitizer, the case the Makefile advertises.
 *
 * Measured before this: `make fuzz CASES=199` exited 0 with chain_fuzz
 * reporting "0 delegated", the counter whose own comment says a run without
 * it "proves less than it says". At CASES=1 it reported 0 accepted and 0
 * delegated and still passed.
 *
 * One is the weakest honest floor: a harness that reached the interesting
 * path zero times out of one case has still reached it zero times. */
static unsigned long floor_of(unsigned long cases, unsigned long per)
{
	unsigned long n = cases / per;

	return n != 0ul ? n : 1ul;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES;
	struct coverage cov = { 0, 0, 0, 0, 0, 0, 0 };
	uint8_t buf[128];

	if (argc > 1) {
		cases = strtoul(argv[1], NULL, 10);
		if (cases == 0)
			cases = FUZZ_DEFAULT_CASES;
	}

	if (cases < FUZZ_MIN_CASES) {
		printf("chain_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will "
		       "not report success -- every coverage floor below that is "
		       "cleared by a single lucky hit. Re-run with %u or more.\n",
		       cases, (unsigned)FUZZ_MIN_CASES, (unsigned)FUZZ_MIN_CASES);
		return 1;
	}

	for (unsigned long c = 0; c < cases; c++) {
		uint32_t state = (uint32_t)c + 1u;
		size_t len = (size_t)(next(&state) % (sizeof(buf) + 1u));

		for (size_t i = 0; i < len; i++)
			buf[i] = (uint8_t)next(&state);

		if (fuzz_one(buf, len, &cov)) {
			printf("chain_fuzz: FAILED on case %lu (seed %lu)\n", c, c + 1u);
			return 1;
		}
	}

	/* Both directions must occur, or the run proves only one of them.
	 * A harness that never accepted a chain would report success against
	 * a verify that refused everything; one that never refused would
	 * report success against a verify that accepted everything. The two
	 * parser counters are the same argument one layer down: a parser that
	 * refused every byte string would satisfy a run that never saw it
	 * accept one.
	 *
	 * DELEGATION IS FLOORED LOWER, and the number is chosen from the
	 * observed rate rather than picked. A successful delegation needs a
	 * chain that verifies AND a last hop marked delegable, so it is the
	 * rarest thing here. A floor of cases/200 would fail on any drift,
	 * which is the way a floor stops meaning anything -- it gets raised
	 * until it is noise. cases/1000 still catches delegation
	 * disappearing, which is what it is for. */
	/* `near_miss` is a floor on the INPUT rather than on a path, and it is
	 * the only thing that keeps every length constant in chain.c decided
	 * by something. A generator that stopped producing near misses would
	 * report the same accept and refuse counts it does now, and every
	 * comparison here could be truncated again in silence. */
	if (cov.verified_ok < floor_of(cases, 200u) || cov.refused < floor_of(cases, 200u) ||
	    cov.delegated_ok < floor_of(cases, 1000u) ||
	    cov.shape_ok < floor_of(cases, 200u) || cov.shape_refused < floor_of(cases, 1000u) ||
	    cov.near_miss < floor_of(cases, 200u) ||
	    cov.ancestor_bite < floor_of(cases, 1000u)) {
		printf("chain_fuzz: REACHED TOO LITTLE -- %lu accepted, %lu refused, "
		       "%lu delegated, %lu shapes accepted, %lu shapes refused, "
		       "%lu near misses, %lu ancestor revocations in %lu cases. "
		       "All must happen or this run proves less than it says.\n",
		       cov.verified_ok, cov.refused, cov.delegated_ok, cov.shape_ok,
		       cov.shape_refused, cov.near_miss, cov.ancestor_bite, cases);
		return 1;
	}

	printf("chain_fuzz: %lu cases, %lu accepted, %lu refused, %lu delegated, "
	       "%lu shapes accepted, %lu shapes refused, %lu near misses, "
	       "%lu ancestor revocations, no invariant broken\n",
	       cases, cov.verified_ok, cov.refused, cov.delegated_ok, cov.shape_ok,
	       cov.shape_refused, cov.near_miss, cov.ancestor_bite);
	return 0;
}
#endif
