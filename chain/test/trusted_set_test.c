/*
 * trusted_set_test -- the trusted set of sec 1863, with real keys and signatures.
 *
 * Alone it runs what is written below. Given the model's list on its input,
 * `auth_set.py --cases | trusted_set_test -`, it builds each case's records and
 * compares its verdict with the model's (`make model`).
 */
#include "../trusted_set.h"

#include <time.h>
#include "../sign_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, ...)                                                                                     \
	do {                                                                                                 \
		checks++;                                                                                    \
		if (!(cond)) {                                                                               \
			failures++;                                                                          \
			fprintf(stderr, "  FAIL trusted_set_test.c:%d: ", __LINE__);                         \
			fprintf(stderr, __VA_ARGS__);                                                        \
			fprintf(stderr, "\n");                                                               \
		}                                                                                            \
	} while (0)

#define KEYS 5
#define ROOM 1400u
#define RECORDS 6u

typedef struct party {
	uint8_t pub[FZN_PUBKEY_LEN];
	fzn_sign_monocypher_t state;
	fzn_sign_ops_t sign;
} party_t;

static party_t who[KEYS];
static fzn_hash_ops_t hash;
static const uint8_t NOTHING[FZN_TRUSTED_SET_ID_LEN] = { 0 };

typedef struct made {
	uint8_t bytes[ROOM];
	size_t len;
	fzn_trusted_set_record_t r;
} made_t;

/* A RECORD after `after` (NULL: a founding), its members, signers and fallbacks as bits, and
 * whether it is a week old (sec 1939). */
static void make_as(made_t *m, const made_t *after, unsigned members, unsigned k, unsigned signers, unsigned round, int halt,
                    unsigned fallbacks, int aged)
{
	uint8_t list[KEYS][FZN_PUBKEY_LEN], fb[KEYS][FZN_PUBKEY_LEN];
	fzn_trusted_set_draft_t d;
	int i;

	memset(&d, 0, sizeof(d));
	d.founding = !after;
	d.halt = halt;
	memset(d.follows, 0x77, sizeof(d.follows));
	if (after)
		memcpy(d.follows, after->r.id, sizeof(d.follows));
	d.round = (uint8_t)round;
	d.k = (uint8_t)k;
	d.members = list;
	for (i = KEYS - 1; i >= 0; i--)
		if (members & (1u << i))
			memcpy(list[d.member_count++], who[i].pub, FZN_PUBKEY_LEN);
	d.fallbacks = fb;
	for (i = KEYS - 1; i >= 0; i--)
		if (fallbacks & members & (1u << i))
			memcpy(fb[d.fallback_count++], who[i].pub, FZN_PUBKEY_LEN);
	CHECK(fzn_trusted_set_write(&d, m->bytes, sizeof(m->bytes), &m->len) == FZN_TRUSTED_SET_OK, "a record could not be written");
	for (i = 0; i < KEYS; i++)
		if (signers & (1u << i))
			CHECK(fzn_trusted_set_sign(m->bytes, sizeof(m->bytes), &m->len, who[i].pub, &who[i].sign) == FZN_TRUSTED_SET_OK,
			      "a record could not be signed");
	CHECK(fzn_trusted_set_open(m->bytes, m->len, &who[0].sign, &hash, &m->r) == FZN_TRUSTED_SET_OK, "a record of its own making does not open");
	CHECK(m->r.fallback_count == 0u || m->bytes[0] == 2u, "a record with fallbacks is of the first version");
	m->r.aged = aged;
}

static void make_halt(made_t *m, const made_t *after, unsigned members, unsigned k, unsigned signers, unsigned round, int halt)
{
	make_as(m, after, members, k, signers, round, halt, 0u, 1);
}

static void make(made_t *m, const made_t *after, unsigned members, unsigned k, unsigned signers, unsigned round)
{
	make_halt(m, after, members, k, signers, round, 0);
}

/* JUDGED in the order made and in the other: which of them, -1 for none. */
static int judged(const made_t *m, size_t n, int *doubt)
{
	fzn_trusted_set_record_t r[RECORDS];
	const fzn_trusted_set_record_t *at;
	int one, other = 0;
	size_t i;

	for (i = 0; i < n; i++)
		r[i] = m[n - 1u - i].r;
	at = fzn_trusted_set_judge(r, n, m[0].r.id, &other);
	one = at ? (int)(n - 1u - (size_t)(at - r)) : -1;
	for (i = 0; i < n; i++)
		r[i] = m[i].r;
	at = fzn_trusted_set_judge(r, n, m[0].r.id, doubt);
	CHECK(one == (at ? (int)(at - r) : -1) && other == *doubt, "the order the records came in is in the verdict");
	return one;
}

/* ---- the model's cases ------------------------------------------------------ */

static size_t against_the_model(void)
{
	static made_t m[RECORDS];
	unsigned members, k, after, after_k, signers, round, halt, fb, after_fb, aged, settled;
	int parent, want, want_doubt, doubt, got;
	size_t n, cases = 0, apart = 0;
	char sep[2];

	while (scanf("%u %u %u |", &members, &k, &fb) == 3) {
		make_as(&m[0], NULL, members, k, members, 0, 0, fb, 1);
		for (n = 1; n < RECORDS
		            && scanf("%d %u %u %u %u %u %u %u %u", &parent, &after, &after_k, &signers, &round, &halt, &after_fb, &aged,
		                     &settled) == 9;
		     n++) {
			make_as(&m[n], &m[parent + 1], after, after_k, signers, round, halt != 0u, after_fb, aged != 0u);
			m[n].r.settled = settled != 0u;
		}
		if (scanf(" %1[>] %d %d", sep, &want, &want_doubt) != 3)
			break;
		got = judged(m, n, &doubt) - 1;
		if ((got != want || doubt != want_doubt) && apart++ < 5u)
			fprintf(stderr, "  case %zu: %d in doubt %d, the model %d %d\n", cases + 1u, got, doubt, want, want_doubt);
		cases++;
	}
	CHECK(apart == 0u, "%zu case(s) judged otherwise than the model has them", apart);
	CHECK(cases == 3000u && feof(stdin), "%zu cases read of 3000", cases);
	return cases;
}

/* ---- what is written by hand -------------------------------------------------- */

/* A STOLEN DEVICE, the first one, of three at k 1: it brings in a device of the
 * thief's and puts the others out. The two answer from before it. */
static void test_a_first_machine_stolen(void)
{
	static made_t m[4];
	int doubt = 0;

	make(&m[0], NULL, 7u, 1u, 1u, 0);
	make(&m[1], &m[0], 9u, 1u, 1u, 0);
	make(&m[2], &m[1], 9u, 2u, 9u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "what one device does at k 1 is not done");
	make(&m[3], &m[0], 6u, 1u, 2u, 0);
	CHECK(judged(m, 4u, &doubt) == 0 && doubt, "one against one is no fight");
	CHECK(fzn_trusted_set_sign(m[3].bytes, ROOM, &m[3].len, who[2].pub, &who[2].sign) == FZN_TRUSTED_SET_OK
	              && fzn_trusted_set_open(m[3].bytes, m[3].len, &who[0].sign, &hash, &m[3].r) == FZN_TRUSTED_SET_OK
	              && judged(m, 4u, &doubt) == 3 && !doubt && !fzn_trusted_set_member(&m[3].r, who[0].pub)
	              && !fzn_trusted_set_member(&m[3].r, who[3].pub),
	      "two against one leave the first machine in, or what it brought");
}

/* A HALT, sec 1931, of three at k 1, device 0 Eve's: pressed by Alice's device 1, nothing one
 * device does goes but taking it back by who pressed it; two of Alice's lift it; a fork from
 * before it does not walk round it, and two halted lines are silence. Bits: 1 is device 0. */
static void test_a_halt(void)
{
	static made_t m[5];
	const fzn_trusted_set_record_t *at;
	fzn_trusted_set_record_t r[5];
	int doubt = 0;
	size_t i;

	make(&m[0], NULL, 7u, 1u, 7u, 0);
	make_halt(&m[1], &m[0], 7u, 1u, 2u, 0, 1);
	CHECK(judged(m, 2u, &doubt) == 0 && doubt, "a halt is not silence");
	for (i = 0; i < 2u; i++)
		r[i] = m[i].r;
	CHECK((at = fzn_trusted_set_halted(r, 2u, &r[0])) == &r[1], "the halt is not told from a fight");
	make(&m[2], &m[0], 1u, 1u, 1u, 0);
	CHECK(judged(m, 3u, &doubt) == 0 && doubt, "Eve alone took the others out through a halt");
	make(&m[2], &m[0], 7u, 1u, 1u, 0);
	CHECK(judged(m, 3u, &doubt) == 0 && doubt, "Eve took Alice's halt back");
	make(&m[2], &m[0], 7u, 1u, 2u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "who pressed it cannot take it back");
	make(&m[2], &m[0], 6u, 1u, 2u, 0);
	CHECK(judged(m, 3u, &doubt) == 0 && doubt, "one of Alice's alone lifted it");
	make(&m[2], &m[0], 6u, 1u, 6u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "two of Alice's cannot lift it");
	/* FORKED FROM BEFORE IT: Alice let a fourth in and halted that. */
	make(&m[1], &m[0], 15u, 1u, 2u, 0);
	make_halt(&m[2], &m[1], 15u, 1u, 2u, 0, 1);
	make(&m[3], &m[0], 1u, 1u, 1u, 1);
	CHECK(judged(m, 4u, &doubt) == 1 && doubt, "a fork of Eve's from before the halt walked round it");
	make_halt(&m[4], &m[3], 1u, 1u, 1u, 1, 1);
	CHECK(judged(m, 5u, &doubt) == 0 && doubt, "two lines, each halted, are not silence");
	make(&m[3], &m[0], 6u, 1u, 6u, 1);
	CHECK(judged(m, 4u, &doubt) == 3 && !doubt, "two of Alice's cannot fork from before it");
}

/* AN OLD LAPTOP TAKEN OUT, which had let a device in with nobody hearing of it: that is
 * no fight, whichever is heard first, and the laptop is out. */
static void test_an_ordinary_day(void)
{
	static made_t m[4];
	int doubt = 0;

	make(&m[0], NULL, 3u, 1u, 1u, 0);
	/* Its round the later, so that only being taken out can settle it. */
	make(&m[1], &m[0], 7u, 1u, 2u, 1u);
	make(&m[2], &m[0], 1u, 1u, 1u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "taking out a device that had done something is a fight, or is undone by it");
	make(&m[3], &m[0], 2u, 1u, 2u, 0);
	CHECK(judged(m, 4u, &doubt) == 0 && doubt, "two that put each other out are no fight");
}

/* LET STAND, by the host's word: no more signatures on another go back on it. */
/* WHOEVER HAS A KEY SIGNS A THOUSAND, sec 2220, each at odds with the next, and a host judges
 * after each that comes. Two hundred took a quarter of a second to judge, four hundred two and a
 * half, eight hundred over a minute and a half. The bound here is far above what it takes, and
 * far below that. THE ANSWER is that of the two in charge who take the thief out. */
static void test_a_thousand_of_one_signer(void)
{
	enum { MANY = 1500 };
	static fzn_trusted_set_record_t r[MANY + 3];
	static uint8_t ids[MANY][FZN_TRUSTED_SET_ID_LEN], kept[MANY][3u * FZN_PUBKEY_LEN];
	static made_t m[3];
	const fzn_trusted_set_record_t *at = NULL, *out = NULL;
	clock_t began;
	int doubt = 0, how;
	size_t i;

	make(&m[0], NULL, 7u, 1u, 7u, 0);
	make(&m[1], &m[0], 15u, 1u, 1u, 0);
	make(&m[2], &m[0], 6u, 1u, 6u, 0);
	for (how = 0; how < 3; how++) {
		for (i = 0; i < MANY; i++) {
			r[i] = m[1].r;
			memcpy(ids[i], m[1].r.id, sizeof(ids[i]));
			ids[i][0] = (uint8_t)i;
			ids[i][1] = (uint8_t)(i >> 8);
			memcpy(r[i].id, ids[i], sizeof(r[i].id));
			/* WHOM EACH KEEPS: itself, and one or none of the others. */
			memcpy(kept[i], who[0].pub, FZN_PUBKEY_LEN);
			memcpy(kept[i] + FZN_PUBKEY_LEN, who[1u + i % 4u].pub, FZN_PUBKEY_LEN);
			r[i].members = kept[i];
			r[i].member_count = 2u;
			/* HALTS among them, and a line of them, one on another. */
			r[i].halt = how == 1 && i % 2u;
			if (r[i].halt) {
				r[i].members = m[0].r.members;
				r[i].member_count = m[0].r.member_count;
			}
			if (how == 2 && i && i < MANY / 2u) {
				r[i].follows = ids[i - 1u];
				r[i].after = i;
			}
			/* AND ON EACH OF THE LINE a halt, which freezes the way to it. */
			if (how == 2 && i >= MANY / 2u) {
				r[i].halt = 1;
				r[i].follows = ids[i - MANY / 2u];
				r[i].after = i - MANY / 2u + 1u;
				r[i].members = kept[i - MANY / 2u];
			}
		}
		r[MANY] = m[0].r;
		r[MANY + 1] = m[2].r;
		began = clock();
		at = fzn_trusted_set_judge(r, MANY + 2u, m[0].r.id, &doubt);
		CHECK(at == &r[MANY + 1] && !doubt, "of %d by a thief and one by two in charge, %ld is in force%s", MANY, at ? (long)(at - r) : -1L,
		      doubt ? ", in doubt" : "");
		(void)fzn_trusted_set_suspended(r, MANY + 2u, &r[MANY], who[1].pub, &out);
		CHECK((double)(clock() - began) / CLOCKS_PER_SEC < 5.0, "%d records of one signer took %.1f s to judge", MANY,
		      (double)(clock() - began) / CLOCKS_PER_SEC);
	}
}

static void test_what_is_settled_stays(void)
{
	static made_t m[3];
	int doubt = 0;

	make(&m[0], NULL, 7u, 2u, 7u, 0);
	make(&m[1], &m[0], 14u, 2u, 6u, 0);
	make(&m[2], &m[0], 16u, 1u, 7u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "the control: old keys do not write another history");
	m[1].r.settled = 1;
	CHECK(judged(m, 3u, &doubt) == 1 && !doubt, "what was settled is gone back on");
}

/* SIGNED APART, each by its own device, and put together. */
static void test_signatures_gathered(void)
{
	static made_t m[2], other;
	int doubt = 0;

	make(&m[0], NULL, 7u, 2u, 3u, 0);
	make(&m[1], &m[0], 15u, 2u, 2u, 0);
	make(&other, &m[0], 15u, 2u, 4u, 0);
	CHECK(judged(m, 2u, &doubt) == 0 && !doubt, "one signature does what wants two");
	CHECK(memcmp(m[1].r.id, other.r.id, sizeof(other.r.id)) == 0, "who signed is in the id");
	CHECK(fzn_trusted_set_gather(m[1].bytes, ROOM, &m[1].len, other.bytes, other.len) == FZN_TRUSTED_SET_OK
	              && fzn_trusted_set_open(m[1].bytes, m[1].len, &who[0].sign, &hash, &m[1].r) == FZN_TRUSTED_SET_OK
	              && m[1].r.signature_count == 2u && judged(m, 2u, &doubt) == 1,
	      "two signatures gathered do not count as two");
	CHECK(fzn_trusted_set_gather(m[1].bytes, ROOM, &m[1].len, other.bytes, other.len) == FZN_TRUSTED_SET_OK
	              && m[1].r.signature_count == 2u && m[1].len == fzn_trusted_set_len(4u, 0u, 2u),
	      "a signature gathered twice is there twice");
	CHECK(fzn_trusted_set_gather(m[1].bytes, ROOM, &m[1].len, m[0].bytes, m[0].len) == FZN_TRUSTED_SET_ERR_MALFORMED,
	      "signatures of another record are taken");
}

/* A SIGNATURE OF NO MEMBER counts for nothing, and a founding needs its own k. */
static void test_strangers_count_for_nothing(void)
{
	static made_t m[2];
	int doubt = 0;

	make(&m[0], NULL, 3u, 1u, 1u, 0);
	make(&m[1], &m[0], 16u, 1u, 16u, 0);
	CHECK(judged(m, 2u, &doubt) == 0 && !doubt, "a stranger's signature changes the set");
	make(&m[0], NULL, 3u, 2u, 17u, 0);
	CHECK(judged(m, 1u, &doubt) == -1, "a founding short of its own k founds a set");
}

/* LOWERED WITH THE DEVICE THAT GOES, by as many as it took before and no fewer. */
static void test_k_goes_down_by_its_own_k(void)
{
	static made_t m[3];
	unsigned k, n;
	int doubt = 0;

	for (n = 1; n <= 255u; n++)
		for (k = 1; k <= n; k++) {
			const unsigned to = fzn_trusted_set_k_offered((uint8_t)k, n);

			CHECK(to >= 1u && to <= k && (n == 1u || to <= n - 1u), "of %u, k %u is offered as %u", n, k, to);
			CHECK(to == k || k == n, "of %u, k %u is lowered with a device to spare", n, k);
		}
	CHECK(fzn_trusted_set_k_offered(2u, 0u) == 0u, "a set of nobody is offered a k");
	make(&m[0], NULL, 7u, 2u, 3u, 0);
	make(&m[1], &m[0], 3u, fzn_trusted_set_k_offered(2u, 2u), 1u, 0);
	CHECK(m[1].r.k == 1u && judged(m, 2u, &doubt) == 0 && !doubt, "one device lowers the k that wants two");
	CHECK(fzn_trusted_set_sign(m[1].bytes, ROOM, &m[1].len, who[1].pub, &who[1].sign) == FZN_TRUSTED_SET_OK
	              && fzn_trusted_set_open(m[1].bytes, m[1].len, &who[0].sign, &hash, &m[1].r) == FZN_TRUSTED_SET_OK,
	      "the fixture does not sign");
	make(&m[2], &m[1], 1u, 1u, 1u, 0);
	CHECK(judged(m, 3u, &doubt) == 2 && !doubt, "lowered by two, k still wants two");
}

static void test_refusals(void)
{
	static made_t m;
	static uint8_t bytes[ROOM];
	uint8_t list[2][FZN_PUBKEY_LEN];
	fzn_trusted_gone_t gone[2];
	fzn_trusted_set_draft_t d;
	fzn_trusted_set_record_t r;
	size_t len = 0, i, opened = 0;

	make(&m, NULL, 7u, 2u, 3u, 0);
	for (i = 0; i < m.len; i++) {
		m.bytes[i] ^= 1u;
		opened += (size_t)(fzn_trusted_set_open(m.bytes, m.len, &who[0].sign, &hash, &r) == FZN_TRUSTED_SET_OK);
		m.bytes[i] ^= 1u;
	}
	CHECK(opened == 0u, "a record with a bit changed opens, at %zu place(s)", opened);
	for (i = 0; i < m.len; i++) {
		/* EXACTLY THE BYTES, so that a read past them is seen by the sanitizer. */
		memcpy(bytes + sizeof(bytes) - i, m.bytes, i);
		opened += (size_t)(fzn_trusted_set_open(bytes + sizeof(bytes) - i, i, &who[0].sign, &hash, &r) == FZN_TRUSTED_SET_OK);
	}
	CHECK(opened == 0u, "a record cut short opens");
	memcpy(bytes, m.bytes, m.len);
	CHECK(fzn_trusted_set_open(bytes, m.len + 1u, &who[0].sign, &hash, &r) == FZN_TRUSTED_SET_ERR_SHAPE, "a record with a byte behind it opens");
	CHECK(fzn_trusted_set_sign(m.bytes, m.len + FZN_TRUSTED_SIGNATURE_LEN - 1u, &m.len, who[2].pub, &who[2].sign) == FZN_TRUSTED_SET_ERR_ROOM,
	      "a signature was put where it does not fit");

	memset(&d, 0, sizeof(d));
	memcpy(list[0], who[0].pub, FZN_PUBKEY_LEN);
	memcpy(list[1], who[0].pub, FZN_PUBKEY_LEN);
	d.members = list;
	d.member_count = 2u;
	d.k = 1u;
	CHECK(fzn_trusted_set_write(&d, bytes, sizeof(bytes), &len) == FZN_TRUSTED_SET_ERR_MALFORMED, "one key is two members");
	memcpy(list[1], who[1].pub, FZN_PUBKEY_LEN);
	d.k = 3u;
	CHECK(fzn_trusted_set_write(&d, bytes, sizeof(bytes), &len) == FZN_TRUSTED_SET_ERR_MALFORMED, "two members are to sign thrice");
	d.k = 2u;
	for (i = 0; i < 2u; i++) {
		memcpy(gone[i].key, who[3 - i].pub, FZN_PUBKEY_LEN);
		memset(gone[i].cut, 0x55, sizeof(gone[i].cut));
	}
	d.gone = gone;
	d.gone_count = 2u;
	CHECK(fzn_trusted_set_write(&d, bytes, fzn_trusted_set_len(2u, 2u, 0u) - 1u, &len) == FZN_TRUSTED_SET_ERR_ROOM, "a record was written past its room");
	CHECK(fzn_trusted_set_write(&d, bytes, sizeof(bytes), &len) == FZN_TRUSTED_SET_OK && len == fzn_trusted_set_len(2u, 2u, 0u)
	              && fzn_trusted_set_open(bytes, len, &who[0].sign, &hash, &r) == FZN_TRUSTED_SET_OK && !r.founding && r.gone_count == 2u
	              && memcmp(r.gone, gone, sizeof(gone)) == 0 && memcmp(r.gone + FZN_PUBKEY_LEN, NOTHING, sizeof(NOTHING)) != 0,
	      "who went, and where their acts end, is not read as written");
	/* ITS k PAST ITS MEMBERS, which the layout cannot say: nobody could change it. */
	bytes[35] = 3u;
	CHECK(fzn_trusted_set_open(bytes, len, &who[0].sign, &hash, &r) == FZN_TRUSTED_SET_ERR_SHAPE, "a set of two that three are to change opens");
}

int main(int argc, char **argv)
{
	size_t cases = 0;
	int i;

	fzn_hash_monocypher_init(&hash);
	for (i = 0; i < KEYS; i++) {
		uint8_t seed[FZN_SIGN_SEED_LEN];
		fzn_sign_seat_t seat;

		memset(seed, 0x30 + i, sizeof(seed));
		fzn_sign_monocypher_init(&who[i].sign, &who[i].state);
		fzn_sign_monocypher_seat_init(&seat, &who[i].state);
		CHECK(seat.install(seat.ctx, seed, who[i].pub), "a key could not be made");
	}
	test_a_first_machine_stolen();
	test_an_ordinary_day();
	test_a_halt();
	test_what_is_settled_stays();
	test_a_thousand_of_one_signer();
	test_signatures_gathered();
	test_strangers_count_for_nothing();
	test_k_goes_down_by_its_own_k();
	test_refusals();
	if (argc == 2 && strcmp(argv[1], "-") == 0)
		cases = against_the_model();
	printf("trusted_set_test: %d checks, %d failure(s)", checks, failures);
	if (cases)
		printf("; %zu cases, each as the model has it", cases);
	printf("\n");
	return failures != 0;
}
