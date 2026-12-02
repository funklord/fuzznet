/*
 * json_fuzz -- JSON from outside, framed by situ's generated `fzn_json` and
 * walked by wire/json_walk.c (sec 1469), under mutation. AcoustID answers
 * arrive from a web service, gpsd's TPV from a socket and Keep notes from
 * a file somebody downloaded, and until sec 1613 the walk was tested only on
 * the documents those readers expect and on one nested past the depth
 * bound (sec 1480): no document was cut, mangled or spliced.
 *
 * Each case takes one of the seeds below, mangles it, copies it into a
 * buffer of exactly its length (so `sancheck` turns a read past it into a
 * failure), and walks whatever frames: every member, element, string and
 * number, as deep as the document goes. Asserted for every input:
 *
 *   - every key, string and number handed out lies inside the framed
 *     value, which lies inside the bytes given;
 *   - bytes past the value are not read (json_walk.h): the same bytes cut
 *     to the framed length frame again, to the same length, and a value
 *     with garbage after it frames as without -- but for a number at the
 *     top, framed by the byte after it;
 *   - each seed cut at every length is refused or framed, never more.
 *
 * Seeded, so a failure is reproduced by its case number.
 */
#include "../json_walk.h"
#include "../generated/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 1000u
#define DOC_MAX 2048u

static const char *const seeds[] = {
	/* AcoustID's answer, as media/fingerprint.c reads it. */
	"{\"status\": \"ok\", \"results\": [{\"id\": \"9ff43b6a-4f16-427c-93c2-92307ca505e0\", "
	"\"score\": 0.947, \"recordings\": [{\"id\": \"cd2e7c47-16f5-46c6-a37c-a1eb7bf599ff\", "
	"\"title\": \"Song \\u00e5 \\\"quoted\\\"\", \"duration\": 213, \"artists\": [{\"id\": "
	"\"a1\", \"name\": \"Band\"}], \"releasegroups\": [{\"title\": \"Album\", \"type\": "
	"\"Album\"}]}]}]}",
	"{\"status\":\"ok\",\"results\":[]}",
	"{\"status\": \"error\", \"error\": {\"code\": 4, \"message\": \"invalid API key\"}}",
	/* gpsd's TPV, as location/tpv.c reads it. */
	"{\"class\":\"TPV\",\"device\":\"/dev/ttyACM0\",\"mode\":3,\"time\":\"2026-12-02T16:00:00.000Z\","
	"\"lat\":59.329323,\"lon\":18.068581,\"altHAE\":31.2,\"epx\":3.1,\"epy\":4.2,\"speed\":0.0,"
	"\"track\":-1.5e2,\"climb\":1E-3}",
	"{\"class\":\"VERSION\",\"release\":\"3.25\",\"rev\":\"3.25\",\"proto_major\":3}\r\n",
	/* A Keep note, as notes/import.c reads it. */
	"{\n\t\"color\": \"DEFAULT\",\n\t\"isTrashed\": false,\n\t\"isPinned\": true,\n\t\"isArchived\": "
	"false,\n\t\"textContent\": \"line one\\nline two \\t\\\\ \\/\",\n\t\"title\": \"Shopping\",\n\t"
	"\"userEditedTimestampUsec\": 1700000000000000,\n\t\"labels\": [{\"name\": \"home\"}],\n\t"
	"\"listContent\": [{\"text\": \"milk\", \"isChecked\": true}, {\"text\": \"eggs\", "
	"\"isChecked\": false}],\n\t\"attachments\": null\n}",
	/* Shapes none of those three carries. */
	"[[[], {}, [[\"a\"]], {\"\": {\"\": [1, -0, 0.5, 2e10, true, false, null]}}], \"\\ud83d\\ude00\"]",
	"  [ 1 , [ 2 , [ 3 , [ 4 , [ 5 , [ 6 , [ 7 , [ 8 ] ] ] ] ] ] ] ]  ",
	"\"just a string\"",
	/* A number frames only before `,`, `]` or `}` (media/json.situ), so a
	 * bare one at the top is refused by design and no reader here takes one. */
	"[-12.5e-3]",
	"true",
	"null",
};
#define SEED_COUNT (sizeof(seeds) / sizeof(seeds[0]))

/* Bytes a mutation splices in, weighted toward the structural ones. */
static const char splice[] = "{}[]\":,\\ \t\r\n0123456789-+.eEtrufalsn";

struct coverage {
	unsigned long framed;
	unsigned long refused;
	unsigned long members;
	unsigned long elements;
	unsigned long strings;
	unsigned long numbers;
	unsigned long deep; /* values five or more levels in */
};

struct walk {
	const uint8_t *lo, *hi; /* the framed value's bytes */
	struct coverage *cov;
	unsigned depth;
	int bad;
	unsigned long the_case;
};

static uint32_t next_rand(uint32_t *seed)
{
	*seed = (*seed * 1103515245u) + 12345u;
	return (*seed >> 16) & 0x7fffu;
}

static int inside(const struct walk *w, const void *p, size_t len)
{
	const uint8_t *b = p;

	return b && b >= w->lo && b <= w->hi && len <= (size_t)(w->hi - b);
}

static void fail(struct walk *w, const char *what)
{
	if (!w->bad)
		printf("json_fuzz: case %lu: %s\n", w->the_case, what);
	w->bad = 1;
}

static void walk_value(struct walk *w, const situ_view_t *v);

static int each_member(const char *key, size_t key_len, const struct situ_view *held, void *ctx)
{
	struct walk *w = ctx;

	w->cov->members++;
	if (!inside(w, key, key_len))
		fail(w, "a member's key lies outside the framed value");
	walk_value(w, held);
	return !w->bad;
}

static int each_element(const struct situ_view *held, void *ctx)
{
	struct walk *w = ctx;

	w->cov->elements++;
	walk_value(w, held);
	return !w->bad;
}

static void walk_value(struct walk *w, const situ_view_t *v)
{
	const char *chars;
	size_t len;

	/* Sixteen levels is situ's bound (sec 1480); past it framing refused. */
	if (++w->depth > 17u) {
		fail(w, "a framed value nested past sixteen levels");
		w->depth--;
		return;
	}
	if (w->depth >= 5u)
		w->cov->deep++;
	if (fzn_json_walk_string(v, &chars, &len)) {
		w->cov->strings++;
		if (!inside(w, chars, len))
			fail(w, "a string lies outside the framed value");
	} else if (fzn_json_walk_number(v, &chars, &len)) {
		w->cov->numbers++;
		if (!inside(w, chars, len))
			fail(w, "a number lies outside the framed value");
	} else if (fzn_json_value_body_as_object_view(*v, &(situ_view_t){ 0 }) == SITU_OK) {
		if (!fzn_json_walk_members(v, each_member, w) && !w->bad)
			fail(w, "a framed object's members would not walk");
	} else if (fzn_json_value_body_as_array_view(*v, &(situ_view_t){ 0 }) == SITU_OK) {
		if (!fzn_json_walk_elements(v, each_element, w) && !w->bad)
			fail(w, "a framed array's elements would not walk");
	}
	w->depth--;
}

/* Frame `len` bytes held in a buffer of exactly that size; walk what
 * frames. Returns the framed length, 0 for refused, or -1 on a failure. */
static long frame_and_walk(const uint8_t *doc, size_t len, unsigned long the_case, struct coverage *cov)
{
	uint8_t *buf = malloc(len ? len : 1u);
	situ_msg_t msg;
	situ_view_t value;
	struct walk w;
	long framed;

	if (!buf)
		return -1;
	memcpy(buf, doc, len);
	if (!fzn_json_walk_frame((const char *)buf, len, &msg, &value)) {
		free(buf);
		cov->refused++;
		return 0;
	}
	framed = (long)msg.size;
	memset(&w, 0, sizeof(w));
	w.lo = buf;
	w.hi = buf + msg.size;
	w.cov = cov;
	w.the_case = the_case;
	if (msg.size == 0 || msg.size > len)
		fail(&w, "framed a length outside the bytes given");
	else
		walk_value(&w, &value);
	free(buf);
	cov->framed++;
	return w.bad ? -1 : framed;
}

static size_t mutate(uint8_t *doc, size_t len, uint32_t *seed)
{
	unsigned rounds = 1u + next_rand(seed) % 6u, r;

	for (r = 0; r < rounds; r++) {
		size_t at = len ? next_rand(seed) % len : 0;

		switch (next_rand(seed) % 7u) {
		case 0: /* a byte flipped */
			if (len)
				doc[at] ^= (uint8_t)(1u << (next_rand(seed) % 8u));
			break;
		case 1: /* a byte replaced by a structural one */
		case 2:
			if (len)
				doc[at] = (uint8_t)splice[next_rand(seed) % (sizeof(splice) - 1u)];
			break;
		case 3: /* a byte inserted */
			if (len < DOC_MAX) {
				memmove(doc + at + 1, doc + at, len - at);
				doc[at] = (uint8_t)splice[next_rand(seed) % (sizeof(splice) - 1u)];
				len++;
			}
			break;
		case 4: { /* a span removed */
			size_t n = len - at ? 1u + next_rand(seed) % (len - at) % 16u : 0;

			memmove(doc + at, doc + at + n, len - at - n);
			len -= n;
			break;
		}
		case 5: { /* a span copied in again, nesting a value in itself */
			size_t from = len ? next_rand(seed) % len : 0;
			size_t n = len - from ? 1u + next_rand(seed) % (len - from) % 64u : 0;

			if (len + n <= DOC_MAX) {
				memmove(doc + at + n, doc + at, len - at);
				memmove(doc + at, doc + (from >= at ? from + n : from), n);
				len += n;
			}
			break;
		}
		default: /* cut short */
			len = at;
			break;
		}
	}
	return len;
}

/* Whether the value framed in `doc` is a number, the one kind framed by
 * reading the byte after it (`before` in media/json.situ). */
static int number_first(const uint8_t *doc, size_t len)
{
	size_t at = 0;

	while (at < len && (doc[at] == ' ' || doc[at] == '\t' || doc[at] == '\r' || doc[at] == '\n'))
		at++;
	return at < len && !strchr("{[\"tfn", doc[at]);
}

static unsigned long floor_of(unsigned long cases, unsigned long per)
{
	return cases / per ? cases / per : 1u;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, i, cuts = 0;
	struct coverage cov;
	static uint8_t doc[DOC_MAX + 64u];
	size_t s;

	memset(&cov, 0, sizeof(cov));
	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases < FUZZ_MIN_CASES) {
		printf("json_fuzz: %lu cases is below the floor of %u\n", cases, FUZZ_MIN_CASES);
		return 1;
	}

	/* EVERY SEED WHOLE frames, to its own length less trailing blanks,
	 * and again with garbage after it; and cut at every length, does no
	 * more than frame or refuse. */
	for (s = 0; s < SEED_COUNT; s++) {
		size_t len = strlen(seeds[s]), n;
		long whole, again;

		whole = frame_and_walk((const uint8_t *)seeds[s], len, s, &cov);
		if (whole <= 0) {
			printf("json_fuzz: seed %zu does not frame whole\n", s);
			return 1;
		}
		memcpy(doc, seeds[s], len);
		memcpy(doc + len, "}]\",x{", 6);
		again = frame_and_walk(doc, len + 6u, s, &cov);
		if (again != whole) {
			printf("json_fuzz: seed %zu framed %ld, and %ld with bytes after it\n", s, whole, again);
			return 1;
		}
		for (n = 0; n < len; n++, cuts++)
			if (frame_and_walk((const uint8_t *)seeds[s], n, s, &cov) < 0)
				return 1;
	}

	for (i = 0; i < cases; i++) {
		uint32_t seed = (uint32_t)(i * 2654435761u + 1u);
		const char *from = seeds[next_rand(&seed) % SEED_COUNT];
		size_t len = strlen(from);
		long framed;

		memcpy(doc, from, len);
		len = mutate(doc, len, &seed);
		framed = frame_and_walk(doc, len, i, &cov);
		if (framed < 0)
			return 1;
		/* The framed bytes alone frame again, to the same length -- but
		 * for a number at the top, which frames by the byte after it. */
		if (framed > 0 && !number_first(doc, (size_t)framed) && frame_and_walk(doc, (size_t)framed, i, &cov) != framed) {
			printf("json_fuzz: case %lu framed %ld of %zu bytes, and not again alone\n", i, framed,
			       len);
			return 1;
		}
	}

	/* FLOORS ON WHAT WAS REACHED: a run that framed nothing, or walked no
	 * member, asserted nothing about the walk. */
	if (cov.framed < floor_of(cases, 10u) || cov.refused < floor_of(cases, 4u)
	    || cov.members < floor_of(cases, 2u) || cov.elements < floor_of(cases, 4u)
	    || cov.strings < floor_of(cases, 4u) || cov.numbers < floor_of(cases, 4u)
	    || cov.deep < floor_of(cases, 20u)) {
		printf("json_fuzz: REACHED TOO LITTLE -- %lu framed, %lu refused, %lu members, "
		       "%lu elements, %lu strings, %lu numbers, %lu deep in %lu cases\n",
		       cov.framed, cov.refused, cov.members, cov.elements, cov.strings, cov.numbers,
		       cov.deep, cases);
		return 1;
	}
	printf("json_fuzz: %lu cases and %lu cut seeds; %lu framed, %lu refused; walked %lu members, "
	       "%lu elements, %lu strings, %lu numbers, %lu five or more deep\n",
	       cases, cuts, cov.framed, cov.refused, cov.members, cov.elements, cov.strings,
	       cov.numbers, cov.deep);
	return 0;
}
