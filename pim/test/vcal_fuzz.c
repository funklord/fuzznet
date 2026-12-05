/*
 * A fuzz harness for the iCalendar and vCard readers and writers,
 * pim/ical.c, pim/event_ical.c, pim/task_ical.c and pim/person_vcard.c
 * (secs 1621, 1626, 1629). An invitation and a contact's card come from
 * other people, so every byte is untrusted. This asks, of texts mutated
 * at the byte from real shapes -- folded lines, escaped text, parameters
 * quoted and not, alarms, a vCard 2.1's quoted-printable -- and of lines
 * spliced between them:
 *
 *   1. WHAT IS TAKEN IS AN ITEM: every body a reader hands out is one
 *      entry, event or task, exactly.
 *   2. NOTHING IS WRITTEN PAST THE ROOM GIVEN: written out with a canary
 *      after the room, the canary survives and the text is NUL-ended
 *      within it.
 *   3. THE ROOM DOES NOT CHANGE THE ANSWER: written into exactly its own
 *      length and the NUL, the same bytes; one byte less, refused.
 *   4. WRITTEN AND READ, THE SAME ITEM: what one item writes reads back
 *      as one item of the same body, byte for byte.
 *   5. AS LINES AND BACK, THE SAME ITEM, sec 1691: each item written as
 *      the lines a person edits (`pim/item_lines.h`) and read back is the
 *      same body -- which the notebook does on every edit.
 *
 * Floors: enough texts must give items and enough must be refused, or
 * the run tested only one side.
 */

#include "../event.h"
#include "../item_lines.h"
#include "../person.h"
#include "../task.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 1000u
#define TEXT_MAX 6144u
#define ROOM 65536u
#define CANARY 0xa5u
#define TAKEN_MAX 8u

static const char *const ical_seeds[] = {
	"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a@x\r\nSUMMARY:Weekly planning\\, team\\; all\\n\r\n"
	" welcome\r\nDTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=\"Europe/Stockholm\":20250310T100000\r\n"
	"RRULE:FREQ=WEEKLY;BYDAY=MO,WE;UNTIL=20250630T070000Z\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000,20250324T090000\r\n"
	"ATTENDEE;ROLE=REQ-PARTICIPANT;CN=\"Erik, B\";PARTSTAT=NEEDS-ACTION:mailto:erik@example.org\r\n"
	"ATTENDEE;CN=\"Sales: Ann (Lead)\":mailto:ann@example.org\r\n"
	"CATEGORIES:Work,Team\\,s\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:-PT15M\r\nDESCRIPTION:Soon\r\n"
	"END:VALARM\r\nX-WR-COLOR;X-A=1:red\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
	"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20251224\r\nRDATE;VALUE=DATE:20261224,20271224\r\n"
	"SUMMARY:Christmas Eve\r\nLOCATION:Home\r\nRECURRENCE-ID;VALUE=DATE:20251224\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n"
	"BEGIN:VTODO\r\nSUMMARY:Taxes\r\nDUE;VALUE=DATE:20250415\r\nPRIORITY:2\r\nPERCENT-COMPLETE:40\r\n"
	"RRULE:FREQ=YEARLY;COUNT=3\r\nRELATED-TO:parent@x\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
	"BEGIN:VCALENDAR\nBEGIN:VEVENT\nDTSTART:20250101T120000Z\nDURATION:PT1H30M\nSUMMARY:lf only\n"
	"RDATE;VALUE=PERIOD:20250102T120000Z/PT2H,20250103T120000Z/20250103T140000Z\nURL:https://example.org/a?b=c\n"
	"ORGANIZER;CN=Anna:mailto:anna@example.org\nEND:VEVENT\nEND:VCALENDAR\n",
};

static const char *const vcard_seeds[] = {
	"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:1\r\nFN:Anna Svensson\r\nN:Svensson;Anna;;;\r\n"
	"EMAIL;TYPE=work,internet;PREF=1:anna@example.org\r\nTEL;TYPE=\"cell,voice\";VALUE=uri:tel:+46-70-555-0123\r\n"
	"ADR;TYPE=home:;;Storgatan 1\\, lgh 2;Stockholm;;111 22;Sweden\r\nBDAY:--0302\r\nNOTE:Met at the fair\\nTwice\r\n"
	"CATEGORIES:Friends,Work\r\nX-CUSTOM;X-P=\"a;b\":value\r\nEND:VCARD\r\n",
	"BEGIN:VCARD\r\nVERSION:2.1\r\nN:Berg;Erik\r\nFN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Erik =C3=85berg=\r\n"
	" Jr\r\nTEL;CELL;PREF:+46 8 555 0199\r\nORG:Acme;Sales\r\nTITLE:Seller\r\nURL:http://example.org\r\nEND:VCARD\r\n"
	"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Old\r\nNICKNAME:O\r\nBDAY:1950-01-02\r\nEND:VCARD\r\n",
};

static uint32_t rng;

static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static uint32_t pick(uint32_t n)
{
	return n ? next() % n : 0u;
}

/* What a reader handed out. */
static struct taken {
	uint8_t summary[1024], labels[2048], body[16384];
	size_t summary_len, labels_len, body_len;
	int too_big;
} got[TAKEN_MAX];
static size_t n_got, n_refused;

static int take(void *ctx, const uint8_t *s, size_t sn, const uint8_t *l, size_t ln, const uint8_t *b, size_t bn,
                size_t left_out)
{
	struct taken *t;

	(void)ctx;
	(void)left_out;
	if (n_got == TAKEN_MAX)
		return 1;
	t = &got[n_got++];
	t->too_big = sn > sizeof(t->summary) || ln > sizeof(t->labels) || bn > sizeof(t->body);
	if (t->too_big)
		return 0;
	memcpy(t->summary, s, sn);
	memcpy(t->labels, l, ln);
	memcpy(t->body, b, bn);
	t->summary_len = sn;
	t->labels_len = ln;
	t->body_len = bn;
	return 0;
}

static void refused(void *ctx, fzn_ical_refusal_t why, const uint8_t *name, size_t name_len)
{
	(void)ctx;
	(void)why;
	(void)name;
	(void)name_len;
	n_refused++;
}

static void person_refused(void *ctx, fzn_person_refusal_t why, const uint8_t *name, size_t name_len)
{
	(void)ctx;
	(void)why;
	(void)name;
	(void)name_len;
	n_refused++;
}

/* One text mutated from a seed, or two seeds' lines spliced. */
static size_t mutate(const char *const *seeds, size_t n_seeds, uint8_t *out, size_t cap)
{
	const char *seed = seeds[pick((uint32_t)n_seeds)];
	size_t len = strlen(seed), i, rounds = 1u + pick(6u);

	if (len > cap)
		len = cap;
	memcpy(out, seed, len);
	for (i = 0; i < rounds && len > 0; i++) {
		const size_t at = pick((uint32_t)len);

		switch (pick(7u)) {
		case 0: /* A BYTE FLIPPED */
			out[at] ^= (uint8_t)(1u << pick(8u));
			break;
		case 1: /* A BYTE ANY */
			out[at] = (uint8_t)pick(256u);
			break;
		case 2: { /* ONE OF THE GRAMMAR's OWN, inserted */
			static const char marks[] = ":;,=\"\\\r\n \t";

			if (len < cap) {
				memmove(out + at + 1, out + at, len - at);
				out[at] = (uint8_t)marks[pick(sizeof(marks) - 1u)];
				len++;
			}
			break;
		}
		case 3: { /* A SPAN DELETED */
			const size_t want = 1u + pick(16u), n = want < len - at ? want : len - at;

			memmove(out + at, out + at + n, len - at - n);
			len -= n;
			break;
		}
		case 4: /* A FOLD inserted */
			if (len + 3u <= cap) {
				memmove(out + at + 3, out + at, len - at);
				memcpy(out + at, "\r\n ", 3u);
				len += 3u;
			}
			break;
		case 5: { /* A LINE DUPLICATED */
			size_t s = at, e = at;

			while (s > 0 && out[s - 1] != '\n')
				s--;
			while (e < len && out[e] != '\n')
				e++;
			if (e < len)
				e++;
			if (len + (e - s) <= cap) {
				memmove(out + e + (e - s), out + e, len - e);
				memcpy(out + e, out + s, e - s);
				len += e - s;
			}
			break;
		}
		default: { /* ANOTHER SEED's TAIL spliced in */
			const char *other = seeds[pick((uint32_t)n_seeds)];
			const size_t olen = strlen(other), from = pick((uint32_t)olen);
			size_t n = olen - from;

			if (at + n > cap)
				n = cap - at;
			memcpy(out + at, other + from, n);
			len = at + n;
			break;
		}
		}
	}
	return len;
}

/* A body said, its bytes escaped. */
static void show(const char *what, const uint8_t *b, size_t n)
{
	size_t i;

	printf("%s (%zu):", what, n);
	for (i = 0; i < n; i++)
		printf(b[i] >= 0x20 && b[i] < 0x7f ? "%c" : "\\x%02x", b[i]);
	printf("\n");
}

struct coverage {
	unsigned long taken, refused, written, lines;
};

static int fail(uint32_t seed, const char *what)
{
	printf("vcal_fuzz: FAILED on seed %lu: %s\n", (unsigned long)seed, what);
	return 1;
}

typedef int (*valid_fn)(const uint8_t *body, size_t len);
typedef int (*write_fn)(const uint8_t *s, size_t sn, const uint8_t *l, size_t ln, const uint8_t *b, size_t bn,
                        char *out, size_t cap, size_t *len);

static int event_valid(const uint8_t *b, size_t n)
{
	return fzn_event_valid(b, n);
}

/* Read `text` with the reader of `kind`: 0 events, 1 tasks, 2 entries. */
static void read_with(int kind, const uint8_t *text, size_t len)
{
	n_got = 0;
	n_refused = 0;
	if (kind == 0)
		(void)fzn_event_from_ical(text, len, take, NULL, refused, NULL);
	else if (kind == 1)
		(void)fzn_task_from_ical(text, len, take, NULL, refused, NULL);
	else
		(void)fzn_person_from_vcard(text, len, take, NULL, person_refused, NULL);
}

static int fuzz_one(uint32_t seed, struct coverage *cov)
{
	static uint8_t text[TEXT_MAX];
	static char room[ROOM + 1u], exact[ROOM + 1u];
	static struct taken first;
	const int kind = (int)pick(3u);
	const valid_fn valid = kind == 2 ? fzn_person_valid : kind == 1 ? fzn_task_valid : event_valid;
	const write_fn write = kind == 2 ? fzn_person_to_vcard : kind == 1 ? fzn_task_to_ical : fzn_event_to_ical;
	size_t len, i, written = 0, again = 0;

	len = kind == 2 ? mutate(vcard_seeds, sizeof(vcard_seeds) / sizeof(vcard_seeds[0]), text, sizeof(text))
	                : mutate(ical_seeds, sizeof(ical_seeds) / sizeof(ical_seeds[0]), text, sizeof(text));
	read_with(kind, text, len);
	cov->refused += n_refused;
	for (i = 0; i < n_got; i++) {
		const struct taken *t = &got[i];

		if (t->too_big)
			continue;
		/* 1. AN ITEM. */
		if (!valid(t->body, t->body_len))
			return fail(seed, "a reader handed out a body that is no item");
		cov->taken++;
		/* 2. THE ROOM HONOURED. */
		memset(room, CANARY, sizeof(room));
		if (!write(t->summary, t->summary_len, t->labels, t->labels_len, t->body, t->body_len, room, ROOM,
		           &written))
			continue;
		if ((uint8_t)room[ROOM] != CANARY || written >= ROOM || room[written] != '\0')
			return fail(seed, "a writer wrote past its room, or did not end its text within it");
		/* 3. THE ROOM DOES NOT CHANGE THE ANSWER. */
		if (!write(t->summary, t->summary_len, t->labels, t->labels_len, t->body, t->body_len, exact, written + 1u,
		           &again)
		    || again != written || memcmp(exact, room, written) != 0)
			return fail(seed, "written into its own length, the text was not the same");
		if (write(t->summary, t->summary_len, t->labels, t->labels_len, t->body, t->body_len, exact, written,
		          &again))
			return fail(seed, "written into one byte less than it needs, it was cut, not refused");
		cov->written++;
		/* 5. AS LINES AND BACK. */
		{
			static char lines[ROOM];
			static uint8_t scratch[ROOM], back[ROOM];
			const char *const *names = kind == 2   ? fzn_person_kind_names
			                           : kind == 1 ? fzn_task_kind_names
			                                       : fzn_event_kind_names;
			const size_t n_names = kind == 2   ? FZN_PERSON_KIND_NAMES
			                       : kind == 1 ? FZN_TASK_KIND_NAMES
			                                   : FZN_EVENT_KIND_NAMES;
			size_t lines_len = 0, back_len = 0, bad = 0;
			fzn_item_lines_why_t why = FZN_ITEM_LINES_OK;

			if (fzn_item_lines_write(t->body, t->body_len, names, n_names, lines, sizeof(lines), &lines_len)) {
				if (!fzn_item_lines_read(lines, lines_len, names, n_names, NULL, scratch, sizeof(scratch), back,
				                         sizeof(back), &back_len, &bad, &why)
				    || back_len != t->body_len || memcmp(back, t->body, back_len) != 0) {
					printf("  lines:\n%s\n  line %zu, why %d\n", lines, bad, (int)why);
					show("  body", t->body, t->body_len);
					return fail(seed, "an item as lines read back is not the same item");
				}
				cov->lines++;
			}
		}
	}
	/* 4. THE FIRST WRITTEN AND READ, THE SAME. */
	if (n_got && !got[0].too_big
	    && write(got[0].summary, got[0].summary_len, got[0].labels, got[0].labels_len, got[0].body,
	             got[0].body_len, room, ROOM, &written)) {
		first = got[0];
		if (kind != 2) {
			/* A COMPONENT IS WRAPPED, as the callers wrap it. */
			static char wrapped[ROOM + 64u];
			const int n = snprintf(wrapped, sizeof(wrapped), "BEGIN:VCALENDAR\r\n%sEND:VCALENDAR\r\n", room);

			read_with(kind, (const uint8_t *)wrapped, (size_t)n);
		} else {
			read_with(kind, (const uint8_t *)room, written);
		}
		if (n_got != 1u || got[0].too_big || got[0].body_len != first.body_len
		    || memcmp(got[0].body, first.body, first.body_len) != 0) {
			printf("  written:\n%s", room);
			show("  first body", first.body, first.body_len);
			if (n_got)
				show("  read back", got[0].body, got[0].body_len);
			else
				printf("  read back: nothing taken, %zu refused\n", n_refused);
			return fail(seed, "an item written and read back is not the same item");
		}
	}
	return 0;
}

static unsigned long floor_of(unsigned long cases, unsigned long per)
{
	return cases / per;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	struct coverage cov = { 0, 0, 0, 0 };

	if (argc > 1) {
		cases = strtoul(argv[1], NULL, 10);
		if (cases == 0)
			cases = FUZZ_DEFAULT_CASES;
	}
	if (cases < FUZZ_MIN_CASES) {
		printf("vcal_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success. "
		       "Re-run with %u or more.\n",
		       cases, (unsigned)FUZZ_MIN_CASES, (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	for (c = 0; c < cases; c++) {
		rng = (uint32_t)(c + 1u) * 2654435761u + 7u;
		if (fuzz_one((uint32_t)c + 1u, &cov))
			return 1;
	}
	if (cov.taken < floor_of(cases, 4u) || cov.refused < floor_of(cases, 16u) || cov.written < floor_of(cases, 4u)) {
		printf("vcal_fuzz: REACHED TOO LITTLE -- %lu items taken, %lu refused, %lu written in %lu cases.\n",
		       cov.taken, cov.refused, cov.written, cases);
		return 1;
	}
	printf("vcal_fuzz: %lu cases, %lu items taken and each one an item, %lu refused, %lu written within their "
	       "room and the same in their own, every first read back the same, %lu as lines and back the same\n",
	       cases, cov.taken, cov.refused, cov.written, cov.lines);
	return 0;
}
