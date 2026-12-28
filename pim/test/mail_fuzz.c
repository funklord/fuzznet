/*
 * A fuzz harness for the mail reader, pim/mail.c, sec 1635. A message
 * comes from another person's server, so every byte is untrusted: a reader
 * that reads past a header, a part or its own buffer is a crash a stranger
 * can send. This asks, of messages mutated from real shapes -- folded
 * headers, encoded words, nested multiparts, quoted-printable and base64
 * -- and of random bytes:
 *
 *   1. NOTHING IS WRITTEN PAST THE ROOM GIVEN. Each call is handed a room
 *      with a canary after it; the canary must survive, and a length
 *      answered must be within the room (the sanitizer build makes reads
 *      past the input bite too).
 *   3. A SPLIT JOINS BACK, sec 1640: a message whose attachments are set
 *      aside, joined again, is the message byte for byte.
 *   2. THE ROOM DOES NOT CHANGE THE ANSWER. A text read, then read again
 *      with exactly its own length as the room, is the same bytes; with one
 *      byte less it is refused, not cut.
 *   4. AN ATTACHMENT IS WHAT IT SAYS, sec 1643: each listed in place
 *      decodes to exactly the size the list gave, in a room that size and
 *      not one byte less; a split message lists as many as it came with.
 *   5. AN MBOX ENTRY READS BACK, sec 1655: its first line a `From ` line
 *      of printable words, no later line opening `From ` -- where an
 *      import would split it -- and, its separator taken off and one `>`
 *      off each quoted line as fzn_notes_import_mail does, the message
 *      again, its last line ended if it was not.
 *
 * Floors: enough mutated messages must still give their text, and enough
 * must be refused, or the run tested only one side.
 */

#include "../mail.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 1000u
#define MSG_MAX 4096u
#define ROOM 8192u
#define CANARY 0xa5u

static const char *const seeds[] = {
	/* With sec 1662's ids answered: folded, empty, unbracketed, past
	 * the room. */
	"From: =?utf-8?Q?Gr=C3=A5?= <a@b>\r\nSubject: one,\r\n two\r\nMessage-ID: <x@y>\r\n"
	"References: <a@x>\r\n <b@x> <> <1@x> <2@x> <3@x> <4@x> <5@x> <6@x> <7@x> <8@x> <9@x> <10@x> <11@x>\r\n"
	" <12@x> <13@x> <14@x> <15@x> <16@x>\r\nIn-Reply-To: x@y <b@x\r\n"
	"Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n\r\nbody\r\n",
	"Content-Type: multipart/mixed; boundary=\"o b\"\r\n\r\n--o b\r\n"
	"Content-Type: multipart/alternative; boundary=i\r\n\r\n--i\r\nContent-Type: text/html\r\n\r\n<p>\r\n"
	"--i\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
	"R=E4k =\r\nsm=F6r\r\n--i--\r\n--o b\r\nContent-Disposition: attachment\r\n\r\nx\r\n--o b--\r\n",
	"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nR3LDpSBt\r\nb3Jnb24=\r\n",
	"Subject: =?windows-1252?B?gA==?= =?koi8-r?Q?x?=\nDate: 3 Dec 24 08:15 EST (x)\n\nlf only\n",
	"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nphoto\r\n"
	"--x\r\nContent-Type: image/jpeg; name=\"=?utf-8?Q?h=C3=A4r.jpg?=\"\r\n"
	"Content-Disposition: attachment; filename*0*=utf-8''h%C3%A4;\r\n filename*1=\"r.jpg\"\r\n"
	"Content-Transfer-Encoding: base64\r\n\r\n/9j/4AAQ\r\nSkZJRg==\r\n"
	"--x\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"a/b.txt\"\r\n"
	"Content-Transfer-Encoding: quoted-printable\r\n\r\na=3Db=\r\nc\r\n--x--\r\n",
	/* PROPERTY 5's: lines an mbox must quote, at every depth, and one it
	 * must not. */
	"Return-Path: <>\nFrom: Anna <anna@example.org>\n\nFrom the start\n>From a reply\n>>From before\n"
	"Fromage\n\nFrom after a blank\n",
};

static const char splice[] = "\r\n=?-:;\" \t_<>()b=Q?B";

struct coverage {
	unsigned long text, refused, split, attached, quoted;
};

/* PROPERTY 5: an entry gathered, bounded. */
static uint8_t entry[2u * MSG_MAX + 2048u];
static size_t entry_len;

static int gather(void *ctx, const uint8_t *bytes, size_t len)
{
	(void)ctx;
	if (len > sizeof(entry) - entry_len)
		return 0;
	memcpy(entry + entry_len, bytes, len);
	entry_len += len;
	return 1;
}

static int is_from(const uint8_t *s, size_t len, size_t at)
{
	return len - at >= 5u && memcmp(s + at, "From ", 5u) == 0;
}

/* The importer's reading of one entry, written apart from the writer: 1
 * when it is `msg` again, `*quoted` set when a line was given back. */
static int reads_back(const uint8_t *msg, size_t len, int *quoted)
{
	static uint8_t back[2u * MSG_MAX + 2048u];
	size_t at = 0, k = 0, i;

	while (at < entry_len && entry[at] != '\n')
		at++;
	if (at == entry_len || !is_from(entry, entry_len, 0))
		return 0;
	for (i = 5; i < at; i++)
		if ((entry[i] < 0x20u || entry[i] >= 0x7fu) && !(entry[i] == '\r' && i + 1u == at))
			return 0;
	for (at++; at < entry_len;) {
		size_t end = at, q = at;

		while (end < entry_len && entry[end] != '\n')
			end++;
		end = end < entry_len ? end + 1u : end;
		if (is_from(entry, entry_len, at))
			return 0;
		while (q < end && entry[q] == '>')
			q++;
		if (q > at && is_from(entry, entry_len, q)) {
			at++;
			*quoted = 1;
		}
		memcpy(back + k, entry + at, end - at);
		k += end - at;
		at = end;
	}
	if (k >= 4u && !memcmp(back + k - 4u, "\r\n\r\n", 4u))
		k -= 2u;
	else if (k >= 2u && back[k - 2u] == '\n' && back[k - 1u] == '\n')
		k -= 1u;
	if (msg[len - 1u] == '\n')
		return k == len && !memcmp(back, msg, len);
	/* ITS LAST LINE ENDED: one LF or CRLF more, and nothing else. */
	return k > len && k - len <= 2u && !memcmp(back, msg, len) && back[k - 1u] == '\n'
	       && (k - len == 1u || back[len] == '\r');
}

/* PROPERTY 4: each attachment in place decoded in exactly its room. */
static int attachment_bad;
static unsigned long attachments_checked;

static int attachment_held(void *ctx, const fzn_mail_attachment_t *a)
{
	static uint8_t room[MSG_MAX + 64u];
	size_t i;

	(void)ctx;
	if (a->name_len > 1024u || !a->type || !a->encoding)
		attachment_bad = 1;
	if (!a->body || a->size == FZN_MAIL_SIZE_UNKNOWN)
		return 1;
	if (a->size > a->body_len) {
		attachment_bad = 1;
		return 0;
	}
	memset(room, CANARY, sizeof(room));
	if (fzn_mail_decode(a->body, a->body_len, a->encoding, room, a->size) != a->size)
		attachment_bad = 1;
	for (i = a->size; i < a->size + 64u; i++)
		if (room[i] != CANARY)
			attachment_bad = 1;
	if (a->size && fzn_mail_decode(a->body, a->body_len, a->encoding, room, a->size - 1u) != (size_t)-1)
		attachment_bad = 1;
	attachments_checked++;
	return !attachment_bad;
}

/* THE PARTS SET ASIDE, as views into the message, named "pN". */
static const uint8_t *kept[64];
static size_t kept_len[64], kept_n;

static int keep(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	(void)ctx;
	if (kept_n >= 64u || cap < 8u)
		return 0;
	kept[kept_n] = body;
	kept_len[kept_n] = len;
	*name_len = (size_t)snprintf(name, cap, "p%zu", kept_n++);
	return 1;
}

static int fetch(void *ctx, const char *name, size_t name_len, uint8_t *to, size_t cap, size_t *len)
{
	size_t i = 0, k;

	(void)ctx;
	if (name_len < 2u || name[0] != 'p')
		return 0;
	for (k = 1; k < name_len; k++) {
		if (name[k] < '0' || name[k] > '9')
			return 0;
		i = (i * 10u) + (size_t)(name[k] - '0');
	}
	if (i >= kept_n || kept_len[i] > cap)
		return 0;
	memcpy(to, kept[i], kept_len[i]);
	*len = kept_len[i];
	return 1;
}

static uint32_t next(uint32_t *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 17;
	*s ^= *s << 5;
	return *s;
}

static unsigned long floor_of(unsigned long cases, unsigned long per)
{
	return cases / per ? cases / per : 1u;
}

static int canary_held(const uint8_t *room, size_t cap)
{
	size_t i;

	for (i = cap; i < cap + 64u; i++)
		if (room[i] != CANARY)
			return 0;
	return 1;
}

static int fuzz_one(uint32_t seed, struct coverage *cov)
{
	static uint8_t msg[MSG_MAX], room[ROOM + 64u], again[ROOM + 64u];
	uint32_t s = seed * 2654435761u + 1u;
	size_t len, i, n, cap, got = 0, got2 = 0;
	int64_t t;

	if (next(&s) % 8u == 0u) {
		len = next(&s) % MSG_MAX;
		for (i = 0; i < len; i++)
			msg[i] = (uint8_t)next(&s);
	} else {
		const char *base = seeds[next(&s) % (sizeof(seeds) / sizeof(seeds[0]))];

		len = strlen(base);
		memcpy(msg, base, len);
		for (n = next(&s) % 6u; n; n--) {
			size_t at = len ? next(&s) % len : 0;

			switch (next(&s) % 4u) {
			case 0:
				msg[at] = (uint8_t)next(&s);
				break;
			case 1:
				msg[at] = (uint8_t)splice[next(&s) % (sizeof(splice) - 1u)];
				break;
			case 2:
				len = at;
				break;
			default:
				if (len < MSG_MAX) {
					memmove(msg + at + 1u, msg + at, len - at);
					msg[at] = (uint8_t)splice[next(&s) % (sizeof(splice) - 1u)];
					len++;
				}
			}
		}
	}
	{
		static uint8_t split[MSG_MAX + 4096u], joined[MSG_MAX + 4096u];
		size_t n_split = 0, n_joined = 0, parts = 0;

		kept_n = 0;
		if (fzn_mail_split(msg, len, keep, NULL, split, sizeof(split), &n_split, &parts)) {
			if (!fzn_mail_join(split, n_split, fetch, NULL, joined, sizeof(joined), &n_joined) || n_joined != len
			    || memcmp(joined, msg, len) != 0 || fzn_mail_parts_named(split, n_split) != parts)
				return 1;
			if (parts)
				cov->split++;
			if (fzn_mail_attachments_each(split, n_split, NULL, NULL) != fzn_mail_attachments_each(msg, len, NULL, NULL))
				return 1;
		}
	}
	attachment_bad = 0;
	attachments_checked = 0;
	(void)fzn_mail_attachments_each(msg, len, attachment_held, NULL);
	if (attachment_bad)
		return 1;
	if (attachments_checked)
		cov->attached++;
	if (len) {
		int quoted = 0;

		entry_len = 0;
		if (!fzn_mail_mboxrd(msg, len, ((int64_t)next(&s) << 8) - ((int64_t)1 << 30), gather, NULL)
		    || !reads_back(msg, len, &quoted))
			return 1;
		if (quoted)
			cov->quoted++;
	}
	cap = 1u + next(&s) % ROOM;
	(void)fzn_mail_body_at(msg, len);
	memset(room, CANARY, sizeof(room));
	if (fzn_mail_header(msg, fzn_mail_body_at(msg, len), "subject", 0, (char *)room, cap, &got) && got > cap)
		return 1;
	if (!canary_held(room, cap))
		return 1;
	if (got <= cap) {
		static char words[ROOM + 64u];
		size_t wn = 0;

		memset(words, CANARY, sizeof(words));
		if (fzn_mail_words((const char *)room, got, words, cap, &wn) && wn > cap)
			return 1;
		if (!canary_held((const uint8_t *)words, cap))
			return 1;
	}
	memset(room, CANARY, sizeof(room));
	if (fzn_mail_message_id(msg, len, (char *)room, cap, &got) && got > cap)
		return 1;
	if (!canary_held(room, cap))
		return 1;
	(void)fzn_mail_date(msg, len, &t);
	/* SEC 1662: a mail's place in a conversation, within its room, its
	 * self never read as none when it has an id, and alike when asked
	 * again. */
	{
		uint64_t self = 0, refs[FZN_MAIL_THREAD_REFS + 1u], self2 = 0, refs2[FZN_MAIL_THREAD_REFS];
		size_t tn = 0, n2 = 0;

		refs[FZN_MAIL_THREAD_REFS] = 0x5a5a5a5a5a5a5a5aull;
		fzn_mail_thread_ids(msg, len, &self, refs, FZN_MAIL_THREAD_REFS, &tn);
		fzn_mail_thread_ids(msg, len, &self2, refs2, FZN_MAIL_THREAD_REFS, &n2);
		if (tn > FZN_MAIL_THREAD_REFS || refs[FZN_MAIL_THREAD_REFS] != 0x5a5a5a5a5a5a5a5aull || self != self2
		    || tn != n2 || (tn && memcmp(refs, refs2, tn * sizeof(*refs)) != 0))
			return 1;
		for (size_t k = 0; k < tn; k++)
			if (!refs[k])
				return 1;
	}
	memset(room, CANARY, sizeof(room));
	if (fzn_mail_text(msg, len, (char *)room, ROOM, &got)) {
		if (got > ROOM || !canary_held(room, ROOM))
			return 1;
		cov->text++;
		memset(again, CANARY, sizeof(again));
		if (!fzn_mail_text(msg, len, (char *)again, got, &got2) || got2 != got || memcmp(room, again, got) != 0
		    || !canary_held(again, got))
			return 1;
		if (got && fzn_mail_text(msg, len, (char *)again, got - 1u, &got2))
			return 1;
	} else {
		if (!canary_held(room, ROOM))
			return 1;
		cov->refused++;
	}
	return 0;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	struct coverage cov = { 0, 0, 0, 0, 0 };

	if (argc > 1) {
		cases = strtoul(argv[1], NULL, 10);
		if (cases == 0)
			cases = FUZZ_DEFAULT_CASES;
	}
	if (cases < FUZZ_MIN_CASES) {
		printf("mail_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success. "
		       "Re-run with %u or more.\n",
		       cases, (unsigned)FUZZ_MIN_CASES, (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	for (c = 0; c < cases; c++)
		if (fuzz_one((uint32_t)c + 1u, &cov)) {
			printf("mail_fuzz: FAILED on case %lu (seed %lu)\n", c, c + 1u);
			return 1;
		}
	/* FEWER ARE REFUSED since a cut mail's last part is read (sec 2184). */
	if (cov.text < floor_of(cases, 4u) || cov.refused < floor_of(cases, 12u) || cov.split < floor_of(cases, 16u)
	    || cov.attached < floor_of(cases, 16u) || cov.quoted < floor_of(cases, 64u)) {
		printf("mail_fuzz: REACHED TOO LITTLE -- %lu texts read, %lu refused, %lu split, %lu with attachments "
		       "decoded, %lu with a From line quoted in %lu cases.\n",
		       cov.text, cov.refused, cov.split, cov.attached, cov.quoted, cases);
		return 1;
	}
	printf("mail_fuzz: %lu cases, %lu texts read and read again the same in their own room, %lu refused, "
	       "%lu split and joined back whole, %lu with attachments decoded to their size, every one read back "
	       "from an mbox entry, %lu with a From line quoted\n",
	       cases, cov.text, cov.refused, cov.split, cov.attached, cov.quoted);
	return 0;
}
