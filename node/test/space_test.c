/* space_test -- what takes space, sec 2301: a store made in a directory of
 * its own, its files told apart by kind and by conversation, one
 * conversation's the largest first with who sent each, what a rule keeps, and
 * a file let go of out of every sum -- all of it in steps, as the daemon's
 * loop takes them. */
#define _GNU_SOURCE /* mkdtemp */
#include "../space.h"
#include "../../messages/line.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL space_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

/* ---- the attachments' rows, in memory ------------------------------------ */

#define ROWS 4096u

static struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[32];
	size_t len;
	uint8_t bytes[128];
} rows[ROWS];

static struct row *find(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	struct row *r = subject ? find(slot, subject) : NULL;

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct row *r = subject ? find(slot, subject) : NULL;
	size_t i;

	(void)ctx;
	if (!subject || len > sizeof(r->bytes))
		return 0;
	for (i = 0; !r && i < ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (!r)
		return 0;
	r->used = 1;
	r->slot = slot;
	memcpy(r->subject, subject, 32u);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = subject ? find(slot, subject) : NULL;

	(void)ctx;
	if (r)
		memset(r, 0, sizeof(*r));
	return 1;
}

static fzn_persist_ops_t STORE = { mem_load, mem_save, NULL, mem_remove, NULL, NULL, NULL };
static fzn_hash_ops_t HASH;
static fzn_attachments_t A;

/* ---- the store on disk ---------------------------------------------------- */

static char dir[256], logs[300];
static char made[512][600];
static size_t n_made;

static void path_to(char *out, size_t cap, const char *name) { (void)snprintf(out, cap, "%s/%s", dir, name); }

static void directory(const char *name)
{
	path_to(made[n_made], sizeof(made[0]), name);
	CHECK(mkdir(made[n_made], 0700) == 0, "a directory of the store was not made");
	n_made++;
}

/* `blocks` of 4096 bytes written, so that the room is what was written. */
static void file(const char *name, size_t blocks)
{
	static uint8_t block[4096];
	FILE *f;
	size_t i;

	memset(block, 0x5a, sizeof(block));
	path_to(made[n_made], sizeof(made[0]), name);
	f = fopen(made[n_made], "w");
	CHECK(f != NULL, "a file of the store was not made");
	for (i = 0; f && i < blocks; i++)
		CHECK(fwrite(block, sizeof(block), 1u, f) == 1u, "a file of the store was not written");
	if (f)
		(void)fclose(f);
	n_made++;
}

static void root_of(uint8_t r, uint8_t root[32])
{
	memset(root, r, 32u);
	root[1] = 0xee;
}

static void held_file(uint8_t r, size_t blocks)
{
	uint8_t root[32];
	char name[100];
	size_t i;

	root_of(r, root);
	memcpy(name, "files/", 6u);
	for (i = 0; i < 32u; i++)
		(void)snprintf(name + 6u + 2u * i, 3u, "%02x", root[i]);
	file(name, blocks - 1u);
	memcpy(name + 70u, ".tree", 6u);
	file(name, 1u);
}

static uint64_t room_of(const char *name)
{
	char path[600];
	struct stat st;

	path_to(path, sizeof(path), name);
	return stat(path, &st) == 0 ? (uint64_t)st.st_blocks * 512u : 0u;
}

/* ---- what the daemon would tell ------------------------------------------- */

#define NOW_MS 1798761600000ull /* 2027-01-01 */

static uint64_t clock_ms;
static uint64_t mono(void) { return clock_ms; }
/* ONE THAT MOVES as it is read: each step is then a slow one. */
static uint64_t mono_slow(void) { return clock_ms += 10u; }

static fzn_space_what_t what_of(void *ctx, const uint8_t root[32])
{
	(void)ctx;
	return root[0] == 0x31 ? FZN_SPACE_LIBRARY : root[0] == 0x32 ? FZN_SPACE_STICKERS : FZN_SPACE_REST;
}

static int pages, lines_first;

/* ANNA'S LINES in two pages, the newest first; the second of them sent 0x11 before. */
static int lines(void *ctx, const uint8_t key[32], int first, fzn_space_t *s)
{
	uint8_t root[32];

	(void)ctx;
	if (first)
		pages = 0;
	lines_first += first;
	pages++;
	if (key[0] != 0xa1)
		return 0;
	if (pages == 1) {
		root_of(0x11, root);
		fzn_space_line(s, root, NOW_MS - 1000u, 0, "anna", 4u, "late.mp4", 8u);
		root_of(0x77, root); /* let go of long ago, and in no list */
		fzn_space_line(s, root, NOW_MS - 1500u, 0, "anna", 4u, "gone.png", 8u);
		return 1;
	}
	if (pages == 2) {
		root_of(0x11, root);
		fzn_space_line(s, root, NOW_MS - 3000u, 0, "anna", 4u, "early.mp4", 9u);
		root_of(0x12, root);
		fzn_space_line(s, root, NOW_MS - 2000u, 1, NULL, 0u, "mine.png", 8u);
		return 1;
	}
	return pages < 5;
}

static void sent(uint8_t who, uint8_t n, uint32_t epoch, uint8_t r, uint64_t size)
{
	uint8_t contact[32], id[16];
	fzn_attachment_t a;
	int added = 0;

	memset(contact, who, sizeof(contact));
	memset(id, 0, sizeof(id));
	id[0] = n;
	memset(&a, 0, sizeof(a));
	root_of(r, a.root);
	a.size = size;
	memcpy(a.name, "x", 2u);
	a.name_len = 1u;
	CHECK(fzn_attachments_take(&A, contact, 1u, id, epoch, &a, &added) && added, "a file sent was not noted");
}

static const fzn_space_talk_t *talk(const fzn_space_t *s, uint8_t who)
{
	size_t i;

	for (i = 0; i < s->n_talks; i++)
		if (s->talks[i].key[0] == who)
			return &s->talks[i];
	return NULL;
}

static const char *row_name(const fzn_space_t *s, size_t i, char out[64])
{
	(void)snprintf(out, 64u, "%.*s", (int)s->rows[i].name_len, s->rows[i].name_len ? s->words + s->rows[i].name : "");
	return out;
}

int main(void)
{
	static fzn_space_t s;
	static fzn_retain_rule_t rules[2];
	const uint32_t month = fzn_message_epoch_of(NOW_MS);
	fzn_space_ops_t ops = { NULL, what_of, lines, mono };
	fzn_space_dir_t dirs[5];
	uint8_t key[32], root[32];
	char out[64];
	size_t steps, i;
	int step;
	const char *tmp = getenv("TMPDIR");

	(void)snprintf(dir, sizeof(dir), "%s/fzn-space-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(dir)) {
		printf("space_test: no directory to work in\n");
		return 1;
	}
	fzn_hash_monocypher_init(&HASH);
	A.store = &STORE;
	A.hash = &HASH;
	directory("files");
	directory("text");
	directory("logs");
	directory("elsewhere");
	held_file(0x11, 5u); /* anna's, and sent to bo too */
	held_file(0x12, 9u); /* anna's */
	held_file(0x21, 3u); /* bo's */
	held_file(0x31, 2u); /* the library's */
	held_file(0x32, 2u); /* a pack */
	held_file(0x33, 4u); /* nobody's */
	file("files/being-put", 2u);
	file("text/a", 2u);
	file("logs/fuzznetd.1", 6u);
	file("37-aa", 1u); /* a line */
	file("36-bb", 1u);
	file("17-cc", 1u); /* a note */
	file("38-dd", 1u); /* a setting */
	file("7-h", 1u);
	file("start", 1u);
	file("elsewhere/37-aa", 3u); /* not the store's own rows: of no kind said */
	sent(0xa1, 1u, month, 0x11, 5u);
	sent(0xa1, 2u, month, 0x11, 5u); /* twice, and one file */
	sent(0xa1, 3u, month - 2u, 0x12, 9u);
	sent(0xa1, 4u, month - 3u, 0x77, 50u); /* not here any more */
	sent(0xb0, 1u, month - 1u, 0x11, 5u);
	sent(0xb0, 2u, month, 0x21, 3u);
	sent(0xc0, 1u, month, 0x78, 3u); /* one with nothing here */
	(void)snprintf(logs, sizeof(logs), "%s/logs", dir);

	dirs[0].path = dir;
	dirs[0].what = FZN_SPACE_REST;
	dirs[1].path = dir; /* the bulk store the same directory */
	dirs[1].what = FZN_SPACE_REST;
	dirs[2].path = logs; /* inside the first, and what it is said to be */
	dirs[2].what = FZN_SPACE_LOGS;
	dirs[3].path = NULL;
	dirs[3].what = FZN_SPACE_LOGS;
	dirs[4].path = "/nowhere/at/all";
	dirs[4].what = FZN_SPACE_BACKUPS;

	memset(&s, 0, sizeof(s));
	memset(key, 0xa1, sizeof(key));
	CHECK(!fzn_space_begin(&s, &A, dirs, 5u, NULL, 1u), "a count with nothing to ask was begun");
	CHECK(fzn_space_list(&s, key) < 0 && !fzn_space_busy(&s), "a list was made of nothing counted");
	/* IN STEPS: with a clock that moves, no step does it all, and it ends. */
	ops.mono_ms = mono_slow;
	CHECK(fzn_space_begin(&s, &A, dirs, 5u, &ops, 1000u) && !s.counted && fzn_space_busy(&s), "the count was not begun");
	for (steps = 0; steps < 1000u && (step = fzn_space_step(&s, 5u)) != 0; steps++)
		CHECK(!s.counted, "a step that ended the count said there was more");
	CHECK(s.counted && steps >= 1u && steps < 20u, "the count was not done in steps");
	CHECK(s.when == 1000u && s.done == s.total && s.done > 25u, "what was looked at is not said");

	CHECK(s.number[FZN_SPACE_TALKS] == 3u && s.bytes[FZN_SPACE_TALKS] == 17u * 4096u, "the files of conversations are not summed once each");
	CHECK(s.number[FZN_SPACE_LIBRARY] == 1u && s.bytes[FZN_SPACE_LIBRARY] == 2u * 4096u, "the library's are not");
	CHECK(s.number[FZN_SPACE_STICKERS] == 1u && s.bytes[FZN_SPACE_STICKERS] == 2u * 4096u, "the stickers are not");
	CHECK(s.bytes[FZN_SPACE_MESSAGES] == 2u * 4096u, "the messages are not what the lines' rows take");
	CHECK(s.bytes[FZN_SPACE_NOTES] == room_of("17-cc") + room_of("text/a"), "the notes are not their rows and their texts");
	CHECK(s.bytes[FZN_SPACE_LOGS] == 6u * 4096u, "the logs inside the store are not counted once, as logs");
	CHECK(s.bytes[FZN_SPACE_REST] == 12u * 4096u, "the rest is not what is left");
	CHECK(s.bytes[FZN_SPACE_BACKUPS] == 0u, "a directory that is not there takes room");

	CHECK(s.n_talks == 3u && s.talks[0].key[0] == 0xa1 && s.talks[0].files == 2u && s.talks[0].bytes == 14u * 4096u,
	      "the conversation with most is not first with its two files");
	CHECK(talk(&s, 0xb0) && talk(&s, 0xb0)->files == 2u && talk(&s, 0xb0)->bytes == 8u * 4096u, "a file sent in two is not in the sum of each");
	CHECK(talk(&s, 0xc0) && talk(&s, 0xc0)->files == 0u, "a conversation with nothing here takes room");

	/* ONE CONVERSATION'S, the largest first, its lines read a page at a time. */
	CHECK(fzn_space_list(&s, key) == 0 && fzn_space_busy(&s) && s.counted, "the list was not begun");
	while (fzn_space_step(&s, 5u))
		;
	CHECK(fzn_space_list(&s, key) == 1 && s.n_rows == 2u, "the list is not anna's two files");
	CHECK(s.held[s.rows[0].held].root[0] == 0x12 && s.held[s.rows[1].held].root[0] == 0x11, "the largest is not first");
	CHECK(!strcmp(row_name(&s, 0, out), "mine.png") && s.rows[0].outgoing && !s.rows[0].sender_len, "one this user sent is not said to be");
	CHECK(!strcmp(row_name(&s, 1, out), "late.mp4") && !s.rows[1].outgoing && s.rows[1].sent_ms == NOW_MS - 1000u
	              && s.rows[1].sender_len == 4u && !memcmp(s.words + s.rows[1].sender, "anna", 4u),
	      "one sent twice is not said as the last time it was");
	CHECK(pages == 2 && lines_first == 1, "the lines were read on after every file was found");
	/* ANOTHER'S: no line says anything of them, and the month stands for the day. */
	memset(key, 0xb0, sizeof(key));
	CHECK(fzn_space_list(&s, key) == 0, "another conversation's was not begun");
	while (fzn_space_step(&s, 5u))
		;
	CHECK(fzn_space_list(&s, key) == 1 && s.n_rows == 2u && s.held[s.rows[0].held].root[0] == 0x11 && !s.rows[0].name_len
	              && s.rows[0].sent_ms == fzn_message_epoch_start(month - 1u),
	      "a file no line names is not listed by its month");
	memset(key, 0xc0, sizeof(key));
	CHECK(fzn_space_list(&s, key) < 0, "a conversation with nothing here has a list");

	/* WHAT A RULE KEEPS: bo's newest file, and all of its month. */
	memset(rules, 0, sizeof(rules));
	rules[0].kind = FZN_RETAIN_KEEP;
	rules[0].data = FZN_RETAIN_ATTACHMENTS;
	rules[0].limit = FZN_RETAIN_COUNT;
	rules[0].value = 1u;
	rules[0].has_contact = 1;
	memset(rules[0].contact, 0xb0, 32u);
	root_of(0x21, root);
	CHECK(fzn_space_pins(&s, rules, 1u, NOW_MS) && fzn_space_file(&s, root) && fzn_space_file(&s, root)->pin == 1u,
	      "the newest file is not kept by a rule that keeps one");
	root_of(0x11, root);
	CHECK(fzn_space_file(&s, root)->pin == 0u, "a rule that keeps one file keeps two");
	rules[0].limit = FZN_RETAIN_AGE;
	rules[0].value = 90ull * 86400u * 1000000u;
	CHECK(fzn_space_pins(&s, rules, 1u, NOW_MS) && fzn_space_file(&s, root)->pin == 1u, "another rule was not weighed anew");
	root_of(0x12, root);
	CHECK(fzn_space_file(&s, root)->pin == 0u, "bo's rule keeps anna's file");
	/* A PRUNE ALONE keeps nothing, and a file goes as it says. */
	rules[0].kind = FZN_RETAIN_PRUNE;
	root_of(0x21, root);
	CHECK(fzn_space_pins(&s, rules, 1u, NOW_MS) && fzn_space_file(&s, root)->pin == 0u, "a rule that prunes keeps a file");

	/* LET GO OF: out of both conversations, the kind and the list. */
	root_of(0x11, root);
	memset(key, 0xa1, sizeof(key));
	CHECK(fzn_space_sent_in(&s, key, root), "anna's file was not sent in hers");
	memset(key, 0xb0, sizeof(key));
	CHECK(fzn_space_sent_in(&s, key, root), "nor in bo's");
	memset(key, 0xc0, sizeof(key));
	CHECK(!fzn_space_sent_in(&s, key, root), "a file is of a conversation it never went in");
	fzn_space_gone(&s, root);
	fzn_space_gone(&s, root); /* once */
	CHECK(!fzn_space_file(&s, root) && s.when == 1001u, "a file let go of is still here");
	CHECK(s.number[FZN_SPACE_TALKS] == 2u && s.bytes[FZN_SPACE_TALKS] == 12u * 4096u, "its kind still counts it");
	CHECK(talk(&s, 0xa1)->files == 1u && talk(&s, 0xa1)->bytes == 9u * 4096u && talk(&s, 0xb0)->files == 1u
	              && talk(&s, 0xb0)->bytes == 3u * 4096u,
	      "a conversation still counts it");
	CHECK(s.n_rows == 1u && s.held[s.rows[0].held].root[0] == 0x21 && s.held[s.rows[0].held].row == 1u, "the list still has it");
	memset(key, 0xa1, sizeof(key));
	CHECK(fzn_space_list(&s, key) == 0 && s.n_rows == 1u, "a list made since has it");

	/* COUNTED AGAIN: what it found last time is how far it has to go. */
	{
		const uint64_t done = s.done;

		ops.mono_ms = mono;
		CHECK(fzn_space_begin(&s, &A, dirs, 5u, &ops, 2000u) && s.total == done && !s.counted, "the second count does not know how far it goes");
		CHECK(!fzn_space_step(&s, 5u) && s.counted && s.number[FZN_SPACE_TALKS] == 3u, "a count within its time is not done in one step");
	}
	CHECK(fzn_space_slot(37u) == FZN_SPACE_MESSAGES && fzn_space_slot(17u) == FZN_SPACE_NOTES && fzn_space_slot(38u) == FZN_SPACE_REST,
	      "a row of the store is of another kind");
	fzn_space_forget(&s);
	CHECK(!s.counted && !fzn_space_busy(&s), "forgotten, it is still there");

	for (i = n_made; i > 0u; i--)
		CHECK(remove(made[i - 1u]) == 0, "something the test made is left");
	CHECK(rmdir(dir) == 0, "the store the test made is left");
	printf("space_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
