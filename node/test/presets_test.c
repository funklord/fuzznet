/* node presets_test -- a profile, sec 908: a fixed value written whenever it is
 * applied, a user's only where the cell is empty, and the consumer's over both.
 */

#include "../presets.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL presets_test.c:%d: %s\n", __LINE__, what);  \
		}                                                                          \
	} while (0)

#define CELLS 32

static struct {
	char key[64], value[32];
} cells[CELLS];
static int n_cells, writes, refuse_at;

static int cell_get(void *ctx, const char *key, char *value, size_t cap, size_t *len)
{
	int i;

	(void)ctx;
	(void)cap;
	for (i = 0; i < n_cells; i++)
		if (!strcmp(cells[i].key, key)) {
			*len = strlen(cells[i].value);
			memcpy(value, cells[i].value, *len);
			return 1;
		}
	return 0;
}

static int cell_set(void *ctx, const char *key, const char *value)
{
	int i;

	(void)ctx;
	writes++;
	if (refuse_at && writes == refuse_at)
		return 0;
	for (i = 0; i < n_cells; i++)
		if (!strcmp(cells[i].key, key))
			break;
	if (i == n_cells)
		snprintf(cells[n_cells++].key, sizeof(cells[0].key), "%s", key);
	snprintf(cells[i].value, sizeof(cells[0].value), "%s", value);
	return 1;
}

static const char *cell(const char *key)
{
	static char v[32];
	size_t len = 0;

	if (!cell_get(NULL, key, v, sizeof(v), &len))
		return "";
	v[len] = '\0';
	return v;
}

static const fzn_preset_ops_t OPS = { NULL, cell_get, cell_set };

/* A PERSON'S `remove setting` before sec 2117: the cell and its mark gone. */
static void cell_drop(const char *key)
{
	int i;

	for (i = 0; i < n_cells; i++)
		if (!strcmp(cells[i].key, key)) {
			cells[i] = cells[--n_cells];
			return;
		}
}

/* WHAT A KEY READS AS WITH NO CELL: every key here is a flag whose
 * declaration says off, as relay/enabled's and location/enabled's do. */
static int unset_off(void *ctx, const char *key, char *value, size_t cap, size_t *len)
{
	(void)ctx;
	(void)key;
	if (cap < 3u)
		return 0;
	memcpy(value, "off", 3u);
	*len = 3u;
	return 1;
}

static int kept_told;

static void kept(void *ctx, const char *key, const char *value)
{
	(void)ctx;
	(void)key;
	(void)value;
	kept_told++;
}

/* THE DAEMON'S: it knows what an empty cell reads as. */
static const fzn_preset_ops_t DAEMON = { NULL, cell_get, cell_set, unset_off, kept };

int main(void)
{
	static const fzn_preset_value_t MINE[] = {
		{ "app/mode", "strict", FZN_PRESET_NOBODY },
		{ "app/colour", "blue", FZN_PRESET_HOST },
		{ "relay/enabled", "off", FZN_PRESET_HOST },
	};
	const fzn_preset_t *vault = fzn_preset_find("vault", 5u);
	size_t i;

	CHECK(vault && fzn_preset_find("userd", 5u) && fzn_preset_find("rootd", 5u)
	              && fzn_preset_find("embedded-device", 15u) && fzn_preset_find("relay", 5u)
	              && fzn_preset_find("ui-client", 9u) && fzn_preset_find("one-shot-client", 15u)
	              && fzn_preset_find("insecure-client", 15u),
	      "the presets are there");
	CHECK(!fzn_preset_find("nobody", 6u) && !fzn_preset_find("vaul", 4u) && !fzn_preset_find(NULL, 0u),
	      "nothing else is");
	for (i = 0; fzn_preset_at(i); i++)
		CHECK(fzn_preset_at(i)->revision && fzn_preset_at(i)->n_values, "a preset says something");

	/* ---- builds, and who may switch */
	CHECK(fzn_preset_fits(vault) && !fzn_preset_fits(fzn_preset_find("embedded-device", 15u))
	              && !fzn_preset_fits(fzn_preset_find("ui-client", 9u)) && !fzn_preset_fits(NULL),
	      "a preset fits only its build");
	CHECK(vault->user && fzn_preset_find("relay", 5u)->user && !fzn_preset_find("rootd", 5u)->user,
	      "some are a user's to switch to");

	/* ---- first applied */
	CHECK(fzn_preset_apply(vault, NULL, 0u, &OPS) == 4, "every value is written to an empty host");
	CHECK(!strcmp(cell("relay/enabled"), "on") && !strcmp(cell("invite/confirm"), "on"),
	      "as the preset says");
	/* ---- who may change what */
	CHECK(!fzn_preset_may(vault, NULL, 0u, "relay/enabled", 13u, FZN_PRESET_HOST)
	              && !fzn_preset_may(vault, NULL, 0u, "relay/enabled", 13u, FZN_PRESET_ADMIN)
	              && fzn_preset_may(vault, NULL, 0u, "relay/enabled", 13u, FZN_PRESET_ROOT),
	      "a voted value is a root's alone to set");
	CHECK(!strcmp(fzn_preset_who_word(FZN_PRESET_VOTE), "vote"), "and said so");
	CHECK(!fzn_preset_may(fzn_preset_find("embedded-device", 15u), NULL, 0u, "relay/enabled", 13u,
	                      FZN_PRESET_ADMIN),
	      "a root's value is a root's");
	CHECK(!fzn_preset_may(vault, NULL, 0u, "invite/confirm", 14u, FZN_PRESET_HOST)
	              && fzn_preset_may(vault, NULL, 0u, "invite/confirm", 14u, FZN_PRESET_ADMIN)
	              && fzn_preset_may(vault, NULL, 0u, "invite/confirm", 14u, FZN_PRESET_ROOT),
	      "an admin's value is an admin's and above");
	CHECK(!fzn_preset_may(vault, NULL, 0u, "location/enabled", 16u, FZN_PRESET_ROOT),
	      "the profile's own is nobody's, a root included");
	CHECK(fzn_preset_may(vault, NULL, 0u, "net/metric", 10u, FZN_PRESET_HOST),
	      "a key it does not name is the user's");
	CHECK(fzn_preset_may(NULL, NULL, 0u, "relay/enabled", 13u, FZN_PRESET_HOST),
	      "no profile binds nothing");
	CHECK(!strcmp(fzn_preset_who_word(FZN_PRESET_ROOT), "root")
	              && !strcmp(fzn_preset_who_word(FZN_PRESET_NOBODY), "nobody"),
	      "said as a word");

	/* ---- again, as an update */
	cell_set(NULL, "invite/confirm", "off");
	cell_set(NULL, "location/enabled", "on");
	writes = 0;
	CHECK(fzn_preset_apply(vault, NULL, 0u, &OPS) == 1 && writes == 1, "only what moved is written");
	CHECK(!strcmp(cell("invite/confirm"), "off"), "a value somebody chose outlives an update");
	CHECK(!strcmp(cell("location/enabled"), "off"), "the profile's own is put back");

	/* ---- the consumer's, over it */
	CHECK(fzn_preset_apply(vault, MINE, 3u, &OPS) >= 2, "the consumer's are written too");
	CHECK(!strcmp(cell("app/mode"), "strict") && !strcmp(cell("app/colour"), "blue"),
	      "its own keys");
	CHECK(!fzn_preset_may(vault, MINE, 3u, "app/mode", 8u, FZN_PRESET_ROOT), "it may fix more");
	CHECK(fzn_preset_may(vault, MINE, 3u, "relay/enabled", 13u, FZN_PRESET_HOST),
	      "and open what the preset holds: the consumer's word stands");

	/* ---- refused */
	n_cells = 0;
	writes = 0;
	refuse_at = 2;
	CHECK(fzn_preset_apply(vault, NULL, 0u, &OPS) == -1, "a write refused is said");
	refuse_at = 0;
	CHECK(fzn_preset_apply(vault, NULL, 0u, NULL) == -1, "no way to write is said");
	CHECK(fzn_preset_apply(NULL, NULL, 0u, &OPS) == 0, "nothing to apply writes nothing");

	/* ---- a revision reaches what the preset wrote, sec 973 */
	{
		static const fzn_preset_value_t V1[] = {
			{ "a/x", "one", FZN_PRESET_HOST },
			{ "a/y", "one", FZN_PRESET_HOST },
			{ "a/z", "one", FZN_PRESET_ADMIN },
		};
		static const fzn_preset_value_t V2[] = {
			{ "a/x", "two", FZN_PRESET_HOST },
			{ "a/y", "two", FZN_PRESET_HOST },
			{ "a/z", "two", FZN_PRESET_ADMIN },
		};
		static const fzn_preset_value_t OTHER[] = {
			{ "a/x", "three", FZN_PRESET_HOST },
		};

		n_cells = 0;
		CHECK(fzn_preset_apply(NULL, V1, 3u, &OPS) == 3 && !strcmp(cell("a/x"), "one")
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "a/x"), "one"),
		      "a first application did not write and mark");
		cell_set(NULL, "a/y", "mine");
		CHECK(fzn_preset_apply(NULL, V2, 3u, &OPS) == 2 && !strcmp(cell("a/x"), "two")
		              && !strcmp(cell("a/z"), "two") && !strcmp(cell("a/y"), "mine")
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "a/x"), "two"),
		      "a revision did not replace what the preset wrote, or replaced a choice");
		/* A PERSON'S WORD, the mark let go (the daemon's gate does it on `set
		 * setting`): today's value, chosen, outlives the next revision. */
		cell_set(NULL, FZN_PRESET_WROTE_PREFIX "a/z", "");
		CHECK(fzn_preset_apply(NULL, V1, 3u, &OPS) >= 1 && !strcmp(cell("a/z"), "two")
		              && !strcmp(cell("a/x"), "one"),
		      "a value chosen equal to the preset's did not stand");
		/* ANOTHER PRESET takes over what this one wrote. */
		CHECK(fzn_preset_apply(NULL, OTHER, 1u, &OPS) == 1 && !strcmp(cell("a/x"), "three"),
		      "another preset did not replace what the first wrote");
		/* A HOST FROM BEFORE THE MARKS: the preset's value now is adopted, any
		 * other stands. */
		n_cells = 0;
		cell_set(NULL, "a/x", "one");
		cell_set(NULL, "a/y", "old");
		CHECK(fzn_preset_apply(NULL, V1, 3u, &OPS) == 1
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "a/x"), "one")
		              && !strcmp(cell("a/y"), "old") && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "a/y"), "")
		              && fzn_preset_apply(NULL, V2, 3u, &OPS) == 2 && !strcmp(cell("a/x"), "two")
		              && !strcmp(cell("a/y"), "old"),
		      "a host from before the marks did not adopt the preset's value, or took another's");
	}

	/* ---- following the default, sec 2117 */
	{
		/* A PRODUCT'S VALUES, as fzpd's: on where the setting's own default is
		 * off. Revision 5 the same; revision 6 moves share-new to off. */
		static const fzn_preset_value_t R4[] = {
			{ "relay/enabled", "on", FZN_PRESET_HOST },
			{ "location/enabled", "on", FZN_PRESET_HOST },
			{ "location/share-new", "on", FZN_PRESET_HOST },
			{ "location/follow", "on", FZN_PRESET_HOST },
		};
		static const fzn_preset_value_t R6[] = {
			{ "relay/enabled", "on", FZN_PRESET_HOST },
			{ "location/enabled", "on", FZN_PRESET_HOST },
			{ "location/share-new", "off", FZN_PRESET_HOST },
			{ "location/follow", "on", FZN_PRESET_HOST },
			{ "location/every", "300", FZN_PRESET_HOST },
		};

		/* FUZZYPICKLES' REPRODUCTION (20261226T1735Z): revision 4 on a host
		 * from before; the Location and Reach pages' off, a clear, empties
		 * three cells and lets their marks go; revision 5 filled them on. */
		n_cells = 0;
		CHECK(fzn_preset_apply(NULL, R4, 4u, &OPS) == 4 && !strcmp(cell("location/enabled"), "on"),
		      "revision 4 did not write the product's values");
		cell_set(NULL, FZN_PRESET_APPLIED_KEY, "- 0.4");
		cell_drop("relay/enabled");
		cell_drop(FZN_PRESET_WROTE_PREFIX "relay/enabled");
		cell_drop("location/enabled");
		cell_drop(FZN_PRESET_WROTE_PREFIX "location/enabled");
		cell_drop("location/share-new");
		cell_drop(FZN_PRESET_WROTE_PREFIX "location/share-new");
		cell_set(NULL, "location/follow", "off");
		cell_drop(FZN_PRESET_WROTE_PREFIX "location/follow");
		kept_told = 0;
		CHECK(fzn_preset_apply(NULL, R4, 4u, &DAEMON) == 3 && kept_told == 3,
		      "the cells a person emptied before were not kept, each told");
		CHECK(!strcmp(cell("relay/enabled"), "off") && !strcmp(cell("location/enabled"), "off")
		              && !strcmp(cell("location/share-new"), "off") && !strcmp(cell("location/follow"), "off"),
		      "a person's off came back on at the product's next revision");
		CHECK(!strcmp(cell(FZN_PRESET_WROTE_PREFIX "location/enabled"), "")
		              && !strcmp(cell(FZN_PRESET_FOLLOW_KEY), "1"),
		      "a kept cell was marked the preset's, or the host not marked through");
		cell_set(NULL, FZN_PRESET_APPLIED_KEY, "- 0.6");
		CHECK(fzn_preset_apply(NULL, R6, 5u, &DAEMON) == 1 && !strcmp(cell("location/enabled"), "off")
		              && !strcmp(cell("location/share-new"), "off") && !strcmp(cell("location/every"), "300")
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "location/every"), "300"),
		      "a later revision turned a kept off on, or did not fill a key new to it");

		/* AN UNTOUCHED SAVE WRITES NOTHING: applied again, as it stands. */
		writes = 0;
		CHECK(fzn_preset_apply(NULL, R6, 5u, &DAEMON) == 0 && writes == 0,
		      "applying what already stands wrote something");

		/* A FRESH HOST: nothing emptied by anybody, everything filled. */
		n_cells = 0;
		kept_told = 0;
		CHECK(fzn_preset_apply(NULL, R4, 4u, &DAEMON) == 4 && kept_told == 0
		              && !strcmp(cell("location/share-new"), "on")
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "location/share-new"), "on"),
		      "a fresh host's empty cells were kept rather than filled");
		/* THE DEFAULT CHANGED, a cell following it: a clear since sec 2117 is
		 * the preset's value with its mark (the daemon writes it so), and takes
		 * the new default. */
		CHECK(fzn_preset_apply(NULL, R6, 5u, &DAEMON) == 2 && !strcmp(cell("location/share-new"), "off")
		              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "location/share-new"), "off"),
		      "a cell following the default did not take the product's new one");
		/* THE OLD DEFAULT PINNED: chosen equal to it, the mark let go (the
		 * daemon's gate), it holds when the default moves. */
		cell_set(NULL, "location/share-new", "off");
		cell_drop(FZN_PRESET_WROTE_PREFIX "location/share-new");
		CHECK(fzn_preset_apply(NULL, R4, 4u, &DAEMON) == 0 && !strcmp(cell("location/share-new"), "off"),
		      "a value pinned at the old default did not hold");
		/* CHOSEN EQUAL TO TODAY'S DEFAULT on a host through sec 2117: not
		 * adopted as the preset's, so a revision that moves the default does
		 * not move it. */
		{
			static const fzn_preset_value_t ENABLED_OFF[] = {
				{ "location/enabled", "off", FZN_PRESET_HOST },
			};

			cell_drop(FZN_PRESET_WROTE_PREFIX "location/enabled");
			CHECK(fzn_preset_apply(NULL, R4, 4u, &DAEMON) == 0
			              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "location/enabled"), "")
			              && fzn_preset_apply(NULL, ENABLED_OFF, 1u, &DAEMON) == 0
			              && !strcmp(cell("location/enabled"), "on"),
			      "a value chosen equal to the product's was adopted, and moved with it");
		}
		/* AN EMPTY CELL ON A HOST MARKED THROUGH: a remote clear, or a key new
		 * to a revision -- the product's value, followed. */
		cell_drop("relay/enabled");
		cell_drop(FZN_PRESET_WROTE_PREFIX "relay/enabled");
		kept_told = 0;
		CHECK(fzn_preset_apply(NULL, R4, 4u, &DAEMON) == 1 && kept_told == 0
		              && !strcmp(cell("relay/enabled"), "on"),
		      "an empty cell on a host marked through was not the product's");
		/* FROM BEFORE, WHERE THE PRODUCT AGREES with the unset reading: the
		 * cell follows, marked. */
		{
			static const fzn_preset_value_t OFF[] = {
				{ "relay/enabled", "off", FZN_PRESET_HOST },
			};

			n_cells = 0;
			cell_set(NULL, FZN_PRESET_APPLIED_KEY, "- 0.1");
			CHECK(fzn_preset_apply(NULL, OFF, 1u, &DAEMON) == 1
			              && !strcmp(cell(FZN_PRESET_WROTE_PREFIX "relay/enabled"), "off"),
			      "a cell from before whose reading the product agrees with did not follow it");
		}
	}

	printf("presets_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
