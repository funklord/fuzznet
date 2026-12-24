/*
 * music_view_test -- the music this user's hosts hold, on a widget, sec
 * 1449, answered in binary by the node's own node/library_binary.c over a
 * catalogue the test fills: two albums, one by its album artist with a
 * track by a guest, one track of no album, a film that is no music; each
 * album in order with its tracks by disc and track; a track played, an
 * album played in its order, a track not here asked for and one here not;
 * found by a word of its artist, in another case, an album with no track
 * left hidden; a library from before read a page at a time; a copy of a
 * track another trumps shown once (sec 1704); a node that does not answer;
 * and the view no wider than a 320 px screen.
 */

#include "../music_view.h"
#include "find_keys.h"
#include "shot.h"

extern "C" {
#include "../../node/library_binary.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/files_local.h"
#include "../../wire/generated/files_local_build.h"
#include "../../wire/status.h"
}

#include <QApplication>
#include <QLineEdit>
#include <QTreeWidget>
#include <QCheckBox>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL music_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

static fzn_node_catalog_t cat;
static uint8_t me[32], other[32];
static uint64_t seq = 1;
static int hear_pages;
static int silent, pages_asked, duplicated;
static char acoustid[80], key_said[160];
static char last[200];
static int tag_lines; /* `set tag` and `remove tag` asked, sec 1715 */

static void say(const uint8_t *issuer, uint8_t fill, const char *name, const char *value)
{
	fzn_catalog_assertion_t a;
	uint8_t root[32], body[1024];
	size_t len = 0;

	memset(root, fill, sizeof(root));
	memset(&a, 0, sizeof(a));
	a.name = (const uint8_t *)name;
	a.name_len = strlen(name);
	a.value = (const uint8_t *)value;
	a.value_len = strlen(value);
	a.attr_class = FZN_CATALOG_LABEL;
	a.scope = FZN_CATALOG_ESTATE;
	a.merge = FZN_CATALOG_DISTINCT;
	a.capability = FZN_CATALOG_CAP_HOLDER;
	if (fzn_catalog_attribute_encode(&a, body, sizeof(body), &len) != FZN_CATALOG_OK
	    || fzn_node_catalog_take(&cat, issuer, root, seq++, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	               != FZN_NODE_CATALOG_OK)
		fprintf(stderr, "music_view_test: a claim was not taken\n");
}

/* THE BYTES HERE: the songs filled 0x11 and 0x12. */
static int file_here(void *ctx, const uint8_t root[32], uint64_t *length, int *whole, uint16_t *arriving)
{
	(void)ctx;
	if (root[0] != 0x11 && root[0] != 0x12)
		return 0;
	*length = 4000000u;
	*whole = 1;
	*arriving = 0;
	return 1;
}

struct framing {
	uint8_t *out;
	size_t cap, used;
};

static int frame_one(void *ctx, const uint8_t *msg, size_t len)
{
	struct framing *f = (struct framing *)ctx;

	if (f->used + 2u + len > f->cap)
		return 0;
	f->out[f->used++] = (uint8_t)(len >> 8);
	f->out[f->used++] = (uint8_t)len;
	memcpy(f->out + f->used, msg, len);
	f->used += len;
	return 1;
}

static int node_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	struct framing f = { reply, cap, 0 };
	uint8_t s[FZN_STATUS_LEN_MAX];

	(void)ctx;
	if (silent)
		return -1;
	if (len >= 2u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_TAGS_PAGE) {
		/* A LIBRARY FROM BEFORE, two pages of it. */
		uint8_t row[12], out[24];
		uint32_t row_len = 0, out_len = 0;
		const uint32_t from = (uint32_t)msg[2] << 24 | (uint32_t)msg[3] << 16 | (uint32_t)msg[4] << 8 | msg[5];

		pages_asked++;
		(void)fzn_files_local_tags_done_build(row, sizeof(row), from ? 40u : 32u, 40u, from ? 3u : 4u, &row_len);
		(void)fzn_files_local_message_build_tags_done(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len,
		                                             &out_len);
		(void)frame_one(&f, out, out_len);
		(void)frame_one(&f, s, fzn_status_write(s, sizeof(s), FZN_STATUS_OK, NULL));
	} else if (len >= 2u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_SOUND_PAGE) {
		/* A LIBRARY HEARD, sec 1458: two pages, five tunes queued, six
		 * waiting at the end. */
		uint8_t row[16], out[24];
		uint32_t row_len = 0, out_len = 0;
		const uint32_t from = (uint32_t)msg[2] << 24 | (uint32_t)msg[3] << 16 | (uint32_t)msg[4] << 8 | msg[5];

		hear_pages++;
		(void)fzn_files_local_sound_done_build(row, sizeof(row), from ? 300u : 256u, 300u, from ? 1u : 4u,
		                                       from ? 6u : 5u, &row_len);
		(void)fzn_files_local_message_build_sound_done(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len,
		                                              &out_len);
		(void)frame_one(&f, out, out_len);
		(void)frame_one(&f, s, fzn_status_write(s, sizeof(s), FZN_STATUS_OK, NULL));
	} else if (len >= 2u && msg[0] == FZN_CMD_FILES) {
		(void)fzn_node_library_binary(&cat, me, file_here, NULL, msg, len, frame_one, &f);
	} else {
		(void)frame_one(&f, s, fzn_status_write(s, sizeof(s), FZN_STATUS_MALFORMED, "not here"));
	}
	*reply_len = f.used;
	return 0;
}

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (silent)
		return 0;
	/* THE DUPLICATES, sec 1704: Night Drive's MP3 here trumps a copy held
	 * elsewhere. */
	/* THE ACOUSTID KEY, sec 1705: the estate's media/acoustid. */
	{
		char key[48];

		if (sscanf(line, "get schema %47s", key) == 1 && !strcmp(key, "media/acoustid"))
			return (size_t)snprintf(reply, cap, "ok media/acoustid,text,estate,1,64,-,-,-,a%%20key\n");
		if ((sscanf(line, "get setting here %47s", key) == 1 || sscanf(line, "get setting estate %47s", key) == 1)
		    && !strcmp(key, "media/acoustid")) {
			if (!acoustid[0])
				return (size_t)snprintf(reply, cap, "ok absent\n");
			return !strncmp(line, "get setting here", 16) ? (size_t)snprintf(reply, cap, "ok estate 2 %s\n", acoustid)
			                                               : (size_t)snprintf(reply, cap, "ok 2 %s\n", acoustid);
		}
		if (!strncmp(line, "set setting estate media/acoustid ", 34)) {
			snprintf(acoustid, sizeof acoustid, "%s", line + 34);
			snprintf(key_said, sizeof key_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (!strcmp(line, "remove setting estate media/acoustid")) {
			acoustid[0] = '\0';
			snprintf(key_said, sizeof key_said, "%s", line);
			return (size_t)snprintf(reply, cap, "ok\n");
		}
	}
	/* A PERSON'S WORD, sec 1715, said as the node says it: this host's
	 * `said/NAME`, an empty one taking the words back. */
	{
		char hex[65], name[24], value[200];

		value[0] = '\0';
		if ((sscanf(line, "set tag %64s %23s %199[^\n]", hex, name, value) == 3
		     || sscanf(line, "remove tag %64s %23s", hex, name) == 2)
		    && strlen(hex) == 64) {
			const QByteArray plain = QByteArray::fromPercentEncoding(QByteArray(value));
			const uint8_t fill = (uint8_t)QByteArray::fromHex(QByteArray(hex, 2))[0];

			tag_lines++;
			say(me, fill, (QByteArray("said/") + name).constData(), plain.constData());
			return (size_t)snprintf(reply, cap, "ok\n");
		}
	}
	if (duplicated && !strcmp(line, "list duplicates 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 sound,%s,%s\n", QByteArray(32, 0x11).toHex().constData(),
		                        QByteArray(32, 0x17).toHex().constData());
	snprintf(last, sizeof last, "%s", line);
	return (size_t)snprintf(reply, cap, "ok\n");
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	QList<QPair<QByteArray, QString>> album_played;
	QByteArray played;

	memset(me, 0xcc, sizeof(me));
	memset(other, 0xdd, sizeof(other));
	fzn_node_catalog_init(&cat);
	/* POLAR LIGHTS, by its album artist, track 3 by a guest. */
	say(me, 0x11, "kind", "audio/mpeg");
	say(me, 0x11, "title", "Night Drive");
	say(me, 0x11, "artist", "Svalbard Echo");
	say(me, 0x11, "album", "Polar Lights");
	say(me, 0x11, "track", "2/12");
	say(me, 0x11, "year", "2019");
	say(me, 0x11, "duration", "251000");
	say(me, 0x11, "bpm", "128.00");
	say(me, 0x11, "key", "8A Am");
	say(me, 0x12, "kind", "audio/mpeg");
	say(me, 0x12, "title", "Aurora");
	say(me, 0x12, "artist", "Mira feat. Svalbard Echo");
	say(me, 0x12, "album_artist", "Svalbard Echo");
	say(me, 0x12, "album", "Polar Lights");
	say(me, 0x12, "track", "1/12");
	say(me, 0x12, "bpm", "96.40");
	say(me, 0x12, "key", "9A Em");
	/* SUNDAY AT THE VILLAGE VANGUARD, held elsewhere. */
	say(other, 0x13, "kind", "audio/flac");
	say(other, 0x13, "title", "Waltz for Debby");
	say(other, 0x13, "artist", "Bill Evans");
	say(other, 0x13, "album", "Sunday at the Village Vanguard");
	say(other, 0x13, "year", "1961-06-25");
	say(other, 0x13, "key", "7B F");
	/* a genre holding a key's place in its letters, which finding the
	 * place must pass over (sec 1467) */
	say(other, 0x13, "genre", "Jazz at 8am");
	/* A TRACK OF NO ALBUM, named by its file alone. */
	say(other, 0x14, "kind", "audio/ogg");
	say(other, 0x14, "name", "demo take.ogg");
	say(other, 0x14, "artist", "Svalbard Echo");
	/* A FILM, which is no music. */
	say(me, 0x15, "kind", "video/webm");
	say(me, 0x15, "title", "A film");

	fzn_music_view v(node, nullptr);
	v.answer_binary(node_binary, nullptr);
	v.on_play([&played](const QByteArray &root, const QString &) { played = root; });
	v.on_play_all([&album_played](const QList<QPair<QByteArray, QString>> &t) { album_played = t; });

	CHECK(v.refresh()
	              && v.rows() == QStringList({ "Sunday at the Village Vanguard (1961) | Bill Evans |  |  |  | ",
	                                           "  Waltz for Debby |  |  |  | 7B F | on 1 host",
	                                           "No album | Svalbard Echo |  |  |  | ",
	                                           "  demo take.ogg |  |  |  |  | on 1 host",
	                                           "Polar Lights (2019) | Svalbard Echo |  |  |  | ",
	                                           "  1. Aurora | Mira feat. Svalbard Echo |  | 96.4 | 9A Em | here",
	                                           "  2. Night Drive |  | 4:11 | 128 | 8A Am | here" }),
	      "the music was not listed by album, its tracks in order, a guest's named, tempo and key shown");
	if (failures)
		for (const QString &r : v.rows())
			fprintf(stderr, "    %s\n", r.toUtf8().constData());
	CHECK(v.status() == "4 pieces of music.", "the count was not said");

	/* PLAYING: a track, then an album in its order. */
	v.select(6);
	CHECK(v.play() && played == QByteArray(32, 0x11), "a track was not handed to the host's player");
	v.select(4);
	/* A HOST'S POLL BETWEEN THE CHOICE AND THE TAP, sec 1487: the album
	 * stays chosen across a refresh, as a track does. */
	CHECK(v.refresh(), "fixture: the music refreshed");
	CHECK(v.play() && album_played.size() == 2 && album_played[0].first == QByteArray(32, 0x12)
	              && album_played[1].first == QByteArray(32, 0x11),
	      "an album was not played in its track order");

	/* GETTING: one held elsewhere asked for; one here is not. */
	last[0] = '\0';
	v.select(6);
	CHECK(!v.fetch() && !last[0], "a track here was asked for again");
	v.select(1);
	CHECK(v.fetch(), "a track held elsewhere was not asked for");

	/* FINDING, by a word of the artist in another case: Bill Evans's album
	 * alone, the others hidden. */
	v.set_find("bill");
	CHECK(v.rows() == QStringList({ "Sunday at the Village Vanguard (1961) | Bill Evans |  |  |  | ",
	                                "  Waltz for Debby |  |  |  | 7B F | on 1 host" })
	              && v.status() == "1 of 4 shown.",
	      "music was not found by a word of its artist");
	/* A FINDER'S KEYS, sec 1975: Down in the field goes into the tree, to
	 * the first found, the album; Return plays it and says no
	 * returnPressed. */
	{
		QLineEdit *find = fzn_test_finder(&v, QStringLiteral("Find music"));
		QTreeWidget *tree = v.findChild<QTreeWidget *>();
		int returned = 0;

		if (find)
			QObject::connect(find, &QLineEdit::returnPressed, [&returned]() { returned++; });
		if (tree)
			tree->setCurrentItem(nullptr);
		fzn_test_press(find, Qt::Key_Down);
		CHECK(find && tree && tree->currentItem() && tree->currentItem()->text(0).startsWith("Sunday at the Village")
		              && v.focusWidget() == tree,
		      "Down in the finder did not go to the first found");
		if (tree)
			tree->setCurrentItem(nullptr);
		album_played.clear();
		fzn_test_press(find, Qt::Key_Return);
		CHECK(!album_played.isEmpty() && !returned, "Return in the finder did not play the first found");
		v.hide();
	}
	v.set_find("mira");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  1. Aurora"), "a guest's track was not found");
	v.set_find("nothing like this");
	CHECK(v.rows().isEmpty() && v.status() == "No music matches.", "finding nothing was not said");
	v.set_find("");
	CHECK(v.rows().size() == 7, "every album did not come back");

	/* BY TEMPO, sec 1458: a group a whole BPM, slowest first, the tunes not
	 * heard last; BY KEY round the wheel, 7B before 8A before 9A; BY
	 * ARTIST, each artist's tracks under them. The track chosen stays
	 * chosen across an order. */
	v.select(6);
	v.set_order(fzn_music_view::BY_TEMPO);
	CHECK(v.rows() == QStringList({ "96 BPM |  |  |  |  | ",
	                                "  Aurora | Mira feat. Svalbard Echo |  | 96.4 | 9A Em | here",
	                                "128 BPM |  |  |  |  | ",
	                                "  Night Drive | Svalbard Echo | 4:11 | 128 | 8A Am | here",
	                                "Tempo not heard |  |  |  |  | ",
	                                "  demo take.ogg | Svalbard Echo |  |  |  | on 1 host",
	                                "  Waltz for Debby | Bill Evans |  |  | 7B F | on 1 host" }),
	      "the music was not ordered by tempo, slowest first, the unheard last");
	CHECK(v.play() && played == QByteArray(32, 0x11), "the track chosen was lost to a new order");
	v.set_order(fzn_music_view::BY_KEY);
	CHECK(v.rows().size() == 8 && v.rows()[0].startsWith("7B F |") && v.rows()[2].startsWith("8A Am |")
	              && v.rows()[4].startsWith("9A Em |") && v.rows()[6].startsWith("Key not heard |"),
	      "the music was not ordered round the Camelot wheel");
	v.set_order(fzn_music_view::BY_ARTIST);
	CHECK(v.rows().size() == 7 && v.rows()[0].startsWith("Bill Evans |")
	              && v.rows()[2].startsWith("Mira feat. Svalbard Echo |") && v.rows()[4].startsWith("Svalbard Echo |")
	              && v.rows()[5].startsWith("  demo take.ogg |  |"),
	      "the music was not ordered by artist");
	v.set_find("8a");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Night Drive"),
	      "a track was not found by its key, or one was by a word holding its letters");
	v.set_find("96");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Aurora"), "a track was not found by its tempo");
	/* A TEMPO AND A KEY'S PLACE, sec 1467: a span of tempos either way
	 * round, the unit glued or apart, rounded as the column shows it; a
	 * place on the wheel, and not its letters inside a word; every term
	 * held at once. */
	v.set_find("90-130 bpm");
	CHECK(v.rows().size() == 4 && v.rows()[1].startsWith("  Aurora") && v.rows()[3].startsWith("  Night Drive")
	              && v.status() == "2 of 4 shown.",
	      "the tracks within a span of tempos were not found");
	v.set_find("130-120BPM");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Night Drive"), "a span written high first was not read");
	v.set_find("96 bpm");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Aurora"), "a tempo was not read as the column rounds it");
	v.set_find("200 bpm");
	CHECK(v.rows().isEmpty(), "a tempo nobody is at found a track");
	v.set_find("7b");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Waltz for Debby"), "a track was not found by its key's place");
	v.set_find("svalbard 9A");
	CHECK(v.rows().size() == 2 && v.rows()[1].startsWith("  Aurora"), "every term was not held at once");
	v.set_find("svalbard 90-100");
	CHECK(v.rows().isEmpty(), "a span with no unit was read as a tempo");
	v.set_find("");
	v.set_order(fzn_music_view::BY_ALBUM);
	CHECK(v.rows().size() == 7 && v.rows()[0].startsWith("Sunday at"), "the albums did not come back");

	/* A LIBRARY HEARD, a page at a time to the end. */
	CHECK(v.hear() == 6 && hear_pages == 2
	              && v.status() == "6 tunes to be heard; their tempo and key show as each is.",
	      "the library was not heard a page at a time, what waits said");

	/* A LIBRARY FROM BEFORE, read a page at a time to the end. */
	CHECK(v.read_tags() == 7 && pages_asked == 2 && v.status() == "Read 40 files; 7 names learned.",
	      "the tags were not read a page at a time, what was learned said");

	CHECK(v.minimumSizeHint().width() <= 320, "the view was wider than a 320 px screen");


	/* ITS COMPANIONS, sec 1472: Night Drive's video, the film 0x15, and its
	 * lyrics, a file 0x16, named on it by their roots -- shown after where
	 * it is, and its video played as a track is; Aurora names none. */
	say(me, 0x11, "video", "1515151515151515151515151515151515151515151515151515151515151515");
	say(me, 0x11, "lyrics", "1616161616161616161616161616161616161616161616161616161616161616");
	played.clear();
	v.set_find("night");
	CHECK(v.refresh() && v.rows().size() == 2 && v.rows()[1].endsWith("| here | video, lyrics"),
	      "a track's companions were not shown");
	v.select(1);
	CHECK(v.play_video() && played == QByteArray(32, 0x15), "a track's video was not played");
	v.set_find("aurora");
	v.select(1);
	CHECK(!v.play_video() && v.rows().size() == 2 && v.rows()[1].endsWith("| here"),
	      "a track naming no video played one, or said companions");
	v.set_find("");

	/* EACH TUNE ONCE, sec 1704: a copy of Night Drive held elsewhere is
	 * listed beside it until the node says the one here trumps it. */
	say(other, 0x17, "kind", "audio/flac");
	say(other, 0x17, "title", "Night Drive");
	say(other, 0x17, "artist", "Svalbard Echo");
	say(other, 0x17, "album", "Polar Lights");
	say(other, 0x17, "track", "2/12");
	CHECK(v.refresh() && v.rows().size() == 8 && v.status() == "5 pieces of music.",
	      "fixture: a copy of a track not listed beside it with no duplicates said");

	duplicated = 1;
	CHECK(v.refresh() && v.rows().size() == 7
	              && v.status() == "4 pieces of music. 1 more copy is in the library's duplicates."
	              && v.rows()[6].startsWith("  2. Night Drive") && v.rows()[6].contains("| here"),
	      "a copy another trumps was listed again beside the tune");
	/* A PERSON'S WORD ON A TRACK, sec 1715: its details opened as listed;
	 * a title and a year changed, each a word, listed so (the copy
	 * elsewhere hidden, as the duplicates say); a year that is
	 * no number refused, nothing asked; a title emptied, the file's own
	 * again; every word taken back; an album is no track. */
	v.select(4);
	CHECK(!v.open_details() && !v.details_open(), "an album's details were opened as a track's");
	v.select(6);
	CHECK(v.open_details() && v.details_open() && v.detail(0) == "Night Drive" && v.detail(1) == "Svalbard Echo"
	              && v.detail(2) == "Polar Lights" && v.detail(3).isEmpty() && v.detail(4) == "2019"
	              && v.detail(5) == "2",
	      "a track's details were not opened as the music lists it");
	CHECK(v.minimumSizeHint().width() <= 320, "a track's details made the view wider than 320 px");
	fzn_test_shot(&v, "music_view_details");
	tag_lines = 0;
	v.set_detail(0, QStringLiteral("Night Drive (Remastered)"));
	v.set_detail(4, QStringLiteral("2020"));
	CHECK(v.save_details() && tag_lines == 2 && !v.details_open()
	              && v.rows().value(6).startsWith("  2. Night Drive (Remastered) |")
	              && v.rows().value(4).startsWith("Polar Lights (2020) | Svalbard Echo |  |")
	              && v.status() == "Your word on 2 details kept; every device lists the track so.",
	      "a title and a year changed were not each given as a word and listed so");
	tag_lines = 0;
	CHECK(v.open_details() && v.detail(0) == "Night Drive (Remastered)", "the word was not what the details showed");
	v.set_detail(4, QStringLiteral("soon"));
	CHECK(!v.save_details() && tag_lines == 0 && v.status() == "A year or a track number is a whole number.",
	      "a year that is no number was sent");
	v.set_detail(4, QStringLiteral("2020"));
	v.set_detail(0, QString());
	CHECK(v.save_details() && tag_lines == 1 && v.rows().value(6).startsWith("  2. Night Drive |"),
	      "a title emptied did not take the word back to the file's own");
	tag_lines = 0;
	CHECK(v.open_details() && v.use_files_own() && tag_lines == 6
	              && v.rows().value(4).startsWith("Polar Lights (2019) | Svalbard Echo |  |")
	              && v.status() == "The track is listed by what its file says of itself again.",
	      "the file's own was not taken back to, every detail");

	duplicated = 0;
	CHECK(v.refresh() && v.rows().size() == 8, "with no duplicates said, the copy stayed hidden");

	/* NAMING RECORDINGS (sec 1705): the key given, refused empty, used and
	 * shown, forgotten -- and what is sent said before any of it. */
	key_said[0] = '\0';
	CHECK(!v.use_key("  ") && !key_said[0], "an empty key was sent");
	CHECK(v.use_key(" key-123 ") && !strcmp(key_said, "set setting estate media/acoustid key-123")
	              && v.key_shown() == "key-123" && v.status().startsWith("Recordings are named by AcoustID now"),
	      "a key was not set as the estate's, or not shown, or its effect not said");
	CHECK(v.forget_key() && !strcmp(key_said, "remove setting estate media/acoustid") && v.key_shown().isEmpty()
	              && v.status() == "The key is forgotten; nothing is sent to AcoustID.",
	      "forgetting the key did not clear it, or not say so");
	{
		QCheckBox *more = nullptr;
		for (QCheckBox *c : v.findChildren<QCheckBox *>())
			if (c->text() == "More choices")
				more = c;
		if (more)
			more->setChecked(true);
		CHECK(more && v.minimumSizeHint().width() <= 320, "the key's choices made the view wider than 320 px");
	}

	/* A GROUP FOLDED STAYS FOLDED across a refresh, sec 1736; the others
	 * open as before. */
	{
		QTreeWidget *t = v.findChild<QTreeWidget *>();

		if (t && t->topLevelItemCount() > 1)
			t->topLevelItem(0)->setExpanded(false);
		CHECK(t && t->topLevelItemCount() > 1 && v.refresh() && !t->topLevelItem(0)->isExpanded()
		              && t->topLevelItem(1)->isExpanded(),
		      "a refresh opened a group the person had folded");
		if (t && t->topLevelItemCount())
			t->topLevelItem(0)->setExpanded(true);
	}
	/* ON A PHONE'S WIDTH (sec 1705): the title and its artist alone. */
	{
		QTreeWidget *t = v.findChild<QTreeWidget *>();

		fzn_test_shot(&v, "music_view");
		v.set_narrow(true);
		CHECK(t && !t->isColumnHidden(0) && !t->isColumnHidden(1) && t->isColumnHidden(2) && t->isColumnHidden(3)
		              && t->isColumnHidden(4) && t->isColumnHidden(5) && t->isColumnHidden(6),
		      "on a phone's width the music kept columns past its title and artist");
		v.set_narrow(false);
		CHECK(t && !t->isColumnHidden(4), "back on a wide screen the key stayed hidden");
	}

	silent = 1;
	CHECK(!v.refresh() && v.rows().size() == 8, "a node that does not answer cleared the music");

	fzn_node_catalog_free(&cat);
	if (failures) {
		fprintf(stderr, "gui music_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui music_view_test: all %d checks passed\n", checks);
	return 0;
}
