/*
 * clock_notice_test -- what a person is told of clocks that disagree,
 * fuzznet sec 1507: the text and signature as fuzzypickles' gui_test held
 * them (its test_the_clock_notice_says_who_and_how_far, moved with the
 * code), and the whole notice read from a node that names a sibling.
 */
#include "../clock_notice.h"

#include "../../wire/level.h"

#include <QDateTime>
#include <QCoreApplication>

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL clock_notice_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

#define LAPTOP "1a1a000000000000000000000000000000000000000000000000000000000001"

/* HOSTS THAT TALK AND MISS SOMETHING, sec 2167, as the node lists them; NULL for a node that
 * knows no such list. */
static const char *levels_said;
#define ADA "2b2b000000000000000000000000000000000000000000000000000000000002"
#define ADAS_PHONE "3c3c000000000000000000000000000000000000000000000000000000000003"
#define ADAS_TABLET "4d4d000000000000000000000000000000000000000000000000000000000004"

static const char *backup_said = "never";
static int only_device;
/* IN CHARGE, 0 where the node lists nobody, and of them spares. */
static int in_charge, spares;

/* A NODE whose clock is unsure, one sibling, the laptop, behind by 600 s. */
static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	(void)ctx;
	if (!strcmp(line, "get clock"))
		return (size_t)snprintf(reply, cap, "ok 0 1 unsure\n");
	if (!strcmp(line, "list clock 0") && !only_device)
		return (size_t)snprintf(reply, cap, "ok 1 0 " LAPTOP ",behind,600,1000\n");
	if (!strcmp(line, "list version part 0"))
		return levels_said ? (size_t)snprintf(reply, cap, "%s\n", levels_said)
		                   : (size_t)snprintf(reply, cap, "malformed list version [FROM]\n");
	if (!strcmp(line, "list contact 0") && levels_said)
		return (size_t)snprintf(reply, cap, "ok 1 0 ada," ADA "\n");
	if (!strcmp(line, "list version 0"))
		return ctx ? (size_t)snprintf(reply, cap, "ok 1 1 0 " LAPTOP ",%s,1000\n", (const char *)ctx)
		           : (size_t)snprintf(reply, cap, "unsupported no such list\n");
	if (!strcmp(line, "list root") && in_charge) {
		size_t n = (size_t)snprintf(reply, cap, "ok 1 %d", in_charge);
		for (int i = 0; i < in_charge; i++)
			n += (size_t)snprintf(reply + n, cap - n, " %064d", i + 1);
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	if (!strcmp(line, "list spare"))
		return spares ? (size_t)snprintf(reply, cap, "ok 1 %064d,1000\n", 1) : (size_t)snprintf(reply, cap, "ok 0\n");
	if (!strcmp(line, "get backup"))
		return (size_t)snprintf(reply, cap, "ok %s\n", backup_said);
	if (!strcmp(line, "list contact 0") && only_device)
		return (size_t)snprintf(reply, cap, "ok 1 0 ann," LAPTOP "\n");
	if (!strcmp(line, "list sibling 0") && only_device)
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list clock 0") && only_device)
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 " LAPTOP ",-,1,0,laptop\n");
	return (size_t)snprintf(reply, cap, "error no such thing\n");
}

int main(int argc, char **argv)
{
	QCoreApplication app(argc, argv);

	fzn_rpc_clock_row_t r[2];
	memset(r, 0, sizeof r);
	memset(r[0].key, 0xaa, 32);
	r[0].ahead = 0;
	r[0].seconds = 600;
	r[0].at = 1000;
	memset(r[1].key, 0xbb, 32);
	r[1].ahead = 1;
	r[1].seconds = 45;
	r[1].at = 2000;
	fzn_rpc_clock_list_t one = {r, 1}, two = {r, 2}, none = {r, 0};
	QHash<QByteArray, QString> names;
	names.insert(QByteArray(32, char(0xaa)), QStringLiteral("bob"));
	fzn_rpc_clock_estate_t unsure{}, right{}, behind{}, ahead{};
	unsure.state = FZN_RPC_CLOCK_UNSURE;
	right.state = FZN_RPC_CLOCK_RIGHT;
	right.devices = 2;
	behind = {95000, 3, FZN_RPC_CLOCK_WRONG};
	ahead = {-7200000, 2, FZN_RPC_CLOCK_WRONG};

	const QString a = fzn_clock_notice_text(unsure, one, names);
	CHECK(a.contains(QStringLiteral("This device's clock and bob's are more than 10 minutes apart")), "the clock notice, check 1");
	CHECK(a.contains(QStringLiteral("bob's clock runs behind this device's, or this one's ahead")), "the clock notice, check 2");
	CHECK(a.contains(QStringLiteral("Check that this device's date and time are right.")), "the clock notice, check 3");
	CHECK(!a.contains(QStringLiteral("other device")), "the clock notice, check 4");

	const QString b = fzn_clock_notice_text(unsure, two, names);
	CHECK(b.contains(QStringLiteral("and a device (bbbbbbbb)'s are more than 45 seconds apart")), "the clock notice, check 5");
	CHECK(b.contains(QStringLiteral("runs ahead of this device's, or this one's behind")), "the clock notice, check 6");
	CHECK(b.contains(QStringLiteral("Clocks disagree with 1 other device too.")), "the clock notice, check 7");
	CHECK(fzn_clock_notice_text(unsure, none, names).isEmpty(), "the clock notice, check 8");
	CHECK(fzn_clock_notice_text(right, none, names).isEmpty(), "the clock notice, check 9");

	/* Right here: it is bob's to set. */
	const QString theirs = fzn_clock_notice_text(right, one, names);
	CHECK(theirs.contains(QStringLiteral("agrees with your other devices', so it is bob's date and time to set.")), "the clock notice, check 10");
	CHECK(!theirs.contains(QStringLiteral("Check that this device's")), "the clock notice, check 11");
	/* Wrong here: this device's, shown with no rows at all. */
	const QString mine = fzn_clock_notice_text(behind, none, names);
	CHECK(mine.contains(QStringLiteral("This device's clock is 95 seconds behind your other devices' (3 measured)")), "the clock notice, check 12");
	CHECK(mine.contains(QStringLiteral("Set this device's date and time.")), "the clock notice, check 13");
	const QString fast = fzn_clock_notice_text(ahead, two, names);
	CHECK(fast.contains(QStringLiteral("This device's clock is 2 hours ahead of your other devices' (2 measured)")), "the clock notice, check 14");
	CHECK(fast.contains(QStringLiteral("Clocks disagree with 2 devices because of it.")), "the clock notice, check 15");
	/* As measured live, a few ms short of fifteen minutes: rounded, not cut. */
	const fzn_rpc_clock_estate_t live = {899994, 2, FZN_RPC_CLOCK_WRONG};
	CHECK(fzn_clock_notice_text(live, none, names).contains(QStringLiteral("is 15 minutes behind")), "the clock notice, check 16");

	fzn_rpc_clock_row_t swapped[2] = {r[1], r[0]};
	fzn_rpc_clock_list_t two_swapped = {swapped, 2};
	CHECK(fzn_clock_notice_signature(unsure, two) == fzn_clock_notice_signature(unsure, two_swapped), "the clock notice, check 17");
	swapped[0].ahead = 0;
	CHECK(fzn_clock_notice_signature(unsure, two) != fzn_clock_notice_signature(unsure, two_swapped), "the clock notice, check 18");
	CHECK(fzn_clock_notice_signature(unsure, none) != fzn_clock_notice_signature(behind, none), "the clock notice, check 19");
	CHECK(fzn_clock_notice_signature(unsure, two) != fzn_clock_notice_signature(right, two), "the clock notice, check 20");

	/* THE WHOLE NOTICE FROM THE NODE, the sibling named. */
	{
		QString text, signature;

		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("This device's clock and laptop's are more than 10 minutes apart"))
		              && !signature.isEmpty(),
		      "the notice read from the node did not name the sibling, or had no signature");
	}
	/* A FUZZNET OF ANOTHER AGE, sec 1759, over the clocks' own words. */
	{
		QString text, signature, was;
		char newer[] = "2", older[] = "0";

		unsigned about = 0;
		CHECK(fzn_clock_notice_read(node, newer, &text, &signature, &about) && (about & FZN_NOTICE_VERSION)
		              && !(about & FZN_NOTICE_BACKUP)
		              && text.startsWith(QStringLiteral("Laptop runs a newer version"))
		              && text.contains(QStringLiteral("Update this device."))
		              && text.contains(QStringLiteral("clock")),
		      "a newer laptop did not ask for this device's update, or took the clock's notice away");
		was = signature;
		CHECK(fzn_clock_notice_read(node, older, &text, &signature)
		              && text.startsWith(QStringLiteral("Laptop runs an older version"))
		              && !text.contains(QStringLiteral("Update this device")) && signature != was,
		      "an older laptop is not said to be the one to update");
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature) && !text.contains(QStringLiteral("version"))
		              && !text.isEmpty(),
		      "a node with no such list cost the clock's notice");

		fzn_rpc_version_row_t v[2];
		memset(v, 0, sizeof v);
		memset(v[0].key, 0xaa, 32);
		v[0].speaks = 1;
		v[0].at = 9;
		memset(v[1].key, 0xbb, 32);
		v[1].speaks = 3;
		const QString both = fzn_version_notice_text(2, v, 2, names);
		CHECK(both.startsWith(QStringLiteral("A device (bbbbbbbb) runs a newer"))
		              && both.endsWith(QStringLiteral("The same goes for 1 more.")),
		      "of an older and a newer, the newer is not the one named, or the other not counted");
		CHECK(fzn_version_notice_text(2, v, 0, names).isEmpty(), "with none there are words");
	}

	/* ONE THAT TALKS AND MISSES SOMETHING, sec 2167: named by what, and which to update. */
	{
		QString text, signature, was;
		unsigned about = 0;

		for (unsigned l = 1; l <= FZN_WIRE_LEVEL; l++)
			CHECK(fzn_level_broke_text(l) == QString::fromLatin1(fzn_wire_level_broke(l)) && !fzn_level_broke_text(l).isEmpty(),
			      "a level of wire/level.h has no words marked for translation in clock_notice.cpp");
		CHECK(fzn_level_broke_text(0).isEmpty() && fzn_level_broke_text(FZN_WIRE_LEVEL + 1u).isEmpty(),
		      "a level that broke nothing here has words");
		levels_said = "ok 2 2 0 " ADAS_PHONE ",0,1000," ADA " " ADAS_TABLET ",0,1001," ADA;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && (about & FZN_NOTICE_PARTIAL)
		              && !(about & FZN_NOTICE_VERSION)
		              && text.contains(QStringLiteral("Ada runs an older version than this device: groups and shared notes "
		                                              "may not get through until they update it."))
		              && !text.contains(QStringLiteral("more.")) && text.contains(QStringLiteral("clock")),
		      "an old friend with two devices is not named once, by what does not get through");
		was = signature;
		levels_said = "ok 2 1 0 " ADAS_PHONE ",1,1000," ADA;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("than this device: shared notes may not get through until they"))
		              && signature != was,
		      "a friend one level behind is said to miss more than that level broke, or a notice put away stays so");
		was = signature;
		levels_said = "ok 2 1 0 " ADAS_PHONE ",1,2000," ADA;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature) && signature == was,
		      "heard again and nothing else, a notice put away comes back");
		levels_said = "ok 2 2 0 " LAPTOP ",0,1000,- " ADAS_PHONE ",1,1000," ADA;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("Laptop runs an older version than this device: groups and shared notes "
		                                              "may not get through until it is updated. Some things may not get "
		                                              "through to 1 more.")),
		      "this user's own old laptop is not named before a friend who misses less, or the friend not counted");
		levels_said = "ok 3 1 0 " LAPTOP ",4,1000,-";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("Laptop runs a newer version than this device: some things may not get "
		                                              "through until this device is updated.")),
		      "a newer laptop, whose breaks this build cannot name, does not ask for this device's update");
		levels_said = "ok 3 1 0 " LAPTOP ",2,1000,-";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("Laptop runs an older version than this device: what comes after something "
		                                              "lost may not get through until it is updated.")),
		      "a laptop that stops at a lost record is not named by that");
		levels_said = "ok 3 1 0 " LAPTOP ",1,1000,-";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("this device: shared notes may not get through")),
		      "what is lost is said beside what stops all the time");
		levels_said = "ok 1 1 0 " LAPTOP ",4,1000,-";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("this device: shared notes and other things may not get through")),
		      "of a newer one's breaks, those this build can name are not named");
		levels_said = "ok 2 0 0";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && !(about & FZN_NOTICE_PARTIAL)
		              && !text.contains(QStringLiteral("version")),
		      "with nobody behind there are words");
		levels_said = nullptr;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && !(about & FZN_NOTICE_PARTIAL)
		              && !text.isEmpty(),
		      "a node with no such list cost the rest of the notice");
	}

	/* A PERSON'S ONLY DEVICE, sec 1761, never backed up, not lately, and so. */
	{
		QString text, signature, was;
		char lately[24];

		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature) && !text.contains(QStringLiteral("only device")),
		      "somebody with a laptop too was told this is their only device");
		only_device = 1;
		unsigned about = 0;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about)
		              && text.startsWith(QStringLiteral("This is your only device: lose it")) && !signature.isEmpty()
		              && (about & FZN_NOTICE_BACKUP),
		      "an only device never backed up says nothing");
		/* NO PLACE, sec 2016, where the host names none: a button it may
		 * not have was named. */
		CHECK(text.endsWith(QStringLiteral("Back it up into a file.")) && !text.contains(QStringLiteral("More choices"))
		              && !text.contains(QStringLiteral("where your devices are listed")),
		      "a host naming no page was sent to a page or a button it may not have");
		{
			QString placed, placed_signature;
			unsigned asked_about = 0;
			const fzn_notice_where_t where = [&asked_about](unsigned about) {
				asked_about |= about;
				return about == FZN_NOTICE_BACKUP ? QStringLiteral("in Settings, under Backup") : QString();
			};
			CHECK(fzn_clock_notice_read(node, nullptr, &placed, &placed_signature, nullptr, QStringLiteral("Hosts"), where)
			              && placed.endsWith(QStringLiteral("Back it up into a file, in Settings, under Backup."))
			              && !placed.contains(QStringLiteral("More choices")) && asked_about == FZN_NOTICE_BACKUP
			              && placed_signature == signature,
			      "the host's own words for where the backup is made were not the ones said");
		}
		{
			QString named, named_signature;
			CHECK(fzn_clock_notice_read(node, nullptr, &named, &named_signature, nullptr, QStringLiteral("Hosts"))
			              && named.contains(QStringLiteral("under More choices on the Hosts page"))
			              && !named.contains(QStringLiteral("where your devices are listed"))
			              && named_signature == signature,
			      "the backup notice sends a person somewhere other than the page the host named");
		}
		was = signature;
		backup_said = "1000";
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature)
		              && text.contains(QStringLiteral("more than three months old")) && signature != was,
		      "an old backup is as good as a new one, or stays dismissed with the first");
		snprintf(lately, sizeof lately, "%lld", (long long)QDateTime::currentSecsSinceEpoch() - 86400);
		backup_said = lately;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && text.isEmpty() && signature.isEmpty()
		              && !about,
		      "a device backed up yesterday asks to be again");
		only_device = 0;
	}
	/* TWO IN CHARGE AND NO SPARE, sec 1870: said, and by one signature, so dismissed for good;
	 * not with a spare, nor with three. */
	{
		QString text, signature, was;
		unsigned about = 0;

		in_charge = 2;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && text.contains(QStringLiteral("Two of your devices"))
		              && (about & FZN_NOTICE_SPARE) && signature.endsWith(QStringLiteral("|s2")),
		      "two in charge and no spare are not told of one");
		{
			QString named, named_signature;
			CHECK(fzn_clock_notice_read(node, nullptr, &named, &named_signature, nullptr, QStringLiteral("Hosts"))
			              && named.contains(QStringLiteral("Make one under More choices on the Hosts page")),
			      "the spare notice sends a person somewhere other than the page the host named");
		}
		was = signature;
		CHECK(text.endsWith(QStringLiteral("a spare on paper settles that. Make one.")) && !text.contains(QStringLiteral("More choices")),
		      "with no page named, the spare's words named a place");
		{
			QString placed, placed_signature;
			const fzn_notice_where_t where = [](unsigned about) {
				return about == FZN_NOTICE_SPARE ? QStringLiteral("on the Spare page") : QString();
			};
			CHECK(fzn_clock_notice_read(node, nullptr, &placed, &placed_signature, nullptr, QString(), where)
			              && placed.endsWith(QStringLiteral("Make one on the Spare page.")),
			      "the host's own words for where a spare is made were not the ones said");
		}
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature) && signature == was, "read again, it would be shown again once dismissed");
		spares = 1;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && !(about & FZN_NOTICE_SPARE)
		              && !text.contains(QStringLiteral("Two of your devices")),
		      "somebody with a spare is told to make one");
		spares = 0;
		in_charge = 3;
		CHECK(fzn_clock_notice_read(node, nullptr, &text, &signature, &about) && !(about & FZN_NOTICE_SPARE),
		      "three in charge are told to make a spare");
		in_charge = 0;
	}
	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "gui clock_notice_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui clock_notice_test: all %d checks passed\n", checks);
	return 0;
}
