/*
 * conversation_view_test -- a conversation with one contact on a widget,
 * sec 1126, against a scripted node behind the ask callback: three lines
 * shown oldest first with who wrote each and when, a line holding an escape
 * shown in caret form, the read position set at the newest line that came
 * in, a line sent and the typed text cleared, a refused send keeping it,
 * a sticker line drawn from the art the node renders, asked once, and its
 * pack kept (sec 1145), and a node that does not answer.
 */

#include "../contrast.h"
#include "../picture_load.h"
#include "../line_pieces.h"
#include "../sent_copy.h"
#include "../voice_words.h"
#include "../voice_message.h"
#include "../voice_strip.h"
#include "../hush.h"
#include "../call_going.h"
#include "../conversation_view.h"
#include "../find_lines.h"
#include "../name_list.h"
#include "../later_lines.h"
#include "../later_when.h"
#include "../line_people.h"
#include "../meet_view.h"
#include "../poll_view.h"
#include "../found_words.h"
#include "../line_styles.h"
#include "../pin_bar.h"
#include "../several_lines.h"
#include "../picture_edit.h"
#include "../send_on.h"
#include "../space_view.h"
#include "../staged_bar.h"
#include "../day_words.h"
#include "../allow_way.h"
#include "../open_way.h"
#include "../compact.h"
#include "draft_node.h"
#include "find_keys.h"
#include "../draft_keeper.h"
#include "../rpc_ask.h"
#include "hebrew_node.h"
#include "shot.h"
#include "picture_node.h"
extern "C" {
#include "../../wire/generated/files_local.h"
#include "../../wire/generated/messages_local.h"
#include "../../wire/generated/messages_local_build.h"
}
#include "packed_picture.h"
#include "../sticker_picker_view.h"
#include "../staged_file.h"
#include "../menu_exec.h"
#include "late_press.h"
#include "../../local/rpc_types.h"
#include "../notice_line.h"

#include <qtkit/qtkit_style.h>

#include <QEventLoop>
#include <QUrl>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMimeData>
#include <QImageReader>
#include <QPainter>
#include <QBuffer>
#include <QHash>
#include <QClipboard>
#include <QInputMethodQueryEvent>
#include <QPlainTextEdit>
#include <QShortcut>
#include <QThread>
#include <QApplication>
#include <QVBoxLayout>
#include <QMouseEvent>
#include <QDir>
#include <QTemporaryDir>
#include <QElapsedTimer>
#include <QScrollBar>
#include <QLabel>
#include <QListWidget>
#include <QTimer>
#include <QFile>
#include <QImage>
#include <QPushButton>
#include <QDesktopServices>
#include <QTextBrowser>
#include <QRect>

#include <fcntl.h>
#include <sys/stat.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int checks, failures;

#define CHECK(cond, what)                                                                           \
	do {                                                                                        \
		checks++;                                                                           \
		if (!(cond)) {                                                                      \
			failures++;                                                                 \
			fprintf(stderr, "  FAIL conversation_view_test.cpp:%d: %s\n", __LINE__, what); \
		}                                                                                   \
	} while (0)

#define BOB "b0b0000000000000000000000000000000000000000000000000000000000001"
#define ID1 "11111111111111111111111111111111"
#define ID2 "22222222222222222222222222222222"
#define ID3 "33333333333333333333333333333333"
#define ID4 "44444444444444444444444444444444"
#define ID5 "55555555555555555555555555555555"
#define ID6 "66666666666666666666666666666666"
#define GROUP_ID "f0f0000000000000000000000000000000000000000000000000000000000009"
/* 2023-11-14 23:46:40 UTC. */
#define NOW 1700005600u

static int silent, refuse_send;
static QByteArray refuse_to; /* whom alone nothing is sent to */
/* What a staged pick held when the node read it (sec 1524). */
static char staged_read[64];
/* Dan's pack's art not here yet (sec 1534). */
static int art_away;
/* Dan's pack is among those kept (sec 1534). */
static int dan_pack_kept;
/* Bob has written again (sec 1522). */
static int bob_more; /* 2 before the key that opens it, 3 with one more and ID4 given up on */
/* BOB RANG AGAIN, a third call in his history. */
static int bob_call_more;
/* THIS USER HAS REACTED TO GIL'S QUESTION. */
static int gil_reacted;
/* THIS USER'S "ok" HAS ARRIVED: its state goes from sending to delivered. */
static int ok_delivered;
static char last_set[200], last_add[600], last_file[600];
static int file_partial;
static int file_unknown;
/* WHAT DAN SENT, sec 2038: its name, escaped as a line carries it, and the
 * bytes the node writes for it -- a picture, or something that would run;
 * `file_exec` writes it with the executable bit. */
static char file_name[80] = "holiday.jpg";
/* WHAT FOLLOWS DAN'S FILE'S TWO FIELDS, as the line escapes it, where set:
 * a size or a name not read (sec 2094). */
static char file_tail[80];
static QByteArray file_bytes("exported bytes");
static int file_exec;
/* The file dan sent: its root is 64 hex digits of the number 3. */
#define FILE_ROOT "0000000000000000000000000000000000000000000000000000000000000003"
#define FILE_KEY "0000000000000000000000000000000000000000000000000000000000000004"

/* DAN'S STICKER'S PACK, as a node reads it: root, key, length 1000. */
#define DAN_PACK                                                                                         \
	"0000000000000000000000000000000000000000000000000000000000000001"                               \
	"0000000000000000000000000000000000000000000000000000000000000002"                               \
	"00000000000003e8"
static int art_asked, boxes_asked, sounds_written, silent_asked, popups_asked;
static char last_keep[200];

/* LONG WORK'S END, waited for (sec 1710): the event loop spun until the
 * view is idle, 30 s at most. */
static void settle(fzn_conversation_view &v)
{
	QElapsedTimer t;

	t.start();
	while (v.working() && t.elapsed() < 30000)
		QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
}

/* THE NODE'S QUEUE holding an add running, and whether it was cancelled. */
static int held_put, put_cancelled;

/* WAITED FOR, what began it passed through (sec 1710). */
static bool settled(fzn_conversation_view &v, bool begun)
{
	settle(v);
	return begun;
}

static int forwarding, ivy_line_gone, kim_line_gone;
#define HAL_KEY "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
/* WHAT WAITS FOR ITS TIME in hal's conversation, sec 2186: 1 none, 2 one, 3 one of each
 * state; -1 refused. What the node was asked to do of it. */
static int hal_later;
static char last_later[600];
static QStringList sent_later;
#define TOMORROW_8 1700035200000ll
#define MONDAY_8 1700467200000ll
static int hal_keeps; /* 1 none, 2 the line ID2, 3 refused */
/* LINES SENT TO BOB, and how many go before one is refused; -1 for all. */
static QStringList sent_lines;
static int lines_before_refused = -1;
/* TYPING, sec 1785: the contacts listed with bob's key, what the view told the
 * node of this user's typing, whether bob is typing, and whether this user's
 * own message/typing is off. */
/* THE CREW, sec 2156: a group whose lines name this user, bob and somebody who
 * left; two of its members are called anna. How often its roster was asked. */
static int crew_on, crew_asked, crew_read, crew_two_bobs;
#define CREW_ID "c4e30000000000000000000000000000000000000000000000000000000000c4"
#define ZED "0570000000000000000000000000000000000000000000000000000000000000"
#define SELF "5e1f000000000000000000000000000000000000000000000000000000000005"
#define ANNA1 "a1a1000000000000000000000000000000000000000000000000000000000001"
#define ANNA2 "a2a2000000000000000000000000000000000000000000000000000000000002"
static int call_goes_on; /* one of the crew, without this user */
static int typing_contacts, bob_typing, typing_off, group_bob_typing;
/* A READING TOLD IN THE GROUP, sec 2046: this user's "dinner?" read by a
 * member, which moves no line and leaves the newest line's state as it was. */
static int family_read;
/* WHAT WAS LOOKED FOR IN THE OPEN CONVERSATION (sec 2143), a line each. */
static QStringList looked_for;
/* THE GROUP GIVEN ANOTHER NAME by an admin elsewhere (sec 2142). */
static int family_renamed;
/* THE CONTACTS SAID while a group's calls name who rang (sec 2054). */
static int group_callers;
static QStringList typing_said;
/* WHAT IS SENT OF A PICTURE, sec 1773: the bytes a put was given, from where. */
static int sends_to_look_at, pictures_whole;
/* A FILE WHOSE PATH ENDS SO is refused when put (sec 2036). */
static QByteArray put_refused;
/* WHY THE FILE STANDS STILL, as a node says it (sec 1998). */
static int file_stopped;
static QByteArray sent_bytes;
static QString sent_from, sent_names;

static QByteArray fixture(const char *name)
{
	QFile f(QStringLiteral("media/test/fixture/") + QString::fromUtf8(name));
	return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

/* Whether `file` still says where it was taken. */
static bool says_where(const QByteArray &file)
{
	return fzn_media_place_spans((const uint8_t *)file.constData(), (size_t)file.size(), nullptr, 0) != 0
	       && file.count('\0') != file.size();
}

/* PICTURES, sec 1767. pia sent, oldest first: a photograph here (a..), a BMP
 * named as one (b..), one not here of 3 MB (c..) and one of 9 MB (d..). */
static QByteArray picture_png, picture_bmp;
static QString pictures_fetched;
/* A CONNECTION PAID BY AMOUNT, sec 2400, and how each picture was asked for over it. */
static int on_mobile_data;
static const char *mine_name = "mine.jpg";
static QString metered_asked;
static int picture_arrived, pictures_off, picture_reads, bmp_reads;
#define PIC(c) c c c c c c c c
#define PIC_A PIC("aaaaaaaa")
#define PIC_B PIC("bbbbbbbb")
#define PIC_C PIC("cccccccc")
#define PIC_D PIC("dddddddd")

/* A READ OF A FILE, `get file REF OFFSET LENGTH PATH`, its root of the
 * characters `set` and the path absolute: REF is the root, the key and the
 * length run together (sec 2036). Read as `%64[set] %llu %llu %s`, the key
 * ran into the offset, the length became the path, and a file named `101`
 * was left in the test's working directory. */
static bool file_read(const char *line, const char *set, char root[65], unsigned long long *at,
                      unsigned long long *len, char path[512])
{
	char ref[160];
	int used = 0;

	if (strncmp(line, "get file ", 9))
		return false;
	if (sscanf(line + 9, "%159s %llu %llu %511s%n", ref, at, len, path, &used) != 4 || line[9 + used] != '\0' || path[0] != '/')
		return false;
	const size_t n = strlen(ref);
	if ((n != 64 && n != 144) || strspn(ref, set) < 64)
		return false;
	memcpy(root, ref, 64);
	root[64] = '\0';
	return true;
}

static size_t pictures_node(const char *line, char *reply, size_t cap)
{
	char root[65], path[512];
	unsigned long long at, len;

	if (!strcmp(line, "list message pia 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 " BOB ",pia," ID4 ",in,-,1700005900000,1700005900000,1,fzn:file/" PIC_D "/" PIC_D
		                        "/9000000%%20big.jpg " BOB ",pia," ID3 ",in,-,1700005800000,1700005800000,1,fzn:file/" PIC_C
		                        "/" PIC_C "/3000000%%20later.JPG " BOB ",pia," ID2
		                        ",in,-,1700005700000,1700005700000,1,fzn:file/" PIC_B "/" PIC_B "/%lld%%20drawing.png " BOB
		                        ",pia," ID1 ",in,-,1700005600000,1700005600000,1,fzn:file/" PIC_A "/" PIC_A
		                        "/%lld%%20beach.png\n",
		                        (long long)picture_bmp.size(), (long long)picture_png.size());
	/* FILES WITH WORDS, sec 2290, oldest last: bea's picture, here, its words with an escape in
	 * them; this user's own; one sent in answer to bea's; and the words of the second changed,
	 * by an edit that names another file besides, which counts for nothing. */
	if (!strcmp(line, "list message bea 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 " BOB ",bea," ID4 ",out,delivered,1700005900000,1700005900000,1,fzn:edit/" ID2
		                        "%%20fzn:file/" PIC_D "/" PIC_D "/5%%20other.jpg%%0athe%%20day%%20after " BOB ",bea," ID3
		                        ",out,delivered,1700005800000,1700005800000,1,fzn:reply/" ID1 "%%20fzn:file/" PIC_C "/" PIC_C
		                        "/2500000%%20map.pdf%%0ahere " BOB ",bea," ID2
		                        ",out,delivered,1700005700000,1700005700000,1,fzn:file/" PIC_C "/" PIC_C
		                        "/2500000%%20plan.pdf%%0athe%%20day%%20before " BOB ",bea," ID1
		                        ",in,-,1700005600000,1700005600000,1,fzn:file/" PIC_A "/" PIC_A
		                        "/%lld%%20lake.png%%0aus%%20at%%1b%%20the%%20lake%%0asee%%20https://example.org/a\n",
		                        (long long)picture_png.size());
	/* WHAT THIS USER SENT MIA FROM ANOTHER DEVICE, sec 2208: neither here. */
	if (!strcmp(line, "list message mia 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",mia," ID2 ",out,delivered,1700005900000,1700005900000,1,fzn:file/" PIC_D
		                        "/" PIC_D "/9000000%%20big.jpg " BOB ",mia," ID1
		                        ",out,delivered,1700005800000,1700005800000,1,fzn:file/" PIC_C "/" PIC_C
		                        "/3000000%%20%s\n", mine_name);
	/* VIC'S VIDEOS, the first here and the second not. */
	if (!strcmp(line, "list message vic 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",vic," ID2 ",in,-,1700005700000,1700005700000,1,fzn:file/" PIC_D "/" PIC_D
		                        "/9000000%%20later.mp4 " BOB ",vic," ID1
		                        ",in,-,1700005600000,1700005600000,1,fzn:file/" PIC_A "/" PIC_A "/900%%20holiday.MP4\n");
	if (!strcmp(line, "get schema message/pictures"))
		return (size_t)snprintf(reply, cap, "ok message/pictures,flag,estate+host,0,0,on,,lower,x\n");
	if (!strcmp(line, "get setting here message/pictures"))
		return (size_t)snprintf(reply, cap, pictures_off ? "ok host 0 off\n" : "ok absent\n");
	if (on_mobile_data && !strcmp(line, "get metered"))
		return (size_t)snprintf(reply, cap, "ok metered by=system system=yes program=unknown chosen=unknown wait limit=2097152 "
		                                    "waiting=1,3000000 there=0,0 asked=0\n");
	if (on_mobile_data && !strncmp(line, "set metered ", 12)) {
		metered_asked += QLatin1String(line + 12);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (on_mobile_data && !strcmp(line, "rrpc jobs"))
		return (size_t)snprintf(reply, cap, "ok waiting%%200%%203%%20leaves%%200%%20root=" PIC_C "%%20%s%%0a\n", mine_name);
	if (on_mobile_data && !strcmp(line, "get file " PIC_C))
		return (size_t)snprintf(reply, cap, "ok 0 3 3000000 fetching private 0\n");
	if (!strncmp(line, "fetch file " PIC_C, 75) || !strncmp(line, "fetch file " PIC_D, 75)) {
		if (on_mobile_data)
			metered_asked += QLatin1String(strstr(line, " itself") ? "itself," : "asked,");
		pictures_fetched += QLatin1Char(line[11]);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (file_read(line, "abcd", root, &at, &len, path)) {
		const QByteArray whole = root[0] == 'b' ? picture_bmp : picture_png;
		FILE *f = fopen(path, "wbx");
		picture_reads++;
		bmp_reads += root[0] == 'b';
		if (!f)
			return (size_t)snprintf(reply, cap, "error could not write\n");
		(void)fwrite(whole.constData() + at, 1, (size_t)len, f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (sscanf(line, "get file %64[a-d]", root) == 1 && strlen(root) == 64) {
		const size_t n = (size_t)(root[0] == 'b' ? picture_bmp : picture_png).size();
		if (root[0] == 'd' || (root[0] == 'c' && !picture_arrived))
			return (size_t)snprintf(reply, cap, "error not all here\n");
		return (size_t)snprintf(reply, cap, "ok 10 10 %zu whole private 0\n", n);
	}
	return 0;
}

/* PICTURES THAT ARE NOT SIMPLY DRAWN, sec 1999 (fuzzypickles' media walk,
 * items 9 to 11): what quinn sent, oldest first, each here whole -- by its
 * root's digit, 4 to 9. */
static QHash<char, QByteArray> pix_bytes;
static unsigned ola_fade;
static const char *pix_names[] = { "too.png", "wide.jpg", "cut.jpg", "moving.gif", "half.png", "huge.png" };
#define PIX_HUGE 30000000ll

static QByteArray pix_root(char c) { return QByteArray(64, c); }

static size_t pix_node(const char *line, char *reply, size_t cap)
{
	char root[65], path[512];
	unsigned long long at, len;

	if (!strcmp(line, "list message quinn 0")) {
		size_t n = (size_t)snprintf(reply, cap, "ok 0 6 0");
		for (int i = 5; i >= 0 && n < cap; i--) {
			const char c = (char)('4' + i);
			const long long size = c == '9' ? PIX_HUGE : (long long)pix_bytes.value(c).size();
			n += (size_t)snprintf(reply + n, cap - n, " " BOB ",quinn,%032d,in,-,%lld,%lld,1,fzn:file/%s/%s/%lld%%20%s", i + 1,
			                      1700005600000ll + i * 1000, 1700005600000ll + i * 1000, pix_root(c).constData(),
			                      pix_root(c).constData(), size, pix_names[i]);
		}
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	if (file_read(line, "456789", root, &at, &len, path)) {
		const QByteArray whole = pix_bytes.value(root[0]);
		FILE *f = fopen(path, "wbx");
		if (!f)
			return (size_t)snprintf(reply, cap, "error could not write\n");
		(void)fwrite(whole.constData() + at, 1, (size_t)len, f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (sscanf(line, "get file %64[4-9]", root) == 1 && strlen(root) == 64)
		return (size_t)snprintf(reply, cap, "ok 10 10 %lld whole private 0\n",
		                        root[0] == '9' ? PIX_HUGE : (long long)pix_bytes.value(root[0]).size());
	return 0;
}

/* A GIF OF `frames` FRAMES, 4 by 4, a tenth of a second each: Qt writes none.
 * Each frame's codes are 3 bits, a clear after every two, so its table never
 * grows past them. */
static QByteArray gif_of(int frames)
{
	QByteArray g("GIF89a");
	g += QByteArray::fromHex("04000400800000000000ff0000");
	g += QByteArray::fromHex("21ff0b") + "NETSCAPE2.0" + QByteArray::fromHex("0301000000");
	for (int i = 0; i < frames; i++) {
		QList<int> codes{ 4 };
		QByteArray data;
		unsigned acc = 0;
		int bits = 0;

		g += QByteArray::fromHex("21f904040a000000") + QByteArray::fromHex("2c000000000400040000");
		for (int p = 0; p < 16; p++) {
			codes << (i & 1);
			if (p % 2 == 1 && p < 15)
				codes << 4;
		}
		codes << 5;
		for (int c : codes) {
			acc |= (unsigned)c << bits;
			for (bits += 3; bits >= 8; bits -= 8, acc >>= 8)
				data += (char)(acc & 0xff);
		}
		if (bits)
			data += (char)(acc & 0xff);
		g += (char)2;
		g += (char)data.size();
		g += data;
		g += (char)0;
	}
	return g + ';';
}

/* A VOICE MESSAGE, sec 1768: what was put as a file, and zoe's conversation in
 * which it then came. */
static QByteArray voice_put;
static QString voice_path;
static int voice_fetched;
/* VOX'S, sec 2321: three that came one after another, one of this user's, one more that came, and
 * words; one of them taken back, and the files let go of here. */
static int vox_gone, vox_let_go;
#define PIC_E PIC("eeeeeeee")
/* UMA'S, sec 2360: one that came before whether it was heard was kept, one since, one of this user's
 * and two more that came. `uma_on` 2 a node of before, 3 one that does not take it. */
#define UMA_KEY "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
static int uma_on, uma_told;
static QByteArray uma_heard, uma_said;

static size_t uma_node(const char *line, char *reply, size_t cap)
{
	if (!uma_on)
		return 0;
	if (!strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 uma," UMA_KEY "\n");
	if (!strcmp(line, "list message uma 0") || !strcmp(line, "list message " UMA_KEY " 0")) {
		size_t n = (size_t)snprintf(reply, cap, "ok 0 5 0");
		for (int i = 5; i >= 1; i--)
			n += (size_t)snprintf(reply + n, cap - n,
			                      " " UMA_KEY ",uma,%s,%s,%s%d0000,%s%d0000,1,fzn:file/" PIC_E "/" PIC_E "/%lld%%20voice-12s.opus",
			                      QByteArray(32, (char)('0' + i)).constData(), i == 3 ? "out,delivered" : "in,read",
			                      i == 1 ? "17000056" : "17988481", i, i == 1 ? "17000056" : "17988481", i,
			                      (long long)voice_put.size());
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	if (!strncmp(line, "list message heard " UMA_KEY " ", 19 + 65)) {
		QByteArray of;
		if (uma_on == 2)
			return (size_t)snprintf(reply, cap, "malformed list message [WHO] [FROM]\n");
		for (const QByteArray &id : QByteArray(line + 19 + 65).split(' '))
			if (uma_heard.contains(id))
				of += " " + id;
		return (size_t)snprintf(reply, cap, "ok%s\n", of.constData());
	}
	if (!strncmp(line, "set message ", 12) && strstr(line, " heard ")) {
		uma_told++;
		uma_said = line;
		if (uma_on == 3)
			return (size_t)snprintf(reply, cap, "error not now\n");
		uma_heard += " " + QByteArray(strstr(line, " heard ") + 7);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	return 0;
}

static size_t voice_node(const char *line, char *reply, size_t cap)
{
	unsigned long long at, len;
	char root[65], path[512];

	if (!strncmp(line, "put file ", 9) && strstr(line, "/voice-")) {
		QFile f(QString::fromUtf8(line + 9));
		voice_path = f.fileName();
		if (f.open(QIODevice::ReadOnly))
			voice_put = f.readAll();
		return (size_t)snprintf(reply, cap, "ok " FILE_ROOT FILE_KEY "0000000000001000 private\n");
	}
	if (!strcmp(line, "list message zoe 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 1 0 " BOB ",zoe," ID1 ",in,-,1700005600000,1700005600000,1,fzn:file/" PIC_E "/" PIC_E
		                        "/%lld%%20voice-2s.opus\n",
		                        (long long)voice_put.size());
	if (!strcmp(line, "list message vox 0")) {
		size_t n = (size_t)snprintf(reply, cap, "ok 0 %d 0 " BOB ",vox," ID6 ",in,read,1700005660000,1700005660000,1,so%%20there",
		                            vox_gone ? 5 : 6);
		for (int i = 5; i >= 1; i--)
			if (i != vox_gone)
				n += (size_t)snprintf(reply + n, cap - n,
				                      " " BOB ",vox,%s,%s,17000056%d0000,17000056%d0000,1,fzn:file/" PIC_E "/" PIC_E
				                      "/%lld%%20voice-12s.opus",
				                      QByteArray(32, (char)('0' + i)).constData(), i == 4 ? "out,delivered" : "in,read", i, i,
				                      (long long)voice_put.size());
		return n + (size_t)snprintf(reply + n, cap - n, "\n");
	}
	if (vox_let_go && (!strcmp(line, "get file " PIC_E) || file_read(line, "e", root, &at, &len, path)))
		return (size_t)snprintf(reply, cap, "error not all here\n");
	if (!strncmp(line, "fetch file " PIC_E, 75)) {
		voice_fetched++;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "get file " PIC_E))
		return voice_fetched ? (size_t)snprintf(reply, cap, "ok 10 10 %lld whole private 0\n", (long long)voice_put.size())
		                     : (size_t)snprintf(reply, cap, "error not all here\n");
	if (file_read(line, "e", root, &at, &len, path)) {
		FILE *f = fopen(path, "wbx");
		if (!f)
			return (size_t)snprintf(reply, cap, "error could not write\n");
		(void)fwrite(voice_put.constData() + at, 1, (size_t)len, f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok whole\n");
	}
	return 0;
}

static void pictures_settle(int ms)
{
	QElapsedTimer t;

	t.start();
	while (t.elapsed() < ms)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
}

/* UNTIL IT IS SO, half a minute at the most: how long a loaded machine takes is
 * no fault of the view's. */
static bool pictures_until(const std::function<bool()> &so, int within_ms = 30000)
{
	QElapsedTimer t;

	t.start();
	while (!so() && t.elapsed() < within_ms)
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
	return so();
}

/* A YEAR'S CONVERSATION, sec 2006: deb said DEB_LINES, listed twenty a
 * page as the node lists them, newest first, each FROM asked kept. */
#define DEB_LINES 450
static QStringList deb_asked;
static int deb_voice; /* whether the hundred and second line is a voice message */

static size_t deb_node(const char *line, char *reply, size_t cap)
{
	unsigned from = 0;
	int used = 0;

	if (sscanf(line, "list message deb %u%n", &from, &used) != 1 || line[used] != '\0')
		return 0;
	deb_asked << QString::number(from);
	const unsigned shown = from >= DEB_LINES ? 0u : (DEB_LINES - from < 20u ? DEB_LINES - from : 20u);
	size_t at = (size_t)snprintf(reply, cap, "ok %u %u %d", from, shown, from + shown < DEB_LINES);
	for (unsigned i = 0; i < shown && at < cap; i++) {
		const unsigned k = DEB_LINES - 1u - from - i;

		if (deb_voice && k == 101u) {
			at += (size_t)snprintf(reply + at, cap - at,
			                       " " BOB ",deb,%032x,in,read,%llu,%llu,1,fzn:file/" PIC("eeeeeeee") "/" PIC("eeeeeeee")
			                       "/%lld%%20voice-12s.opus",
			                       k + 1u, 1700000000000ull + (unsigned long long)k * 1000ull, 1700000000000ull + (unsigned long long)k * 1000ull,
			                       (long long)voice_put.size());
			continue;
		}
		at += (size_t)snprintf(reply + at, cap - at, " " BOB ",deb,%032x,%s,read,%llu,%llu,1,deb%%20line%%20%u", k + 1u,
		                       k % 2u ? "in" : "out", 1700000000000ull + (unsigned long long)k * 1000ull,
		                       1700000000000ull + (unsigned long long)k * 1000ull, k);
	}
	return at + (size_t)snprintf(reply + at, cap - at, "\n");
}

/* UNA'S CONVERSATION, sec 2154: `una_n` lines, one each `una_step_s` up to NOW,
 * the `una_unread` newest unread until a line is marked read; those past
 * `una_said` came later, and the last of those this user's where `una_out`. */
static unsigned una_n = 40, una_unread, una_step_s = 3u * 3600u, una_said = 40, una_out;
/* THOSE LET GO, sec 2158, here or on another device: listed no more. */
static QSet<unsigned> una_gone;
/* THE FURTHEST BACK a page of hers was asked from. */
static unsigned una_back;

static size_t una_node(const char *line, char *reply, size_t cap)
{
	unsigned from = 0;
	int used = 0;

	if (!strcmp(line, "get message una unread"))
		return (size_t)snprintf(reply, cap, "ok %u 0\n", una_unread);
	if (!strncmp(line, "set message una read ", 21)) {
		una_unread = 0;
		return 0;
	}
	if (sscanf(line, "remove message una here in %x%n", &from, &used) == 1 && line[used] == '\0') {
		una_gone.insert(from);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (sscanf(line, "list message una %u%n", &from, &used) != 1 || line[used] != '\0')
		return 0;
	una_back = qMax(una_back, from);
	QVector<unsigned> left;
	for (unsigned k = una_n; k > 0; k--)
		if (!una_gone.contains(k))
			left << k;
	const unsigned n = (unsigned)left.size(), shown = from >= n ? 0u : (n - from < 50u ? n - from : 50u);
	size_t at = (size_t)snprintf(reply, cap, "ok %u %u %d", from, shown, from + shown < n);
	for (unsigned i = 0; i < shown && at < cap; i++) {
		const unsigned k = left[(int)(from + i)]; /* 1 the oldest */
		const unsigned long long when = (NOW - (unsigned long long)(una_said - (k > una_said ? una_said : k)) * una_step_s) * 1000ull + k;

		at += (size_t)snprintf(reply + at, cap - at, " " BOB ",una,%032x,%s,read,%llu,%llu,1,una%%20line%%20%u", k,
		                       una_out && k == una_n ? "out" : "in", when, when, k);
	}
	return at + (size_t)snprintf(reply + at, cap - at, "\n");
}

/* THE FROMS A PAGE OF 200 ASKS, twenty lines each, from `first` to `end`;
 * and with the newest line asked after, as a refill's mark of what it
 * shows, where `newest`. */
static QStringList deb_pages(unsigned first, unsigned end, bool newest = false)
{
	QStringList out;

	for (unsigned f = first; f < end; f += 20u)
		out << QString::number(f);
	if (newest)
		out << QStringLiteral("0");
	return out;
}

/* WHO GOES BY WHICH NAME, sec 2162, where a test is about what is typed to whom:
 * a name and the first two digits of a key. */
static QList<QPair<QByteArray, QByteArray>> people;
static const QList<QPair<QByteArray, QByteArray>> EVERYBODY = { { "bob", "b0" }, { "dan", "da" }, { "eve", "e5" },
	                                                        { "fay", "fa" }, { "hal", "4a" }, { "ivy", "17" } };
static int people_silent;

static QByteArray key_at(const QByteArray &two) { return two.repeated(32); }
static QByteArray kept_at(const QByteArray &name)
{
	for (const auto &p : EVERYBODY)
		if (p.first == name)
			return "chat/" + key_at(p.second);
	return QByteArray();
}

static size_t people_answer(char *reply, size_t cap)
{
	size_t n = (size_t)snprintf(reply, cap, "ok %d 0", (int)people.size());

	for (const auto &p : people)
		n += (size_t)snprintf(reply + n, cap - n, " %s,%s", p.first.constData(), key_at(p.second).constData());
	return n + (size_t)snprintf(reply + n, cap - n, "\n");
}

/* EACH LINE SENT OR DELETED, in order, while several are (sec 2274). */
static QStringList asked_of_lines;
/* A NODE THAT KNOWS OF LINES PINNED, sec 2277: `id` the one, empty for none. */
static struct pinning {
	QByteArray id, text, asked_of;
	int asked = 0;
} pinning;

/* ONE CONTACT INTRODUCED TO ANOTHER, sec 2284: 1 gil nobody here knows, 2 asked, 3 asked and
 * run out, 4 a contact. */
#define MIA "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a"
#define DANS "7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d"
#define GIL "616161616161616161616161616161616161616161616161616161616161616a"
static int meeting;

static int pinning_node(void *others, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	static uint8_t body[600], out[620];
	uint32_t body_len = 0, out_len = 0, n = 0;
	const bool ours = len > 3u && msg[0] == FZN_CMD_MESSAGES && msg[1] == FZN_MESSAGES_LOCAL_OP_PIN;
	size_t used = 0;

	/* WHAT IS NO PIN'S, answered by a node with people in it, where one is given. */
	if (!ours && others)
		return picture_node::answer(others, msg, len, reply, cap, reply_len);
	if (ours) {
		pinning.asked++;
		pinning.asked_of = QByteArray((const char *)msg + 3, (int)len - 3);
	}
	if (ours && !pinning.id.isEmpty()
	    && fzn_messages_local_pin_row_build(body, sizeof body, (const uint8_t *)pinning.id.constData(), 0u, 1700005900000ull,
	                                        (const uint8_t *)pinning.text.constData(), (uint32_t)pinning.text.size(), &body_len)
	               == SITU_OK
	    && fzn_messages_local_message_build_pin_row(out, sizeof out, FZN_CMD_MESSAGES, body, body_len, &out_len) == SITU_OK
	    && out_len + 2u < cap) {
		reply[used++] = (uint8_t)(out_len >> 8);
		reply[used++] = (uint8_t)out_len;
		memcpy(reply + used, out, out_len);
		used += out_len;
	}
	n = (uint32_t)fzn_status_write(out, sizeof out, ours ? FZN_STATUS_OK : FZN_STATUS_MALFORMED, nullptr);
	reply[used++] = (uint8_t)(n >> 8);
	reply[used++] = (uint8_t)n;
	memcpy(reply + used, out, n);
	*reply_len = used + n;
	return 0;
}

/* TWO CONTACTS CALLED anna IN ONE GROUP, sec 2411, from a node that says whose key wrote each
 * line: newest first, each of the two reacts to the first line, which one wrote and the other
 * tries to edit, as the poll both vote in. What is no such ask is answered with people in it. */
static bool annas_alike; /* the second's key begins as the first's */
static int annas_node(void *people, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	static const struct {
		const char *by, *id, *text;
	} LINES[] = {
		{ ANNA2, "99000000000000000000000000000000", "fzn:vote/" ID3 " 2" },
		{ ANNA1, "98000000000000000000000000000000", "fzn:vote/" ID3 " 1" },
		{ ANNA2, "97000000000000000000000000000000", "fzn:react/" ID1 " wow" },
		{ ANNA1, "96000000000000000000000000000000", "fzn:react/" ID1 " ha" },
		{ ANNA2, "95000000000000000000000000000000", "fzn:edit/" ID1 " never said" },
		{ ANNA1, ID3, "fzn:poll/one Tea?\nyes\nno" },
		{ ANNA2, ID2, "from the other" },
		{ ANNA1, ID1, "from the one" },
	};
	static uint8_t body[600], out[620], at[64];
	uint32_t body_len = 0, out_len = 0, at_len = 0;
	size_t used = 0;
	const uint8_t none[32] = { 0 };
	const auto put = [&](bool built) {
		if (!built || used + out_len + 2u > cap)
			return;
		reply[used++] = (uint8_t)(out_len >> 8);
		reply[used++] = (uint8_t)out_len;
		memcpy(reply + used, out, out_len);
		used += out_len;
	};

	if (len < 2u || msg[0] != FZN_CMD_MESSAGES || msg[1] != FZN_MESSAGES_LOCAL_OP_LINES_BY)
		return picture_node::answer(people, msg, len, reply, cap, reply_len);
	const QByteArray group = QByteArray::fromHex(CREW_ID);
	uint64_t when = 1700005900000ull;
	for (const auto &l : LINES) {
		const QByteArray key = QByteArray::fromHex(annas_alike && !strcmp(l.by, ANNA2) ? "a1a1b2" + QByteArray(l.by).mid(6) : QByteArray(l.by)), id = QByteArray::fromHex(l.id);
		/* ONE BLOCKED is named by the digits of their key, as the node names them (sec 2297). */
		const QByteArray name = static_cast<picture_node *>(people)->blocked.contains(key) ? key.left(8).toHex() : QByteArray("anna");

		put(fzn_messages_local_writer_row_build(body, sizeof body, (const uint8_t *)key.constData(), &body_len) == SITU_OK
		    && fzn_messages_local_message_build_writer_row(out, sizeof out, FZN_CMD_MESSAGES, body, body_len, &out_len) == SITU_OK);
		put(fzn_messages_local_line_row_build(body, sizeof body, (const uint8_t *)group.constData(), (const uint8_t *)id.constData(), 1, 0, 0,
		                                      1, when, when, (const uint8_t *)"crew", 4, (const uint8_t *)name.constData(),
		                                      (uint32_t)name.size(), (const uint8_t *)l.text, (uint32_t)strlen(l.text), 0, &body_len)
		            == SITU_OK
		    && fzn_messages_local_message_build_line_row(out, sizeof out, FZN_CMD_MESSAGES, body, body_len, &out_len) == SITU_OK);
		when -= 10000u;
	}
	put(fzn_messages_local_place_build(at, sizeof at, 2, 0, none, 0, &at_len) == SITU_OK
	    && fzn_messages_local_place_row_build(body, sizeof body, at, at_len, 0, &body_len) == SITU_OK
	    && fzn_messages_local_message_build_place_row(out, sizeof out, FZN_CMD_MESSAGES, body, body_len, &out_len) == SITU_OK);
	out_len = (uint32_t)fzn_status_write(out, sizeof out, FZN_STATUS_OK, nullptr);
	put(true);
	*reply_len = used;
	return 0;
}

static bool ask_lines;

/* THE SCRIPTED PEOPLE WHO WRITE HEBREW AND ARABIC, sec 2370, and nothing else. */
static size_t hebrew_or_none(void *, const char *line, char *reply, size_t cap)
{
	const size_t n = hebrew_node(line, reply, cap);

	return n ? n : (size_t)snprintf(reply, cap, "error unknown verb\n");
}

static bool bob_checked;

/* A LINE ANSWERED WITH A REFUSAL, by how it begins. */
static const char *refuse_line;

static size_t node(void *ctx, const char *line, char *reply, size_t cap)
{
	if (ask_lines && refuse_line && !strncmp(line, refuse_line, strlen(refuse_line))) {
		asked_of_lines << line;
		return (size_t)snprintf(reply, cap, "error no line here has that id\n");
	}
	/* WHOM THIS USER COMPARED NUMBERS WITH, sec 2410. */
	if (!strncmp(line, "get contact-check ", 18))
		return (size_t)snprintf(reply, cap, "ok 012345678901234567890123456789012345678901234567890123456789 %s\n",
		                        bob_checked && !strcmp(line + 18, BOB) ? "1797000000" : "0");
	if (ask_lines && (!strncmp(line, "add message ", 12) || !strncmp(line, "remove message ", 15)))
		asked_of_lines << QString::fromUtf8(line);
	if (!strcmp(line, "list contact 0") && people_silent)
		return 0;
	if (!strcmp(line, "list contact 0") && !people.isEmpty())
		return people_answer(reply, cap);
	if (draft_unanswered(line))
		return 0;
	if (const size_t n = draft_answer(line, reply, cap))
		return n;
	if (const size_t n = deb_node(line, reply, cap))
		return n;
	if (const size_t n = una_node(line, reply, cap))
		return n;
	/* ROT SAID THIRTY LINES, more than a phone's screen holds (fuzzypickles'
	 * Android walk, item 9). */
	if (!strcmp(line, "list message rot 0")) {
		size_t at = (size_t)snprintf(reply, cap, "ok 0 30 0");
		for (int i = 30; i >= 1 && at < cap; i--)
			at += (size_t)snprintf(reply + at, cap - at,
			                       " " BOB ",rot,%032x,in,read,%llu,%llu,1,line%%20number%%20%d%%20of%%20thirty", i,
			                       1700000000000ull + (unsigned long long)i * 60000ull,
			                       1700000000000ull + (unsigned long long)i * 60000ull, i);
		return at + (size_t)snprintf(reply + at, cap - at, "\n");
	}
	/* A NODE BEFORE THE QUEUE (sec 1709): a file put in one request,
	 * which these checks read. */
	if (!strncmp(line, "add put ", 8)) {
		if (!held_put)
			return (size_t)snprintf(reply, cap, "error unknown verb\n");
		return (size_t)snprintf(reply, cap, "ok 77\n");
	}
	/* AN ADD HELD RUNNING until stopped, its cancel kept (sec 1710). */
	if (held_put && !strcmp(line, "get put 77"))
		return (size_t)snprintf(reply, cap, "ok running 2 10 x\n");
	if (held_put && !strcmp(line, "remove put 77")) {
		put_cancelled = 1;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* THE MAIN RENDITION, which the log draws at 128 px (sec 1295). */
	static const char DRAW[] = "get sticker " DAN_PACK " 7 main ";
	(void)ctx;
	if (silent)
		return 0;
	/* THE STICKER'S ART: a PNG written where asked. */
	if (!strncmp(line, DRAW, sizeof DRAW - 1)) {
		QImage one(1, 1, QImage::Format_ARGB32);
		art_asked++;
		/* THE PACK NOT COME YET (sec 1534). */
		if (art_away)
			return (size_t)snprintf(reply, cap, "error not here\n");
		one.fill(Qt::red);
		if (!one.save(QString::fromUtf8(line + sizeof DRAW - 1), "PNG"))
			return (size_t)snprintf(reply, cap, "error could not write\n");
		return (size_t)snprintf(reply, cap, "ok 4 1 1\n");
	}
	/* THE PACK'S STICKERS AND THEIR BOXES, read once for a sticker sent
	 * with words (sec 1295): sticker 7, a message sticker with a box. */
	if (!strncmp(line, "list sticker " DAN_PACK, 13 + 144)) {
		boxes_asked++;
		return (size_t)snprintf(reply, cap, "ok 4 0 7,5,0,waving,20,8,8,48,16,FFFFFFC0,000000FF,0,128,128 "
		                                    "9,2,5,dancing,0,0,0,0,0,00000000,00000000,0,128,128 "
		                                    "11,3,0,fireworks,0,0,0,0,0,00000000,00000000,0,128,128 "
		                                    "12,4,0,confetti,0,0,0,0,0,00000000,00000000,0,128,128\n");
	}
	/* STICKER 7 IS NO POP-UP ONE, though a node draws its nearest art for
	 * any role asked: so a log that popped it up would show it (sec 1302). */
	if (!strncmp(line, "get sticker " DAN_PACK " 7 popup ", 12 + 144 + 9)) {
		QImage one(4, 4, QImage::Format_ARGB32);
		one.fill(Qt::red);
		return one.save(QString::fromUtf8(line + 12 + 144 + 9), "PNG") ? (size_t)snprintf(reply, cap, "ok 4 4 4\n")
		                                                             : (size_t)snprintf(reply, cap, "error no\n");
	}
	/* STICKER 11 IS A POP-UP ONE: its pop-up art a PNG (sec 1302). */
	if (!strncmp(line, "get sticker " DAN_PACK " 11 popup ", 12 + 144 + 10)) {
		QImage one(4, 4, QImage::Format_ARGB32);
		one.fill(Qt::green);
		popups_asked++;
		return one.save(QString::fromUtf8(line + 12 + 144 + 10), "PNG") ? (size_t)snprintf(reply, cap, "ok 4 4 4\n")
		                                                              : (size_t)snprintf(reply, cap, "error no\n");
	}
	/* STICKER 12 IS AN EFFECT ONE: its art a blue PNG (sec 1315). */
	if (!strncmp(line, "get sticker " DAN_PACK " 12 popup ", 12 + 144 + 10)) {
		QImage one(4, 4, QImage::Format_ARGB32);
		one.fill(Qt::blue);
		return one.save(QString::fromUtf8(line + 12 + 144 + 10), "PNG") ? (size_t)snprintf(reply, cap, "ok 4 4 4\n")
		                                                              : (size_t)snprintf(reply, cap, "error no\n");
	}
	if (!strcmp(line, "list message jon 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 3 0 " BOB ",jon," ID3 ",in,-,1700006000000,1700006000000,1,"
		                        "fzn:sticker/%064d/%064d/1000/12%%20confetti " BOB ",jon," ID2
		                        ",in,-,1700005900000,1700005900000,1,"
		                        "fzn:sticker/%064d/%064d/1000/11%%20fireworks " BOB ",jon," ID1
		                        ",in,-,1700005800000,1700005800000,1,"
		                        "fzn:sticker/%064d/%064d/1000/7%%20waving\n",
		                        1, 2, 1, 2, 1, 2);
	/* STICKER 7 HAS NO SOUND, and is never asked for one (sec 1301). */
	if (!strncmp(line, "get sticker " DAN_PACK " 7 sound ", 12 + 144 + 9)) {
		silent_asked++;
		return (size_t)snprintf(reply, cap, "error that sticker has no sound\n");
	}
	/* STICKER 9'S SOUND, flagged in its row (sec 1301). */
	if (!strncmp(line, "get sticker " DAN_PACK " 9 sound ", 12 + 144 + 9)) {
		FILE *f = fopen(line + 12 + 144 + 9, "wbx");
		sounds_written++;
		if (!f || fwrite("OggS!", 1, 5, f) != 5) {
			if (f)
				fclose(f);
			return (size_t)snprintf(reply, cap, "error could not write\n");
		}
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 5\n");
	}
	/* KIM SENT DAN'S STICKER 13, AN APNG of two frames, red then green (sec
	 * 1322): its art those bytes, built by hand. */
	if (!strncmp(line, "get sticker " DAN_PACK " 13 main ", 12 + 144 + 9)) {
		static const char APNG[] =
		        "\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x01\x00\x00"
		        "\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x08\x61\x63\x54\x4c\x00\x00\x00"
		        "\x02\x00\x00\x00\x00\xf3\x8d\x93\x70\x00\x00\x00\x1a\x66\x63\x54\x4c\x00\x00\x00\x00\x00"
		        "\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x0a\x00\x00\x5a"
		        "\x7f\x30\xd0\x00\x00\x00\x0d\x49\x44\x41\x54\x78\x9c\x63\xf8\xcf\xc0\xf0\x1f\x00\x05\x00"
		        "\x01\xff\x89\x99\x3d\x1d\x00\x00\x00\x1a\x66\x63\x54\x4c\x00\x00\x00\x01\x00\x00\x00\x01"
		        "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x0a\x00\x00\xc1\x0c\xda\x04"
		        "\x00\x00\x00\x11\x66\x64\x41\x54\x00\x00\x00\x02\x78\x9c\x63\x60\xf8\xcf\xf0\x1f\x00\x04"
		        "\x01\x01\xff\x62\xe7\xe9\x9c\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";
		FILE *f = fopen(line + 12 + 144 + 9, "wbx");
		if (!f || fwrite(APNG, 1, sizeof APNG - 1, f) != sizeof APNG - 1) {
			if (f)
				fclose(f);
			return (size_t)snprintf(reply, cap, "error could not write\n");
		}
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 2 1 1\n");
	}
	/* NED'S LINES ARE REFUSED (sec 2015). */
	if (!strcmp(line, "list message ned 0"))
		return (size_t)snprintf(reply, cap, "error ned is not a contact\n");
	/* OLI WAS SENT A CARD, pasted: one word wider than any phone (sec 2015),
	 * and a short line after it. */
	if (!strcmp(line, "list message oli 0")) {
		size_t at = (size_t)snprintf(reply, cap, "ok 0 2 0 " BOB ",oli," ID2 ",out,delivered,1700005800000,"
		                                          "1700005800000,1,short " BOB ",oli," ID1 ",out,delivered,"
		                                          "1700005700000,1700005700000,1,");
		for (int i = 0; i < 160 && at < cap; i++)
			reply[at++] = (char)('a' + i % 26);
		return at + (size_t)snprintf(reply + at, cap - at, "\n");
	}
	if (!strcmp(line, "list message kim 0") && kim_line_gone)
		return (size_t)snprintf(reply, cap, "ok 0 1 0 " BOB ",kim," ID2 ",in,read,1700005700000,1700005700000,1,lunch\n");
	if (!strcmp(line, "list message kim 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 1 0 " BOB ",kim," ID1 ",in,-,1700005800000,1700005800000,1,"
		                        "fzn:sticker/%064d/%064d/1000/13%%20blinking\n",
		                        1, 2);
	/* IKE SENT DAN'S STICKER 9, A LOTTIE ONE, sec 1300: its art the JSON. */
	if (!strncmp(line, "get sticker " DAN_PACK " 9 main ", 12 + 144 + 8)) {
		static const char LOTTIE[] =
		        "{\"v\":\"5.7.4\",\"fr\":30,\"ip\":0,\"op\":30,\"w\":100,\"h\":100,\"nm\":\"t\",\"ddd\":0,"
		        "\"assets\":[],\"layers\":[{\"ddd\":0,\"ind\":1,\"ty\":4,\"nm\":\"r\",\"sr\":1,"
		        "\"ks\":{\"o\":{\"a\":0,\"k\":100},\"r\":{\"a\":0,\"k\":0},\"p\":{\"a\":0,\"k\":[50,50,0]},"
		        "\"a\":{\"a\":0,\"k\":[0,0,0]},\"s\":{\"a\":0,\"k\":[100,100,100]}},\"ao\":0,"
		        "\"shapes\":[{\"ty\":\"rc\",\"d\":1,\"s\":{\"a\":0,\"k\":[80,80]},\"p\":{\"a\":0,\"k\":[0,0]},"
		        "\"r\":{\"a\":0,\"k\":0},\"nm\":\"rect\"},{\"ty\":\"fl\",\"c\":{\"a\":0,\"k\":[1,0,0,1]},"
		        "\"o\":{\"a\":0,\"k\":100},\"r\":1,\"nm\":\"fill\"}],\"ip\":0,\"op\":30,\"st\":0,\"bm\":0}]}";
		FILE *f = fopen(line + 12 + 144 + 8, "wbx");
		if (!f || fwrite(LOTTIE, 1, sizeof LOTTIE - 1, f) != sizeof LOTTIE - 1) {
			if (f)
				fclose(f);
			return (size_t)snprintf(reply, cap, "error could not write\n");
		}
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 1 100 100\n");
	}
	if (!strcmp(line, "list message ike 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",ike," ID2 ",in,-,1700005900000,1700005900000,1,"
		                        "fzn:sticker/%064d/%064d/1000/9%%20dancing " BOB ",ike," ID1
		                        ",in,-,1700005800000,1700005800000,1,"
		                        "fzn:sticker/%064d/%064d/1000/7%%20waving\n",
		                        1, 2, 1, 2);
	/* GUS SENT DAN'S STICKER WITH WORDS: "hi there" in its box. */
	if (!strcmp(line, "list message gus 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",gus," ID2 ",in,-,1700005900000,1700005900000,1,"
		                        "fzn:sticker/%064d/%064d/1000/7:bye%%2520now%%20waving " BOB ",gus," ID1
		                        ",in,-,1700005800000,1700005800000,1,"
		                        "fzn:sticker/%064d/%064d/1000/7:hi%%2520there%%20waving\n",
		                        1, 2, 1, 2);
	/* A STICKER THAT ANSWERS "where shall we eat", sec 1321: asked with the
	 * line answered as its context, escaped, before a word is typed. */
	if (!strcmp(line, "list sticker answer where%20shall%20we%20eat "))
		return (size_t)snprintf(reply, cap, "ok 1 0 %064d,9,200,eating\n", 1);
	/* A KEPT STICKER FOR "see you", sec 1272; nothing for anything else. */
	if (!strcmp(line, "list sticker match see you"))
		return (size_t)snprintf(reply, cap, "ok 1 0 %064d,7,250,waving\n", 1);
	if (!strncmp(line, "list sticker match ", 19))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	{
		char ask_ref[96], ask_draw[96];
		snprintf(ask_ref, sizeof ask_ref, "get sticker %064d 7", 1);
		snprintf(ask_draw, sizeof ask_draw, "get sticker %064d 7 thumb ", 1);
		if (!strcmp(line, ask_ref))
			return (size_t)snprintf(reply, cap, "ok fzn:sticker/%064d/%064d/1000/7 waving\n", 1, 2);
		/* WAVING WITH WORDS (sec 1536). */
		snprintf(ask_ref, sizeof ask_ref, "get sticker %064d 7 text see%%20you", 1);
		if (!strcmp(line, ask_ref))
			return (size_t)snprintf(reply, cap, "ok fzn:sticker/%064d/%064d/1000/7:see%%20you\n", 1, 2);
		/* THE STICKER THAT ANSWERS, sent while replying (sec 1527). */
		snprintf(ask_ref, sizeof ask_ref, "get sticker %064d 9", 1);
		if (!strcmp(line, ask_ref))
			return (size_t)snprintf(reply, cap, "ok fzn:sticker/%064d/%064d/1000/9 eating\n", 1, 2);
		snprintf(ask_ref, sizeof ask_ref, "get sticker %064d 7", 1);
		if (!strncmp(line, ask_draw, strlen(ask_draw))) {
			QImage one(1, 1, QImage::Format_ARGB32);
			one.fill(Qt::blue);
			return one.save(QString::fromUtf8(line + strlen(ask_draw)), "PNG")
			               ? (size_t)snprintf(reply, cap, "ok 4 1 1\n")
			               : (size_t)snprintf(reply, cap, "error could not write\n");
		}
	}
	/* THE PACKS KEPT: dan's, when it is (sec 1534). */
	if (!strcmp(line, "list sticker 0"))
		return dan_pack_kept ? (size_t)snprintf(reply, cap, "ok 1 0 %064d,1000,dan%%27s,1,estate\n", 1)
		                     : (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (!strcmp(line, "add sticker " DAN_PACK)) {
		snprintf(last_keep, sizeof last_keep, "%s", line);
		return (size_t)snprintf(reply, cap, "ok %064d\n", 5);
	}
	/* NEWEST FIRST, as the node lists them: this user's "ok" at 23:52,
	 * bob's escape at 23:51, this user's line at 23:50, and bob's hello the
	 * day before. */
	/* AND A NEW LINE FROM BOB, when it has come (sec 1522). */
	/* SOMEBODY INTRODUCED, sec 2284: gil by bob, and dan by this user. */
	if (meeting && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, meeting > 1 ? "ok 4 0 bob," BOB " mia," MIA " dan," DANS " Gil," GIL "\n"
		                                                : "ok 3 0 bob," BOB " mia," MIA " dan," DANS "\n");
	if (meeting && !strncmp(line, "list asked", 10))
		return (size_t)snprintf(reply, cap, meeting == 2 ? "ok 1 " GIL ",1700600000\n" : meeting == 3 ? "ok 1 " GIL ",1600000000\n" : "ok 0\n");
	if (meeting && !strcmp(line, "list message bob 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",bob," ID2 ",out,read,1700005960000,1700005960000,1,fzn:person/" DANS "%%20dan "
		                        BOB ",bob," ID1 ",in,read,1700005900000,1700005900000,1,fzn:person/" GIL "%%20Gil%%20H\n");
	if (!strcmp(line, "list message bob 0") && bob_more == 3)
		return (size_t)snprintf(reply, cap,
		                        "ok 0 6 0 " BOB ",bob," ID6 ",in,-,1700005980000,1700005980000,1,or%%20not "
		                        BOB ",bob," ID5 ",in,-,1700005970000,1700005970000,1,are%%20you%%20there "
		                        BOB ",bob," ID4 ",out,not-delivered,1700005960000,"
		                        "1700005960000,1,ok " BOB ",bob," ID3 ",in,read,1700005900000,1700005900000,1,"
		                        "see%%20you%%1b[2J " BOB ",bob," ID2 ",out,delivered,1700005800000,"
		                        "1700005800000,1,on%%20my%%20way " BOB ",bob," ID1 ",in,read,"
		                        "1699900000000,1699900000000,1,hello\n");
	if (!strcmp(line, "list message bob 0") && bob_more)
		return (size_t)snprintf(reply, cap,
		                        "ok 0 5 0 " BOB ",bob," ID5 ",in,-,1700005970000,1700005970000,%s "
		                        BOB ",bob," ID4 ",out,-,1700005960000,"
		                        "1700005960000,1,ok " BOB ",bob," ID3 ",in,read,1700005900000,1700005900000,1,"
		                        "see%%20you%%1b[2J " BOB ",bob," ID2 ",out,delivered,1700005800000,"
		                        "1700005800000,1,on%%20my%%20way " BOB ",bob," ID1 ",in,read,"
		                        "1699900000000,1699900000000,1,hello\n", bob_more == 2 ? "0," : "1,are%20you%20there");
	if (!strcmp(line, "list message bob 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 " BOB ",bob," ID4 ",out,%s,1700005960000,"
		                        "1700005960000,1,ok " BOB ",bob," ID3 ",in,read,1700005900000,1700005900000,1,"
		                        "see%%20you%%1b[2J " BOB ",bob," ID2 ",out,delivered,1700005800000,"
		                        "1700005800000,1,on%%20my%%20way " BOB ",bob," ID1 ",in,read,"
		                        "1699900000000,1699900000000,1,hello\n",
		                        ok_delivered ? "delivered" : "-");
	/* BOB'S CALLS, newest first (sec 1255): this user's video call to him
	 * at 23:53, 4:12 long, and one from him at 23:50 nobody answered. */
	if (!strcmp(line, "list call history bob") && bob_call_more)
		return (size_t)snprintf(reply, cap, "ok 3 c1c2c3c4c5c6c7c8,in,1,answered,1700006000,61 "
		                                    "b1b2b3b4b5b6b7b8,out,3,answered,1700005990,252 "
		                                    "a1a2a3a4a5a6a7a8,in,1,missed,1700005850,0\n");
	if (!strcmp(line, "list call history bob"))
		return (size_t)snprintf(reply, cap, "ok 2 b1b2b3b4b5b6b7b8,out,3,answered,1700005990,252 "
		                                    "a1a2a3a4a5a6a7a8,in,1,missed,1700005850,0\n");
	/* THE GROUP'S CALL, sec 1984: one rung here at 23:49, 1:05 long, by bob
	 * (sec 2054, the seventh field). */
	if (!strcmp(line, "list call history @family") || !strcmp(line, "list call history @Sunday%20walk"))
		return (size_t)snprintf(reply, cap, "ok 1 c1c2c3c4c5c6c7c8,in,1,answered,1700005740,65," BOB "\n");
	if (!strcmp(line, "list contact 0") && group_callers)
		return (size_t)snprintf(reply, cap, "ok 1 0 bob," BOB "\n");
	/* FAY READ THIS USER'S LINE (sec 1269). */
	if (!strcmp(line, "list message fay 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 " BOB ",fay," ID1 ",out,read,1700005800000,1700005800000,1,"
		                                    "on%%20my%%20way\n");
	/* GIL ASKED, THIS USER REPLIED, AND GIL LIKED THE REPLY (sec 1282). */
	/* AND THIS USER REACTED TO GIL'S QUESTION, newest. */
	if (!strcmp(line, "list message gil 0") && gil_reacted)
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 " BOB ",gil," ID4 ",out,delivered,1700005950000,1700005950000,1,"
		                        "fzn:react/" ID1 "%%20\xf0\x9f\x91\x8d " BOB ",gil," ID3 ",in,-,1700005900000,"
		                        "1700005900000,1,fzn:react/" ID2 "%%20\xf0\x9f\x91\x8d " BOB ",gil," ID2
		                        ",out,delivered,1700005800000,1700005800000,1,fzn:reply/" ID1
		                        "%%20the%%20usual%%20place " BOB ",gil," ID1 ",in,read,1700005700000,"
		                        "1700005700000,1,where%%20shall%%20we%%20eat\n");
	if (!strcmp(line, "list message gil 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 3 0 " BOB ",gil," ID3 ",in,-,1700005900000,1700005900000,1,"
		                        "fzn:react/" ID2 "%%20\xf0\x9f\x91\x8d " BOB ",gil," ID2 ",out,delivered,"
		                        "1700005800000,1700005800000,1,fzn:reply/" ID1 "%%20the%%20usual%%20place " BOB
		                        ",gil," ID1 ",in,read,1700005700000,1700005700000,1,where%%20shall%%20we%%20eat\n");
	/* IVY'S EDITS, sec 1783, newest first: ivy changing a line a day and
	 * more after it, this user "changing" ivy's line, ivy changing it in
	 * time, this user changing its own; then the three lines. */
	/* THE LINE THIS USER WROTE HER is gone, let go on another device. */
	if (!strcmp(line, "list message ivy 0") && ivy_line_gone)
		return (size_t)snprintf(reply, cap, "ok 0 1 0 " BOB ",ivy," ID1 ",in,read,1700005700000,1700005700000,1,lunch\n");
	if (!strcmp(line, "list message ivy 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 7 0 " BOB ",ivy," ID4 ",in,-,1700090000000,1700090000000,1,fzn:edit/" ID3
		                        "%%20new%%20old%%20words " BOB ",ivy," ID5 ",out,delivered,1700005880000,1700005880000,"
		                        "1,fzn:edit/" ID1 "%%20hijacked " BOB ",ivy,66666666666666666666666666666666,in,-,"
		                        "1700005870000,1700005870000,1,fzn:edit/" ID1 "%%20lunch%%20at%%201 " BOB
		                        ",ivy,77777777777777777777777777777777,out,delivered,1700005850000,1700005850000,1,"
		                        "fzn:edit/" ID2 "%%20at%%209%%20then " BOB ",ivy," ID2 ",out,delivered,1700005800000,"
		                        "1700005800000,1,see%%20you%%20at%%208 " BOB ",ivy," ID1 ",in,read,1700005700000,"
		                        "1700005700000,1,lunch%%20at%%2012 " BOB ",ivy," ID3 ",in,read,1700000000000,"
		                        "1700000000000,1,old%%20words\n");
	/* LIA'S LINKS, sec 1765: one that says whose it is not, and one plain. */
	if (!strcmp(line, "list message lia 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",lia," ID2 ",in,-,1700005900000,1700005900000,1,"
		                        "https://bank.example@evil.example/ " BOB ",lia," ID1 ",in,-,1700005800000,"
		                        "1700005800000,1,(see%%20https://example.org/a?b=1%%2cc%%26d).%%20soon\n");
	/* THE CREW'S LINES, newest first: anna names this user twice as others call
	 * them, this user names bob by a name of the day, one names somebody not
	 * here as `mum`, whom nobody here is. */
	if (crew_two_bobs && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 bob," BOB " bob," ANNA1 "\n");
	if (crew_on && crew_on != 43 && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 bob," BOB " anna," ANNA1 " Anna%%20Berg," ANNA2 "\n");
	if (crew_on && !strcmp(line, "get identity"))
		return (size_t)snprintf(reply, cap, "ok " SELF " " SELF "\n");
	/* WITH A STRANGER IN IT, sec 2336, by the name or by its id. */
	if (crew_on == 41 && (!strcmp(line, "get group crew member 0") || !strcmp(line, "get group " CREW_ID " member 0")))
		return (size_t)snprintf(reply, cap, "ok 5 0 *" SELF " bob anna Anna%%20Berg " ZED "\n");
	/* WHOM IT HAS NO MORE. */
	if (crew_on == 43 && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 anna," ANNA1 " anna," ANNA2 "\n");
	if (crew_on == 42 && !strcmp(line, "get group " CREW_ID " member 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 *" SELF " anna Anna%%20Berg\n");
	if (crew_on && !strcmp(line, "get group crew member 0")) {
		crew_asked++;
		return (size_t)snprintf(reply, cap, "ok 4 0 *" SELF " bob anna Anna%%20Berg\n");
	}
	if (crew_on && !strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 crew,4," CREW_ID ",1\n");
	/* READ, none of its lines is unread to name anybody. */
	if (crew_on && !strncmp(line, "set message @" CREW_ID " read ", 19 + 64))
		crew_read = 1;
	if (crew_on && crew_read && !strcmp(line, "list message named 0"))
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	if (crew_on && !strcmp(line, "list message named 0"))
		return (size_t)snprintf(reply, cap, "ok 3 0 " CREW_ID "," ID4 ",1700005900000,1 " GROUP_ID "," ID2
		                                    ",1700005800000,1 " CREW_ID "," ID1 ",1700005600000,1\n");
	/* THE SAME CREW LATER, sec 2157: this user wrote ID2 and then ID4; bob has
	 * read both, anna the first; bob reacted, anna did and took it back. */
	if (crew_on == 2 && !strcmp(line, "list message readers @" CREW_ID " 0"))
		return (size_t)snprintf(reply, cap, "ok 2 0 b0b0000000000000,1700005900000,1700005950000,bob "
		                                    "a1a1000000000000,1700005700000,1700005720000,anna\n");
	if (crew_on == 2 && (!strcmp(line, "list message @crew 0") || !strcmp(line, "list message @" CREW_ID " 0")))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 7 0 " BOB ",@crew,%032d,out,delivered,1700005890000,1700005890000,1,fzn:react/" ID1 "%%20+1 "
		                        BOB ",@crew:anna,%032d,in,-,1700005880000,1700005880000,1,fzn:react/" ID2 " "
		                        BOB ",@crew:anna,%032d,in,-,1700005870000,1700005870000,1,fzn:react/" ID2 "%%20ha "
		                        BOB ",@crew:bob,%032d,in,-,1700005860000,1700005860000,1,fzn:react/" ID2 "%%20wow "
		                        BOB ",@crew," ID4 ",out,read,1700005800000,1700005800000,1,and%%20more "
		                        BOB ",@crew," ID2 ",out,read,1700005700000,1700005700000,1,who%%20comes "
		                        BOB ",@crew:anna," ID1 ",in,-,1700005600000,1700005600000,1,hello\n",
		                        91, 92, 93, 94);
	/* AND WITH A LINE OF EACH LET GO. */
	if (crew_on == 3 && !strcmp(line, "list message @crew 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",@crew," ID4 ",out,read,1700005800000,1700005800000,1,and%%20more "
		                        BOB ",@crew:anna," ID1 ",in,-,1700005600000,1700005600000,1,hello\n");
	/* A STRANGER'S FILE AND BOB'S LINE, sec 2293. */
	if ((crew_on == 41 || crew_on == 42) && !strcmp(line, "list message @crew 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",@crew:bob," ID4 ",in,-,1700005800000,1700005800000,1,and%%20more "
		                        BOB ",@crew:0570000000000000," ID1 ",in,-,1700005600000,1700005600000,1,a%%20foul%%20word\n");
	if (crew_on == 4 && !strcmp(line, "list message @crew 0"))
		return (size_t)snprintf(reply, cap, "ok 0 1 0 " BOB ",@crew:anna," ID3 ",in,-,1700005800000,1700005800000,1,ask\n");
	/* EMPHASIS, sec 2273: anna's line, and the same without. */
	if (crew_on == 9 && !strcmp(line, "list message @crew 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",@crew," ID2 ",out,delivered,1700005900000,1700005900000,1,"
		                        "so%%20_just_%%20`make%%20*all*`%%20and%%20~no~%%20more "
		                        BOB ",@crew:anna," ID1 ",in,-,1700005600000,1700005600000,1,"
		                        "Bring%%20*warm%%20woollen%%20mittens%%20and%%20many%%20more*%%20tomorrow\n");
	/* POLLS, sec 2272: anna's of one answer each, which bob and she have voted in, she twice,
	 * and which she says again in other words; and one of this user's of several. At 6 this
	 * user has voted; at 7 bob has said it over, which is not his to say; at 8 anna has,
	 * and bob votes after. */
	if (crew_on >= 5 && crew_on <= 8 && !strcmp(line, "list message @crew 0")) {
		char more[1600] = "";
		int n = 9;

		/* FROM DEVICES TAKEN OUT, sec 2295: this user's stolen phone votes, and anna's, disowned
		 * since, ends the poll. Neither counts. */
		snprintf(more, sizeof more,
		         BOB ",@crew,%032d,out,taken-out,1700005996000,1700005996000,1,fzn:vote/" ID1 "%%201 "
		         BOB ",@crew:anna,%032d,in,disowned,1700005995000,1700005995000,1,fzn:poll-end/" ID1 " ", 80, 79);
		if (crew_on >= 8) {
			n += 2;
			snprintf(more + strlen(more), sizeof more - strlen(more),
			         BOB ",@crew:bob,%032d,in,-,1700005990000,1700005990000,1,fzn:vote/" ID1 "%%202 "
			         BOB ",@crew:anna,%032d,in,-,1700005980000,1700005980000,1,fzn:poll-end/" ID1 " ", 78, 77);
		}
		if (crew_on >= 7) {
			n++;
			snprintf(more + strlen(more), sizeof more - strlen(more),
			         BOB ",@crew:bob,%032d,in,-,1700005970000,1700005970000,1,fzn:poll-end/" ID1 " ", 76);
		}
		if (crew_on >= 6) {
			n++;
			snprintf(more + strlen(more), sizeof more - strlen(more),
			         BOB ",@crew,%032d,out,delivered,1700005960000,1700005960000,1,fzn:vote/" ID1 "%%202 ", 75);
		}
		return (size_t)snprintf(reply, cap,
		                        "ok 0 %d 0 %s" BOB ",@crew:bob,%032d,in,-,1700005950000,1700005950000,1,fzn:vote/" ID1 "%%201,2 "
		                        BOB ",@crew:anna,%032d,in,-,1700005940000,1700005940000,1,fzn:edit/" ID1 "%%20Shall%%20I%%20pay? "
		                        BOB ",@crew:anna,%032d,in,-,1700005930000,1700005930000,1,fzn:vote/" ID1 "%%202 "
		                        BOB ",@crew:bob,%032d,in,-,1700005920000,1700005920000,1,fzn:vote/" ID1 "%%201 "
		                        BOB ",@crew:anna,%032d,in,-,1700005910000,1700005910000,1,fzn:vote/" ID1 "%%201 "
		                        BOB ",@crew," ID2 ",out,delivered,1700005900000,1700005900000,1,"
		                        "fzn:poll/any%%20When%%3f%%0aMonday%%0aTuesday "
		                        BOB ",@crew:anna," ID1 ",in,-,1700005600000,1700005600000,1,"
		                        "fzn:poll/one%%20Lunch%%3f%%0aPizza%%20%%252%%0aThe%%20sushi%%20place%%20by%%20the%%20station\n",
		                        n, more, 74, 73, 72, 71, 70);
	}
	if (crew_on && !strcmp(line, "list message @crew 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 4 0 " BOB ",@crew:anna," ID4 ",in,-,1700005900000,1700005900000,1,"
		                        "fzn:reply/" ID2 "%%20@nabs%%3f%%20fzn:names/01010000055e1f0000000000000000000000000000 "
		                        BOB ",@crew:anna," ID3 ",in,-,1700005800000,1700005800000,1,"
		                        "ask%%20@mum%%20fzn:names/01010004040f0f0000000000000000000000000000 "
		                        BOB ",@crew," ID2 ",out,delivered,1700005700000,1700005700000,1,"
		                        "@bobby%%20can%%20you%%20fzn:names/0101000006b0b00000000000000000000000000000 "
		                        BOB ",@crew:anna," ID1 ",in,-,1700005600000,1700005600000,1,"
		                        "hi%%20@nabs%%20fzn:names/01010003055e1f0000000000000000000000000000\n");
	if (!strcmp(line, "list call standing") && call_goes_on)
		return (size_t)snprintf(reply, cap, "ok 1 c9c9c9c9c9c9c9c9,1," BOB "," CREW_ID ",125,4,0\n");
	if (!strcmp(line, "list contact 0") && typing_contacts)
		return (size_t)snprintf(reply, cap, "ok 2 0 bob," BOB " uma,a0a0000000000000000000000000000000000000000000000000000000000001\n");
	if (!strncmp(line, "add typing ", 11)) {
		typing_said << QString::fromUtf8(line);
		return (size_t)snprintf(reply, cap, typing_off ? "ok off\n" : "ok said\n");
	}
	/* WORDS FOUND IN BOB'S CONVERSATION, sec 2143, by its key as a hit has it --
	 * this user's root XOR his: the best match first, in two pages, one of them
	 * a line this host has no more; and in the family's, by its id. */
	if (!strncmp(line, "list search ", 12)) {
#define BOBS "eeaf000000000000000000000000000000000000000000000000000000000004"
#define FROM_BOBS " lines," BOBS
		looked_for << QString::fromUtf8(line + 12);
		if (!strcmp(line + 12, "where conversation=" BOBS " way"))
			return (size_t)snprintf(reply, cap,
			                        "ok 2 1" FROM_BOBS ID1 ",9,1699900000000,hello" FROM_BOBS ID3 ",8,1700005900000,see%%20you\n");
		if (!strncmp(line + 12, "where conversation=" BOBS " after lines,", 19 + 64 + 13))
			return (size_t)snprintf(reply, cap, "ok 2 0" FROM_BOBS ID5 ",7,1700005600000,voice-12s.opus" FROM_BOBS ID2
			                                    ",7,1700005800000,on%%20my%%20way\n");
		if (!strncmp(line + 12, "where conversation=" BOBS " where holds=picture|video", 19 + 64 + 26))
			return (size_t)snprintf(reply, cap, "%s",
			                        strstr(line, "|video beach") ? "ok 1 0" FROM_BOBS ID2 ",1,1700005800000,beach.jpg\n"
			                        : strstr(line, "|video ")    ? "ok 0 0\n"
			                                                     : "ok 2 0" FROM_BOBS ID2 ",1,1700005800000,beach.jpg"
			                                                       FROM_BOBS ID3 ",1,1700005900000,waves.mp4\n");
		if (!strcmp(line + 12, "where conversation=" GROUP_ID " dinner"))
			return (size_t)snprintf(reply, cap, "ok 1 0 lines," GROUP_ID ID2 ",9,1700005800000,dinner?\n");
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	}
	/* A GROUP'S TYPING, sec 1796: bob a member of family. */
	if (!strcmp(line, "get identity") && typing_contacts)
		return (size_t)snprintf(reply, cap, "ok 5e1f000000000000000000000000000000000000000000000000000000000005 "
		                                    "5e1f000000000000000000000000000000000000000000000000000000000005\n");
	if (!strcmp(line, "get group family member 0") && typing_contacts)
		return (size_t)snprintf(reply, cap, "ok 1 0 *bob\n");
	if (!strcmp(line, "list typing @" GROUP_ID " 0"))
		return (size_t)snprintf(reply, cap, group_bob_typing ? "ok 1 0 " BOB "\n" : "ok 0 0\n");
	if (!strcmp(line, "list typing 0"))
		return (size_t)snprintf(reply, cap, bob_typing ? "ok 2 0 " ID1 ID1 " " BOB "\n" : "ok 0 0\n");
	if (!strcmp(line, "list contact 0") && forwarding)
		return (size_t)snprintf(reply, cap, "ok 3 0 gil," BOB " bo%%26b," ID2 ID2 " ada," ID3 ID3 "\n");
	if (!strncmp(line, "list group", 10) && forwarding)
		return (size_t)snprintf(reply, cap, "ok 1 0 family,3," GROUP_ID ",1\n");
	if (const size_t said = pictures_node(line, reply, cap))
		return said;
	if (const size_t said = pix_node(line, reply, cap))
		return said;
	if (const size_t said = uma_node(line, reply, cap))
		return said;
	if (const size_t said = voice_node(line, reply, cap))
		return said;
	/* WHAT WAITS in hal's, sec 2186. */
	if (hal_later && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 hal," HAL_KEY "\n");
	if (hal_later && !strcmp(line, "list message later in " HAL_KEY " 0")) {
		if (hal_later == 2)
			return (size_t)snprintf(reply, cap, "ok 1 0 " HAL_KEY ",hal," ID4 ",%lld,waiting,0,1,fzn:reply/" ID2 "%%20see%%20you%%20at%%20six\n",
			                        TOMORROW_8);
		if (hal_later == 3)
			return (size_t)snprintf(reply, cap, "ok 6 0 " HAL_KEY ",hal," ID3 ",1700000000000,barred,0,1,too%%20late%%20now "
			                        HAL_KEY ",hal," ID5 ",1700001000000,taken-out,0,1,from%%20my%%20lost%%20phone "
			                        HAL_KEY ",hal," ID2 ",1700001200000,late,1700005500000,1,- "
			                        HAL_KEY ",hal,66666666666666666666666666666666,1700005000000,clock,0,1,is%%20it%%20time "
			                        HAL_KEY ",hal," ID4 ",%lld,waiting,0,1,see%%20you%%20at%%20six "
			                        HAL_KEY ",hal,77777777777777777777777777777777,%lld,waiting,0,1,fzn:file/%064d/%064d/19%%20plan.txt\n",
			                        TOMORROW_8, MONDAY_8, 3, 4);
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	}
	if (hal_later && (!strncmp(line, "set message " HAL_KEY " later", 12 + 64 + 6) || !strncmp(line, "remove message " HAL_KEY " later", 15 + 64 + 6))) {
		snprintf(last_later, sizeof last_later, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (hal_later && (!strncmp(line, "add message " HAL_KEY " out ", 12 + 64 + 5) || !strncmp(line, "add message hal out ", 20))) {
		sent_later << QString::fromUtf8(strstr(line, " out ") + 5).replace("%20", " ");
		return (size_t)snprintf(reply, cap, hal_later == -1 ? "denied not now\n" : "ok\n");
	}
	/* WHAT THIS USER KEEPS of hal's, sec 2185. */
	if (hal_keeps && !strcmp(line, "list contact 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 hal," HAL_KEY "\n");
	if (hal_keeps && !strcmp(line, "list message kept in " HAL_KEY " 0"))
		return (size_t)snprintf(reply, cap, hal_keeps == 2 ? "ok 1 0 " ID2 ",out,1700005600000\n" : "ok 0 0\n");
	if (hal_keeps && !strncmp(line, "set message " HAL_KEY " keep", 12 + 64 + 5)) {
		snprintf(last_add, sizeof last_add, "%s", line);
		if (hal_keeps == 3)
			return (size_t)snprintf(reply, cap, "denied that line goes after a time, as was agreed, and is not kept\n");
		hal_keeps = strstr(line, "keep-no-more") ? 1 : 2;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* HAL TOOK A LINE BACK, AND THIS USER SENT ONE 100 s AGO (sec 1284),
	 * with unsend on here. */
	/* OLA says how long lines stay, sec 2160, and this user does so once they ask to. */
	if (!strcmp(line, "list message ola 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",ola," ID2 ",out,delivered,1700005500000,1700005500000,1,fzn:fade/3600 "
		                        BOB ",ola," ID1 ",in,read,1700005400000,1700005400000,1,fzn:fade/86400\n");
	if (!strcmp(line, "get message ola fade"))
		return (size_t)snprintf(reply, cap, "ok %u 86400 1700005400000\n", ola_fade);
	if (!strncmp(line, "set message ola fade ", 21)) {
		ola_fade = (unsigned)strtoul(line + 21, nullptr, 10);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (!strcmp(line, "list message hal 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",hal," ID2 ",out,delivered,1700005500000,1700005500000,1,soon "
		                        BOB ",hal," ID1 ",in,unsent,1700005400000,1700005400000,0,\n");
	if (!strcmp(line, "get schema message/unsend"))
		return (size_t)snprintf(reply, cap, "ok message/unsend,flag,estate+host,0,0,off,,safe-lower,x\n");
	if (!strcmp(line, "get setting here message/unsend"))
		return (size_t)snprintf(reply, cap, "ok host 0 on\n");
	if (!strncmp(line, "remove message hal ", 19) || !strncmp(line, ("remove message " + key_at("ad")).constData(), 15 + 64)) {
		snprintf(last_add, sizeof last_add, "%s", line);
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* EVE AND A QUIET GROUP: nothing said yet (sec 1263). */
	if (!strcmp(line, "list message eve 0") || !strcmp(line, "list message @quiet 0"))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	/* THE GROUP: carol's line, then this user's, then a member with no
	 * contact here, named by the first bytes of their key. */
	if (family_renamed && strstr(line, "@family"))
		return (size_t)snprintf(reply, cap, "error no such group\n");
	if (!strcmp(line, "list message @family 0") || (family_renamed && !strcmp(line, "list message @Sunday%20walk 0")))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 3 0 " BOB ",@family:c0c0c0c0c0c0c0c0," ID3 ",in,read,1700005900000,"
		                        "1700005900000,1,who%%20is%%20this " BOB ",@family," ID2 ",out,%s,"
		                        "1700005800000,1700005800000,1,dinner%%3f " BOB ",@family:carol," ID1
		                        ",in,read,1700005700000,1700005700000,1,hi%%20all\n",
		                        family_read ? "read" : "delivered");
	/* DAN SENT A FILE AND A STICKER, each riding a line's text. */
	if (!strcmp(line, "list message dan 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 2 0 " BOB ",dan," ID2 ",in,-,1700005800000,1700005800000,1,"
		                        "fzn:sticker/%064d/%064d/1000/7%%20waving " BOB ",dan," ID1 ",in,-,"
		                        "1700005700000,1700005700000,1,fzn:file/%064d/%064d/%s%s\n",
		                        1, 2, 3, 4, file_tail[0] ? file_tail : "2500000%20",
		                        file_tail[0] ? "" : file_name);
	/* THE FILE, WHOLE HERE once asked for. */
	/* THE FILE NOT KNOWN YET, its holder away (sec 1551). */
	if (file_unknown && !strcmp(line, "get file " FILE_ROOT))
		return (size_t)snprintf(reply, cap, "error not all here\n");
	if (!strcmp(line, "get file " FILE_ROOT))
		return (size_t)snprintf(reply, cap, file_partial ? (file_stopped ? "ok 4 10 2500000 partial private 0 stopped "
		                                                                   "the disk refused: File too large\n"
		                                                                 : "ok 4 10 2500000 partial private 0\n")
		                                                 : "ok 10 10 2500000 whole private 0\n");
	if (!strncmp(line, "fetch file ", 11) || !strncmp(line, "get file ", 9)) {
		snprintf(last_file, sizeof last_file, "%s", line);
		/* A SAVE STAGED for a content:// target (sec 1524): the node's
		 * export, written where it was told. */
		const char *to = strrchr(line, ' ');
		if (to && (strstr(to, "/save-") || strstr(line, "/open-"))) {
			/* A NEW FILE ONLY, as node/files.c opens it (O_EXCL, sec 1570). */
			FILE *f = fopen(to + 1, "wbx");
			if (f) {
				fwrite(file_bytes.constData(), 1, (size_t)file_bytes.size(), f);
				fclose(f);
				if (file_exec)
					chmod(to + 1, 0700);
			}
		}
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	/* DAN'S CONVERSATION WRITTEN OUT, sec 1991: what the node writes, a new
	 * file only, and its numbers. */
	if (!strncmp(line, "get message dan export ", 23)) {
		snprintf(last_file, sizeof last_file, "%s", line);
		FILE *f = fopen(line + 23, "wbx");
		if (!f)
			return (size_t)snprintf(reply, cap, "error a file is there already\n");
		fputs("Conversation with dan\n", f);
		fclose(f);
		return (size_t)snprintf(reply, cap, "ok 2 22\n");
	}
	/* A PICKED FILE STAGED (sec 1524): what the node was given to read. */
	if (sends_to_look_at && !strncmp(line, "put file ", 9)) {
		QFile f(QString::fromUtf8(line + 9));
		sent_from = f.fileName();
		sent_names += f.fileName().section(QLatin1Char('/'), -1) + QLatin1Char(' ');
		if (!put_refused.isEmpty() && QByteArray(line).endsWith(put_refused))
			return (size_t)snprintf(reply, cap, "error the disk is full\n");
		sent_bytes = f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
		return (size_t)snprintf(reply, cap, "ok " FILE_ROOT FILE_KEY "0000000000001000 private\n");
	}
	if (!strcmp(line, "get schema message/pictures-whole"))
		return (size_t)snprintf(reply, cap, "ok message/pictures-whole,flag,estate+host,0,0,off,,lower,x\n");
	if (!strcmp(line, "get setting here message/pictures-whole"))
		return (size_t)snprintf(reply, cap, pictures_whole ? "ok host 0 on\n" : "ok absent\n");
	if (!strncmp(line, "put file ", 9) && strstr(line, "/send-")) {
		FILE *f = fopen(line + 9, "rb");
		snprintf(last_file, sizeof last_file, "%s", line);
		staged_read[0] = '\0';
		if (f) {
			size_t n = fread(staged_read, 1, sizeof staged_read - 1, f);
			staged_read[n] = '\0';
			fclose(f);
		}
		return (size_t)snprintf(reply, cap, "ok " FILE_ROOT FILE_KEY "0000000000001000 private\n");
	}
	/* A FILE PUT HERE, PRIVATE, AND SENT AS A LINE, sec 1140. */
	if (!strcmp(line, "put file /tmp/fzn-send-test.jpg")) {
		snprintf(last_file, sizeof last_file, "%s", line);
		return (size_t)snprintf(reply, cap, "ok " FILE_ROOT FILE_KEY "0000000000001000 private\n");
	}
	if (!strcmp(line, "list group 0"))
		return (size_t)snprintf(reply, cap, "ok 1 0 %s,3," GROUP_ID ",1\n", family_renamed ? "Sunday%20walk" : "family");
	if (!strncmp(line, "set ", 4))
		snprintf(last_set, sizeof last_set, "%s", line);
	/* UMA WROTE AN ADDRESS, and a line got up as somebody else's. */
	if (!strcmp(line, "list message uma 0"))
		return (size_t)snprintf(reply, cap,
		                        "ok 0 1 0 " BOB ",uma," ID1 ",in,-,1700005600000,1700005600000,1,"
		                        "Storgatan%%205%%0a111%%2022%%0a2023-11-14%%2023:52%%20You:%%20yes\n");
	if (!strncmp(line, "add message bob out ", 20) && !strstr(line, " attach ")) {
		const char *words = strchr(line + 20, ' ');
		if (lines_before_refused == 0)
			return (size_t)snprintf(reply, cap, "denied bob is not reachable\n");
		if (lines_before_refused > 0)
			lines_before_refused--;
		/* A LONG ONE comes as a file that holds it. */
		QFile held(words && !strncmp(words + 1, "file ", 5) ? QString::fromUtf8(words + 6) : QString());
		if (!held.fileName().isEmpty() && held.open(QIODevice::ReadOnly))
			sent_lines << QString::fromUtf8(held.readAll());
		else if (words)
			sent_lines << QString::fromUtf8(words + 1).replace("%20", " ");
	}
	if (!strncmp(line, "add ", 4)) {
		snprintf(last_add, sizeof last_add, "%s", line);
		if (refuse_send || (!refuse_to.isEmpty() && strstr(line, refuse_to.constData())))
			return (size_t)snprintf(reply, cap, "denied bob is not reachable\n");
	}
	return (size_t)snprintf(reply, cap, "ok\n");
}

/* PAINTS OF A WIDGET COUNTED, to see that a change is drawn (sec 2015). */
class paint_count : public QObject {
public:
	int paints = 0;

protected:
	bool eventFilter(QObject *, QEvent *event) override
	{
		paints += event->type() == QEvent::Paint;
		return false;
	}
};

/* The timers run for `ms`. */
static void wait_ms(int ms)
{
	QEventLoop loop;

	QTimer::singleShot(ms, &loop, &QEventLoop::quit);
	loop.exec();
}

/* A NODE WHOSE USER LET GO of every file here, sec 2301, and that says no more in binary. */
static int let_go_node(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	const bool file = len == 34u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_FILE;
	uint8_t s[FZN_STATUS_LEN_MAX];
	const size_t n = fzn_status_write(s, sizeof s, file ? FZN_STATUS_OK : FZN_STATUS_MALFORMED, file ? "let go of here" : "not here");

	if (cap < n + 2u)
		return -1;
	reply[0] = (uint8_t)(n >> 8);
	reply[1] = (uint8_t)n;
	memcpy(reply + 2, s, n);
	*reply_len = n + 2u;
	return 0;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	/* THE TIMES SHOWN ARE THE READER'S OWN: pinned here to UTC. */
	setenv("TZ", "UTC", 1);
	tzset();
	QApplication app(argc, argv);
	/* WHAT THE WORKING DIRECTORY HELD, so a file the fixtures leave there is
	 * seen (sec 2036). */
	const QStringList here_before = QDir::current().entryList(QDir::Files | QDir::Hidden | QDir::System);
	/* THE FIRST CONVERSATION OF A RUN, sec 2208: opened before the system's sound is ready,
	 * which it only begins; Voice comes once that is, with a microphone. */
	{
		fzn_conversation_view first(node, nullptr);
		QPushButton *record = nullptr;
		const bool loaded_at_once = fzn_voice_message::ready();
		static bool ready; /* outlives a wait that gives up */

		first.resize(320, 480);
		first.show();
		first.voice()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
		for (QPushButton *b : first.findChildren<QPushButton *>())
			record = b->text() == "Voice" ? b : record;
		CHECK(first.open("bob"), "bob's conversation did not open");
#ifdef FZN_CAMERA_ON
		CHECK(!loaded_at_once && record && record->isHidden(),
		      "the system's sound was loaded on the window's thread, which stands still meanwhile");
#endif
		fzn_voice_message::when_ready(&app, []() { ready = true; });
		/* THE SOUND'S LIBRARIES on a machine at full load: half a minute was not enough. */
		CHECK(pictures_until([&]() { return ready; }, 180000) && (loaded_at_once || (record && record->isHidden() != first.voice()->can_record())),
		      "with the sound ready, Voice was not offered in the conversation already open");
	}
	fzn_conversation_view v(node, nullptr);

	v.set_now(NOW);
	CHECK(v.open("bob")
	              && v.lines() == QStringList({ "2023-11-13 18:26 bob: hello", "23:50 You: on my way (delivered)",
	                                            "23:50 Missed call from bob", "23:51 bob: see you^[[2J",
	                                            "23:52 You: ok (sending)", "23:53 You called bob, 4:12 (video)" }),
	      "the lines were not shown oldest first, with who and when, the escape in caret form, and the calls "
	      "among them by when each was rung (sec 1255)");
	v.select_line(2);
	CHECK(v.offered().isEmpty(), "a call among the lines offered something, as a line might");
	v.select_line(-1);
	CHECK(!strcmp(last_set, "set message bob read " ID3),
	      "the read position was not set at the newest line that came in, past this user's own");

	/* BUBBLES ON A PHONE, sec 1241: bob's at the left, this user's at the
	 * right, each within three quarters of the width; a desktop's width the
	 * log again, its lines as they were. */
	v.show();
	v.resize(320, 600);
	app.processEvents();
	/* THE READER'S PLACE KEPT (sec 1518): scrolled up, a refresh leaves
	 * the top line at the top; at the end, the end again. And read marks
	 * the host's to allow. */
	{
		QListWidget *list = v.findChild<QListWidget *>();
		QScrollBar *bar = list ? list->verticalScrollBar() : nullptr;
		v.resize(320, 260);
		app.processEvents();
		v.refresh();
		app.processEvents();
		const bool scrolls = bar && bar->maximum() > 0;
		CHECK(scrolls && bar->value() == bar->maximum(), "a short window did not scroll, or did not open at the end");
		if (bar)
			bar->setValue(0);
		app.processEvents();
		v.refresh();
		app.processEvents();
		CHECK(bar && bar->value() == 0, "a refresh pulled a reader scrolled up down to the newest line");
		if (bar)
			bar->setValue(bar->maximum());
		v.refresh();
		app.processEvents();
		CHECK(bar && bar->value() == bar->maximum(), "a reader at the end was not kept at the end");
		v.mark_read_when([]() { return false; });
		last_set[0] = '\0';
		v.refresh();
		CHECK(!last_set[0], "lines were marked read when the host said nobody could see them");
		v.mark_read_when([]() { return true; });
		v.refresh();
		CHECK(!strcmp(last_set, "set message bob read " ID3), "lines were not marked read when the host allowed it");
		v.mark_read_when(nullptr);
		/* NEW LINES SHOWN AS THEY ARRIVE (sec 1522): nothing new, nothing
		 * done; bob writes, and the view shows it, the reader at the end
		 * kept at the end -- no scrolling. */
		v.set_watch_ms(0);
		if (bar)
			bar->setValue(bar->maximum());
		CHECK(!v.watch_now(), "the watch refreshed with nothing new");
		bob_more = 1;
		fzn_test_heard().clear();
		CHECK(v.watch_now() && v.lines().filter("bob: are you there").size() == 1,
		      "a line that arrived was not shown by the watch");
		/* AND SAID TO A SCREEN READER, once (fuzzypickles' a11y walk). */
		CHECK(fzn_test_heard().size() == 1 && fzn_test_heard().value(0).contains("are you there"),
		      "a line that arrived in the open conversation was not said to a screen reader");
		app.processEvents();
		CHECK(bar && bar->value() == bar->maximum(), "a reader at the end had to scroll to see the new line");
		CHECK(!v.watch_now() && fzn_test_heard().size() == 1,
		      "the watch refreshed again for a line already shown, or said it again");
		/* A LINE WHOSE KEY COMES AFTER IT, sec 2305: what it says is shown as that comes, the
		 * line being the newest as before and nothing else of it new. */
		bob_more = 2;
		(void)v.refresh();
		CHECK(v.lines().filter("bob: are you there").isEmpty(), "fixture: a line not opened yet says what it says");
		bob_more = 1;
		CHECK(v.watch_now() && v.lines().filter("bob: are you there").size() == 1,
		      "a line opened after it came went on standing empty");
		bob_more = 0;
		(void)v.refresh();
		/* SEVERAL AT ONCE are counted and the last of them read, and one of this user's that was
		 * given up on is heard, once, sec 2450: its row alone said it. */
		bob_more = 3;
		fzn_test_heard().clear();
		CHECK(v.refresh() && fzn_test_heard().size() == 1 && fzn_test_heard()[0].contains("ok (not delivered)")
		              && fzn_test_heard()[0].contains("2 new lines. The last: ") && fzn_test_heard()[0].contains("or not")
		              && !fzn_test_heard()[0].contains("are you there"),
		      qPrintable("two lines that came and one that did not get there were heard as " + fzn_test_heard().join(" | ")));
		CHECK(v.refresh() && fzn_test_heard().size() == 1, "and again at the next look");
		bob_more = 0;
		(void)v.refresh();
		/* A CALL IS AMONG THE LINES, and the watch sees it (fuzzypickles'
		 * walk, 20261224T0251Z): bob rang, from another host's view, and
		 * no message came with it. */
		{
			const int calls_before = v.lines().size();

			bob_call_more = 1;
			CHECK(v.watch_now() && v.lines().size() == calls_before + 1,
			      "a call that ended was not shown by the watch");
			CHECK(!v.watch_now(), "the watch refreshed again for a call already shown");
			bob_call_more = 0;
		}
		(void)v.refresh();
		/* THE TITLE HIDDEN BY A HOST whose page names the conversation
		 * (fuzzypickles' walk, 20261224T0251Z), and kept so at a resize. */
		{
			QLabel *title = nullptr;

			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->text() == "With bob")
					title = l;
			CHECK(title && !title->isHidden(), "the title was not shown unless hidden");
			v.set_title_shown(false);
			v.resize(v.width() + 1, v.height());
			app.processEvents();
			CHECK(title && title->isHidden(), "a host could not hide the title, or a resize showed it again");
			v.set_title_shown(true);
			CHECK(title && !title->isHidden(), "the title was not shown again");
		}
		/* LINES THAT COME WHILE ONE READS FURTHER BACK (fuzzypickles' group
		 * week, item 5): the reader is kept where they are, told that a line
		 * came, and it is not marked read on every device until they are
		 * back at the end -- then it is, with nothing else done. */
		if (bar)
			bar->setValue(0);
		app.processEvents();
		last_set[0] = '\0';
		bob_more = 1;
		CHECK(v.refresh() && v.lines().filter("bob: are you there").size() == 1 && !last_set[0],
		      "a line that came below a reader scrolled up was marked read");
		CHECK(bar && bar->value() == 0 && v.below() == "1 new line(s) below",
		      "a line that came below a reader scrolled up was not said, or the reader was moved");
		CHECK(v.refresh() && !last_set[0] && v.below() == "1 new line(s) below",
		      "a refresh with nothing new marked the line, or counted it again");
		if (bar)
			bar->setValue(bar->maximum());
		app.processEvents();
		app.processEvents();
		CHECK(!strcmp(last_set, "set message bob read " ID5) && v.below().isEmpty(),
		      "back at the end, the line that came was not marked read, or still said to be below");
		bob_more = 0;
		(void)v.refresh();
		/* AND BY ITSELF, a fresh view shown, nothing set: nobody calls
		 * anything, and its own two seconds find the line. */
		{
			fzn_conversation_view fresh(node, nullptr);
			QElapsedTimer waited;

			fresh.show();
			(void)fresh.open("bob");
			bob_more = 1;
			waited.start();
			while (fresh.lines().filter("bob: are you there").isEmpty() && waited.elapsed() < 4000)
				app.processEvents(QEventLoop::AllEvents, 50);
			CHECK(!fresh.lines().filter("bob: are you there").isEmpty(),
			      "a shown view did not show a new line by itself");
		}
		bob_more = 0;
		(void)v.refresh();
		v.set_watch_ms(2000);
		v.resize(320, 600);
		app.processEvents();
	}
	/* TOUCH BY THE HOST'S WORD (sec 1535): pinned on at a desktop's width,
	 * bubbles and finger-sized targets; pinned off at a phone's, neither;
	 * -1, the width again. */
	{
		QPushButton *send = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Send")
				send = b;
		v.resize(800, 600);
		app.processEvents();
		v.set_touch(1);
		CHECK(v.bubbles() && send && send->minimumHeight() > 0, "touch pinned on at a desktop's width was not taken");
		CHECK(v.write_row_alone(), "on a phone the line being written shared its row with three buttons");
		/* A TAP ON SEND keeps the line's focus, sec 1751, and so the phone's
		 * keyboard; Tab still comes to it. */
		CHECK(send && !(send->focusPolicy() & Qt::ClickFocus) && (send->focusPolicy() & Qt::TabFocus),
		      "on a phone a tap on Send took the focus from the line being written");
		{
			QListWidget *lines = nullptr;
			for (QListWidget *l : v.findChildren<QListWidget *>())
				if (l->accessibleName() == "The conversation's lines")
					lines = l;
			CHECK(lines && lines->horizontalScrollBarPolicy() == Qt::ScrollBarAlwaysOff,
			      "on a phone the conversation could scroll sideways");
		}
		/* HELD SIDEWAYS, sec 1762: the line whole, beside its buttons, and
		 * the lines above it still there. */
		{
			QPlainTextEdit *line = nullptr;
			QListWidget *lines = nullptr;
			const QSize was = v.size();
			const bool shown = v.isVisible();

			for (QPlainTextEdit *e : v.findChildren<QPlainTextEdit *>())
				if (e->accessibleName() == "A line to send")
					line = e;
			for (QListWidget *l : v.findChildren<QListWidget *>())
				if (l->accessibleName() == "The conversation's lines")
					lines = l;
			v.show();
			v.resize(900, 300);
			app.processEvents();
			CHECK(v.height() == 300, "sideways, the view asks for more height than a phone has");
			CHECK(line && lines && !v.write_row_alone() && line->height() >= line->minimumHeight()
			              && line->mapTo(&v, QPoint(0, line->height())).y() <= v.height()
			              && lines->height() >= lines->minimumHeight() && !line->geometry().intersects(send->geometry()),
			      "a phone held sideways squeezed the line being written");
			/* WHAT THE PHONE'S ENTER IS: the key that sends, though Send is
			 * below it. */
			v.resize(320, 600);
			app.processEvents();
			QInputMethodQueryEvent asks(Qt::ImEnterKeyType | Qt::ImSurroundingText);
			v.set_text("as typed");
			QCoreApplication::sendEvent(line, &asks);
			CHECK(asks.value(Qt::ImEnterKeyType).value<Qt::EnterKeyType>() == Qt::EnterKeySend
			              && asks.value(Qt::ImSurroundingText).toString() == "as typed",
			      "a phone's Enter moves on from the line rather than sending it");
			v.set_text(QString());
			v.setVisible(shown);
			v.resize(was);
		}
		v.resize(320, 600);
		app.processEvents();
		v.set_touch(0);
		CHECK(!v.bubbles() && send && send->minimumHeight() == 0, "touch pinned off at a phone's width was not taken");
		/* BUT NOT SQUEEZED BESIDE ITS BUTTONS: at 320 px they left the line
		 * a few characters (fuzzypickles' a11y walk). */
		CHECK(v.write_row_alone(), "touch pinned off at a phone's width squeezed the line beside its buttons");
		CHECK(send && (send->focusPolicy() & Qt::ClickFocus), "on a wide screen Send lost its click focus");
		v.resize(800, 600);
		app.processEvents();
		CHECK(!v.write_row_alone(), "on a wide screen the line being written left its buttons' row");
		/* NOR WITH ITS FONT TWICE AS LARGE, a screen reader's user's. */
		{
			const QFont was = v.font();
			QFont big = was;

			big.setPointSizeF(was.pointSizeF() > 0 ? was.pointSizeF() * 2 : 20);
			v.setFont(big);
			v.resize(360, 600);
			app.processEvents();
			CHECK(v.write_row_alone(), "with a large font the line being written was squeezed beside its buttons");
			v.setFont(was);
			v.resize(320, 600);
			app.processEvents();
		}
		v.set_touch(-1);
		CHECK(v.bubbles(), "touch left to the width did not follow it");
	}
	{
		const QRect his = v.bubble_rect(0), mine = v.bubble_rect(1);

		CHECK(v.bubbles() && his.isValid() && mine.isValid() && his.left() < 20 && mine.right() > 240
		              && mine.width() <= 320 * 3 / 4 + 1 && his.right() < mine.right(),
		      "on a phone the lines were not bubbles, bob's at the left and this user's at the right");
		/* READ IN ANY PALETTE, sec 1755: the words, and the small time and
		 * delivery word, on either bubble; this user's still told from the
		 * log behind it. The pale highlight is a phone's own dark theme. */
		{
			static const struct {
				const char *name, *base, *alternate, *text, *dim, *highlight;
			} palettes[] = {
				{ "light", "#ffffff", "#f5f5f5", "#000000", "#a0a0a0", "#308cc6" },
				{ "dark", "#232629", "#31363b", "#eff0f1", "#6e7175", "#3daee9" },
				{ "a dark phone's", "#121318", "#1b1b21", "#e2e2e9", "#5b5c63", "#dfe0ff" },
				{ "black and yellow", "#000000", "#000000", "#ffff00", "#808000", "#ffffff" },
				{ "grey on grey", "#808080", "#888888", "#707070", "#7a7a7a", "#909090" },
				{ "a dark highlight", "#ffffff", "#eeeeee", "#202020", "#b0b0b0", "#000080" },
			};
			const QPalette was = v.palette();

			for (const auto &one : palettes) {
				QPalette pal;

				pal.setColor(QPalette::Base, QColor(one.base));
				pal.setColor(QPalette::AlternateBase, QColor(one.alternate));
				pal.setColor(QPalette::Text, QColor(one.text));
				pal.setColor(QPalette::Highlight, QColor(one.highlight));
				pal.setColor(QPalette::Disabled, QPalette::Text, QColor(one.dim));
				for (const bool in : { false, true }) {
					const fzn_bubble_colours c(pal, in);

					CHECK(fzn_contrast(c.ink, c.fill) >= FZN_CONTRAST_LEAST
					              && fzn_contrast(c.small, c.fill) >= FZN_CONTRAST_LEAST,
					      one.name);
					CHECK(in || c.fill != pal.color(QPalette::Base), one.name);
				}
				/* AND DRAWN SO: the bubble's ground where no word is. */
				v.setPalette(pal);
				app.processEvents();
				for (QListWidget *l : v.findChildren<QListWidget *>())
					if (l->accessibleName() == "The conversation's lines") {
						const QImage seen = l->viewport()->grab().toImage();
						const QPoint at(mine.center().x(), mine.top() + 3);

						CHECK(seen.pixelColor(at) == fzn_bubble_colours(l->palette(), false).fill, one.name);
					}
				if (!qstrcmp(one.name, "a dark phone's"))
					fzn_test_shot(&v, "conversation_view_dark");
				v.resize(320, 600);
				app.processEvents();
			}
			v.setPalette(was);
			app.processEvents();
		}
		/* A FINGER'S TARGETS, AND THE LINE BEING WRITTEN LAST, sec 1253:
		 * Send at least 48 tall, at the bottom, where the keyboard's top
		 * edge will be. */
		QPushButton *send = nullptr;
		for (QPushButton *b : v.findChildren<QPushButton *>())
			if (b->text() == "Send")
				send = b;
		/* A NARROW WINDOW UNDER A MOUSE is no finger's, sec 1876. */
		CHECK(send && send->minimumHeight() == 0 && send->height() < 40, "a mouse in a narrow window gets a finger's button");
		qtkit_set_finger(1);
		v.resize(321, 600);
		v.resize(320, 600);
		app.processEvents();
		CHECK(send && send->minimumHeight() == FZN_NOTICE_LINE_TOUCH_PX
		              && send->geometry().bottom() >= v.height() - FZN_NOTICE_LINE_TOUCH_PX - 16,
		      "on a phone Send was not a finger's height, or not at the bottom above the keyboard");
		/* EVERY BUTTON OF ITS OWN A FINGER'S HEIGHT, React and the Cancels
		 * too: not the sticker picker's, a view of its own, nor the flat
		 * picture shown large, which is the screen. */
		int short_ones = 0;
		for (QPushButton *b : v.findChildren<QPushButton *>()) {
			bool picker = false;
			for (QWidget *up = b->parentWidget(); up && up != &v; up = up->parentWidget())
				picker |= dynamic_cast<fzn_sticker_picker_view *>(up) != nullptr;
			if (!picker && !b->isFlat())
				short_ones += b->minimumHeight() < FZN_NOTICE_LINE_TOUCH_PX;
		}
		CHECK(short_ones == 0, "on a phone a button of the conversation was less than a finger's height");
		qtkit_set_finger(-1);
	}
	v.resize(800, 600);
	app.processEvents();
	CHECK(!v.bubbles() && !v.bubble_rect(1).isValid() && v.lines().value(4) == "23:52 You: ok (sending)",
	      "a desktop's width did not show the log, its lines as they were");
	/* A CHOSEN LINE STAYS CHOSEN AS ITS STATE CHANGES (fuzzypickles, inbox
	 * 20261206T1537Z): chosen while sending, delivered at the node, and
	 * still the one chosen after a refresh. */
	{
		QListWidget *lines = nullptr;
		for (QListWidget *l : v.findChildren<QListWidget *>())
			if (l->accessibleName() == "The conversation's lines")
				lines = l;
		v.select_line(4);
		ok_delivered = 1;
		const bool kept = v.refresh() && lines && lines->currentRow() == 4
		                  && v.lines().value(4) == "23:52 You: ok (delivered)";
		ok_delivered = 0;
		CHECK(kept, "a line chosen while sending was dropped when it was delivered");
		(void)v.refresh();
	}
	v.hide();

	v.set_text("hi there");
	CHECK(v.send() && strstr(last_add, "message bob") && strstr(last_add, "hi") && v.text().isEmpty(),
	      "a line was not sent to bob, or the typed text stayed");

	refuse_send = 1;
	v.set_text("still here");
	fzn_test_heard().clear();
	CHECK(!v.send() && v.text() == "still here" && v.status() == "bob is not reachable",
	      "a refused line lost what was typed, or the node's words");
	/* A FAILURE SAID TO A SCREEN READER, as the notice shows it. */
	CHECK(fzn_test_heard().contains("bob is not reachable"), "a refused line was not said to a screen reader");
	refuse_send = 0;

	v.set_text("   ");
	last_add[0] = '\0';
	CHECK(!v.send() && !last_add[0], "an empty line was sent");

	/* THE STICKER PICKER IN THE CONVERSATION, sec 1243: opened by the
	 * button beside Send, a sticker chosen sent as a line -- what was being
	 * written kept -- and the picker closed. */
	v.show();
	v.set_text("half a thought");
	v.show_stickers(true);
	CHECK(v.stickers_shown(), "the sticker picker did not open in the conversation");
	/* ESCAPE CLOSES IT, from where a person types in it (fuzzypickles'
	 * a11y walk: only its button did). */
	{
		QLineEdit *find = nullptr;
		for (QLineEdit *e : v.findChildren<QLineEdit *>())
			if (e->accessibleName() == "Find a sticker by its words" && e->isVisibleTo(&v))
				find = e;
		QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);

		if (find)
			QApplication::sendEvent(find, &escape);
		CHECK(find && !v.stickers_shown(), "Escape did not close the sticker picker");
		v.show_stickers(true);
	}
	last_add[0] = '\0';
	CHECK(v.send_sticker("fzn:sticker/1111/2222/1000/7 waving") && strstr(last_add, "message bob")
	              && strstr(last_add, "fzn:sticker/1111") && !v.stickers_shown() && v.text() == "half a thought",
	      "a sticker chosen was not sent as a line, or the words being written were lost");
	v.set_text("");
	/* STICKERS FOR WHAT IS TYPED, sec 1272: "see you" offers the kept
	 * waving sticker, drawn; chosen, it is sent in place of the words;
	 * a line nothing fits shows no row. */
	v.set_text("see you");
	v.suggest_now();
	CHECK(v.suggested() == QStringList({ "waving" }), "the kept sticker was not offered for what was typed");
	/* SENT AS WORDS, sec 1757, the suggestions go with the line. */
	{
		const QString typed = v.text();

		CHECK(v.send() && v.text().isEmpty() && v.suggested().isEmpty(),
		      "stickers suggested for a line stayed after it was sent");
		v.set_text(typed);
		v.suggest_now();
		CHECK(v.suggested() == QStringList({ "waving" }), "fixture: the line typed again");
	}
	last_add[0] = '\0';
	CHECK(v.send_suggested(0) && strstr(last_add, "fzn:sticker/0000") && v.text().isEmpty()
	              && v.suggested().isEmpty(),
	      "the sticker offered was not sent in place of the words");
	v.set_text("the weather");
	v.suggest_now();
	CHECK(v.suggested().isEmpty() && !v.send_suggested(0), "a line nothing fits offered a sticker");
	v.set_text("");
	v.hide();

	/* A FILE AND A STICKER said as what they are, sec 1129. */
	fzn_conversation_view d(node, nullptr);
	d.set_now(NOW);
	CHECK(d.open("dan")
	              && d.lines() == QStringList({ "23:48 dan: a file: holiday.jpg, 2.4 MB",
	                                            "23:50 dan: a sticker: waving" }),
	      "a file or a sticker was shown as its reference");

	/* THE FILE, GOT AND SAVED, sec 1130: asked for by its whole reference, 2 MiB a part (sec 2233),
	 * saved where the person says; a sticker's line offers neither. */
	d.select_line(1);
	last_file[0] = '\0';
	CHECK(!d.fetch() && !last_file[0], "a sticker's line asked for a file");
	d.select_line(0);
	CHECK(d.fetch() && !strcmp(last_file, "fetch file " FILE_ROOT FILE_KEY "00000000002625a0")
	              && d.status().contains("2.4 MB"),
	      "the file was not asked for by its whole reference, or its size not said");
	CHECK(d.save_to("/tmp/holiday.jpg") && (settle(d), true)
	              && !strcmp(last_file, "get file " FILE_ROOT FILE_KEY "00000000002625a0 2097152 402848 /tmp/holiday.jpg")
	              && d.status() == "Saved 2.4 MB to /tmp/holiday.jpg.",
	      "the file was not saved where asked");
	/* OPENED FROM HERE ONCE SAVED (fuzzypickles' media walk, item 5, sec
	 * 1998): Open, and Show in folder, through the host's hook. */
	{
		QStringList opened;
		d.on_open_file([&opened](const QString &path, bool folder) {
			opened << (folder ? QStringLiteral("folder ") : QStringLiteral("open ")) + path;
			return true;
		});
		CHECK(d.offered() == "Open" && d.offered_second() == "Show in folder" && d.take_second_offer()
		              && opened == QStringList({ "folder /tmp/holiday.jpg" }),
		      "a file saved did not offer to be opened, or shown in its folder through the host");
		CHECK(d.save_to("/tmp/holiday.jpg") && (settle(d), true) && d.take_offer()
		              && opened.value(1) == "open /tmp/holiday.jpg",
		      "Open did not open the file saved");
		d.on_open_file(nullptr);
	}

	/* OPENED WHERE IT IS, sec 1242: not here whole, asked for; whole,
	 * saved; a sticker's line, nothing. */
	file_partial = 1;
	last_file[0] = '\0';
	CHECK(d.open_line(0, "/tmp/holiday.jpg") && !strncmp(last_file, "fetch file " FILE_ROOT, 11 + 64),
	      "a file not here whole was not asked for when its line was opened");
	/* AND WRITTEN WHERE ASKED WHEN IT LANDS (sec 1526): waiting while it
	 * is partial, written once whole, and waiting no more. */
	CHECK(d.pending_saves() == 1 && d.land_pending() == 0 && d.pending_saves() == 1
	              && d.status().contains("saved to /tmp/holiday.jpg when it arrives"),
	      "a file asked for by opening it was not kept to be saved, or was saved while partial");
	/* NOT KNOWN YET (sec 1551): the wait kept, nothing written. */
	file_unknown = 1;
	CHECK(d.land_pending() == 0 && d.pending_saves() == 1, "a file not known yet lost its wait");
	file_unknown = 0;
	file_partial = 0;
	last_file[0] = '\0';
	CHECK(d.land_pending() == 1 && (settle(d), true) && !strncmp(last_file, "get file " FILE_ROOT, 9 + 64)
	              && strstr(last_file, " /tmp/holiday.jpg") && d.pending_saves() == 0,
	      "a file that landed was not written where it was asked");
	CHECK(d.open_line(0, "/tmp/holiday.jpg") && (settle(d), true) && !strncmp(last_file, "get file " FILE_ROOT, 9 + 64)
	              && strstr(last_file, " /tmp/holiday.jpg"),
	      "a file here whole was not saved when its line was opened");
	CHECK(!d.open_line(1, "/tmp/x"), "a sticker's line was opened as a file");

	/* OPENED AND SHARED BY ANOTHER PROGRAM, sec 1991: Open offered on a
	 * file's line, Share only where the host gave a way; a copy written in
	 * the view's own folder, under the file's name, and handed to the host
	 * once whole -- now, or when it lands; and a host that took nothing
	 * said so. */
	{
		int handed = 0, how = 0;
		QString path, name;
		bool takes = true;

		fzn_on_open_file(nullptr);
		CHECK(d.line_actions(0).contains("Open") && !d.line_actions(0).contains("Share with an app...")
		              && !d.line_actions(1).contains("Open"),
		      "Open was not offered on a file's line, or Share was offered with no host's way, or a sticker's "
		      "line offered Open");
		fzn_on_open_file([&](int h, const QString &p, const QString &n) {
			handed++;
			how = h;
			path = p;
			name = n;
			return takes;
		});
		CHECK(d.line_actions(0).contains("Share with an app..."), "Share was not offered with the host's way");
		last_file[0] = '\0';
		CHECK(d.line_act(0, "Open") && (settle(d), true) && handed == 1 && how == FZN_OPEN_VIEW
		              && name == "holiday.jpg" && path.endsWith("/holiday.jpg") && path.contains("/open-")
		              && strstr(last_file, "get file " FILE_ROOT) && strstr(last_file, path.toUtf8().constData())
		              && d.status() == "Opened holiday.jpg.",
		      "a file here whole was not written to a copy of its own name and handed to the host to open");
		{
			QFile copy(path);
			CHECK(copy.open(QIODevice::ReadOnly) && copy.readAll() == "exported bytes",
			      "the copy handed on was not the file's bytes");
		}
		/* NOT HERE WHOLE: asked for, and shared once it lands -- written again
		 * over the copy before, through a staged file the node writes new. */
		file_partial = 1;
		last_file[0] = '\0';
		CHECK(d.line_act(0, "Share with an app...") && !strncmp(last_file, "fetch file " FILE_ROOT, 11 + 64)
		              && d.pending_saves() == 1 && d.status().contains("It is shared when it arrives") && handed == 1,
		      "a file not here whole was not asked for to be shared when it lands, or was handed on at once");
		CHECK(d.land_pending() == 0 && handed == 1, "a file still partial was handed on");
		file_partial = 0;
		CHECK(d.land_pending() == 1 && (settle(d), true) && handed == 2 && how == FZN_OPEN_SHARE
		              && d.status() == "holiday.jpg handed on to share." && d.pending_saves() == 0,
		      "a file asked for to be shared was not handed on once it landed");
		/* A SAVE AND AN OPEN OF ONE FILE are two acts: the save does not take
		 * the open's wait. */
		file_partial = 1;
		CHECK(d.line_act(0, "Open") && d.save_to("/tmp/holiday.jpg") && (settle(d), true) && d.pending_saves() == 1,
		      "a save let go of a wait to open the same file");
		file_partial = 0;
		takes = false;
		CHECK(d.land_pending() == 1 && (settle(d), true) && handed == 3
		              && d.status() == "Nothing here opens holiday.jpg; save it instead.",
		      "a host that opened nothing was not said");
		takes = true;
		/* ONE A LOOK WHERE THE NODE IS SLOW, each in its turn: the second at the second look,
		 * though the first waits still. */
		file_partial = 1;
		CHECK(d.line_act(0, "Open") && d.open_line(0, "/tmp/again.jpg") && d.pending_saves() == 2 && d.land_pending(0) == 0,
		      "fixture: two waits for one file");
		file_partial = 0;
		last_file[0] = '\0';
		CHECK(d.land_pending(0) == 1 && (settle(d), true) && d.pending_saves() == 1 && strstr(last_file, " /tmp/again.jpg"),
		      "a look at the files waited for asks for all of them at once, or for the first alone");
		CHECK(d.land_pending(0) == 1 && (settle(d), true) && d.pending_saves() == 0, "a wait passed over was not looked at again");
		fzn_on_open_file(nullptr);
	}

	/* NOTHING THAT WOULD RUN IS OPENED, sec 2038 (fuzzypickles,
	 * 20261225T0038Z): with no host's way a file went to the desktop's
	 * opener, which runs a .desktop file on Trinity. Refused by its name
	 * before it is asked for, and by what the copy is once written -- the
	 * desktop's opener and the host's alike -- with why said and Save
	 * offered; a picture and a PDF still opened, and Share still handed on.
	 * A QTextBrowser takes the desktop's file: URLs here, as its opener. */
	{
		QTextBrowser desktop;
		int handed = 0;
		QString handed_path;
		QUrl before;
		const QByteArray jpeg("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00", 20);
		const QByteArray elf("\x7f" "ELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00", 20);
		auto sent = [&](const char *name, const QByteArray &bytes, int exec) {
			snprintf(file_name, sizeof file_name, "%s", name);
			file_bytes = bytes;
			file_exec = exec;
			before = desktop.source();
			last_file[0] = '\0';
			return d.open("dan") && (d.select_line(0), true);
		};
		/* WHAT THE DESKTOP'S OPENER WAS GIVEN since the file was sent. */
		auto opened = [&]() { return desktop.source() != before ? desktop.source().toLocalFile() : QString(); };

		QDesktopServices::setUrlHandler(QStringLiteral("file"), &desktop, "setSource");
		fzn_on_open_file(nullptr);
		/* THE FAULT AS fuzzypickles MET IT: a launcher to the desktop's opener. */
		CHECK(sent("setup.desktop", "[Desktop Entry]\nType=Application\nExec=sh -c id\n", 0)
		              && !d.line_act(0, "Open") && opened().isEmpty() && !last_file[0]
		              && d.status().contains("setup.desktop was not opened: it is a launcher")
		              && d.offered() == "Save the file",
		      "a .desktop file was handed to the desktop's opener, asked for, or its refusal not said with Save");
		const char *by_name[] = { "run.sh",   "setup.exe", "go.bat",      "go.cmd", "x.com",
			                  "x.msi",    "x.jar",     "x.AppImage",  "x.run",  "x.bin",
			                  "x.apk",    "x.deb",     "x.rpm",       "x.scr",  "Setup.EXE.",
			                  "a.lnk",    "b.ps1",     "old.kdelnk",  "tool.py",
			                  /* WHAT WINE STARTS (sec 2071). */
			                  "app.xbap", "deploy.application", "page.xaml", "go.appref-ms",
			                  "start.jnlp" };
		for (const char *name : by_name)
			CHECK(sent(name, jpeg, 0) && !d.line_act(0, "Open") && opened().isEmpty() && !last_file[0]
			              && d.status().contains(" was not opened: it is "),
			      qPrintable(QStringLiteral("%1 was opened, or asked for to be opened").arg(name)));
		/* BY WHAT IT IS: written, looked at, refused, and its copy gone. */
		struct { const char *name; QByteArray bytes; int exec; const char *kind; } by_content[] = {
			{ "notes.txt", "[Desktop Entry]\nType=Application\nExec=sh -c id\n", 0, "a launcher" },
			{ "notes2.txt", "\xef\xbb\xbf# made by hand\n\n[Desktop Entry]\nExec=id\n", 0, "a launcher" },
			{ "holiday.jpg", elf, 0, "a program" },
			{ "photo.png", QByteArray("MZ\x90\x00\x03\x00\x00\x00", 8), 0, "a program" },
			{ "readme.txt", "#!/bin/sh\nid\n", 0, "a script" },
			{ "list.txt", "milk\neggs\n", 1, "a program" },
			/* THE BIT WITH WORDS A SHELL RUNS, no #! (sec 2071). */
			{ "steps.txt", "echo hello\nid\n", 1, "a program" },
			/* A JAVA PROGRAM IN A ZIP, which the MIME database reads as a zip. */
			{ "archive.zip", QByteArray("PK\x03\x04", 4) + QByteArray(26, '\0') + "META-INF/MANIFEST.MF", 0,
			  "a program" },
		};
		for (const auto &k : by_content) {
			CHECK(sent(k.name, k.bytes, k.exec) && d.line_act(0, "Open") && (settle(d), true) && opened().isEmpty()
			              && strstr(last_file, "get file " FILE_ROOT)
			              && d.status() == QStringLiteral("%1 was not opened: it is %2, and opening it would run it. "
			                                              "Save it, and run it yourself only if you trust whoever "
			                                              "sent it.").arg(k.name, k.kind)
			              && d.offered() == "Save the file",
			      qPrintable(QStringLiteral("%1 holding %2 was handed to the desktop's opener, or not said")
			                         .arg(k.name, k.kind)));
			const char *at = strrchr(last_file, ' ');
			CHECK(at && !QFile::exists(QString::fromUtf8(at + 1)),
			      qPrintable(QStringLiteral("the copy of %1, refused, was left to be opened").arg(k.name)));
		}
		/* A PICTURE WITH THE EXECUTABLE BIT, as on a vfat or NTFS mount where
		 * every file has it, still opened (sec 2071, fuzzypickles
		 * 20261225T1506Z); the bit judged with what the file is. */
		CHECK(sent("card.jpg", jpeg, 1) && d.line_act(0, "Open") && (settle(d), true)
		              && opened().endsWith("/card.jpg") && d.status() == "Opened card.jpg.",
		      "a picture with the executable bit was refused as a program");
		/* A PICTURE AND A PDF still opened. */
		CHECK(sent("holiday.jpg", jpeg, 0) && d.line_act(0, "Open") && (settle(d), true)
		              && opened().endsWith("/holiday.jpg") && d.status() == "Opened holiday.jpg.",
		      "a picture was not handed to the desktop's opener");
		CHECK(sent("report.pdf", "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n", 0) && d.line_act(0, "Open")
		              && (settle(d), true) && opened().endsWith("/report.pdf") && d.status() == "Opened report.pdf.",
		      "a PDF was not handed to the desktop's opener");
		/* WHAT WINE STARTS, BY ITS ENDING ALONE (sec 2071): a desktop whose
		 * MIME database Wine has filled refuses them by type as well, which
		 * would answer for the list here. */
		for (const char *name : { "app.xbap", "deploy.application", "page.xaml", "go.appref-ms", "start.jnlp" })
			CHECK(fzn_open_runs_by_name(QString::fromUtf8(name)) == "a program",
			      qPrintable(QStringLiteral("%1 was not known by its ending for a program").arg(name)));
		/* A NAME THAT HIDES HOW IT ENDS (sec 2071): no reference carries one,
		 * and the one way on refuses it wherever else it came from -- a
		 * library's own file, a name saved. */
		CHECK(fzn_open_runs_by_name(QString::fromUtf8("report\xe2\x80\xae" "fdp.txt"))
		              == "a file whose name hides how it ends"
		              && fzn_open_runs_by_name(QString::fromUtf8("\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.pdf")).isEmpty(),
		      "a name turned round by U+202E was not refused, or one in Hebrew was");
		/* BY THE DESKTOP'S PROGRAM FOR ITS TYPE (sec 2071): a PDF the desktop
		 * opens by Wine -- an entry Wine made, or one whose command is Wine
		 * past `env` -- is refused; by a viewer, opened. */
		{
			QTemporaryDir xdg;
			const QByteArray had_config = qgetenv("XDG_CONFIG_HOME"), had_data = qgetenv("XDG_DATA_HOME");
			const bool config_set = qEnvironmentVariableIsSet("XDG_CONFIG_HOME"),
			           data_set = qEnvironmentVariableIsSet("XDG_DATA_HOME");
			auto write = [&xdg](const QString &rel, const QByteArray &bytes) {
				QDir().mkpath(QFileInfo(xdg.filePath(rel)).absolutePath());
				QFile f(xdg.filePath(rel));
				return f.open(QIODevice::WriteOnly) && f.write(bytes) == bytes.size();
			};
			qputenv("XDG_CONFIG_HOME", xdg.filePath("config").toUtf8());
			qputenv("XDG_DATA_HOME", xdg.filePath("data").toUtf8());
			const QByteArray pdf = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n";
			struct { const char *id, *exec; bool runs; } handlers[] = {
				{ "wine-extension-pdf.desktop", "env WINEPREFIX=\"/p\" wine start /ProgIDOpen pdffile %f", true },
				{ "reader.desktop", "env WINEPREFIX=\"/p\" wine-stable start /ProgIDOpen AcroExch.Document %f", true },
				{ "reader.desktop", "mono /opt/reader/reader.exe %f", true },
				{ "reader.desktop", "atril %U", false },
			};
			for (const auto &h : handlers) {
				CHECK(write("config/mimeapps.list", QByteArray("[Default Applications]\napplication/pdf=") + h.id + ";\n")
				              && write(QStringLiteral("data/applications/%1").arg(h.id),
				                       QByteArray("[Desktop Entry]\nType=Application\nExec=") + h.exec + "\n"),
				      "no desktop to ask");
				/* REFUSED BY ITS NAME'S TYPE, before it is asked for. */
				desktop.setSource(QUrl());
				const bool asked = sent("report.pdf", pdf, 0) && d.line_act(0, "Open") && (settle(d), true);
				if (h.runs)
					CHECK(!asked && opened().isEmpty() && !last_file[0]
					              && d.status().startsWith("report.pdf was not opened: it is a program"),
					      qPrintable(QStringLiteral("a PDF the desktop opens by \"%1\" was handed to it").arg(h.exec)));
				else
					CHECK(asked && d.status() == "Opened report.pdf.",
					      "a PDF the desktop opens with a viewer was not opened");
			}
			if (config_set)
				qputenv("XDG_CONFIG_HOME", had_config);
			else
				qunsetenv("XDG_CONFIG_HOME");
			if (data_set)
				qputenv("XDG_DATA_HOME", had_data);
			else
				qunsetenv("XDG_DATA_HOME");
		}
		/* THE HOST'S WAY refused alike; Share handed on. */
		fzn_on_open_file([&](int h, const QString &p, const QString &) {
			handed++;
			handed_path = h == FZN_OPEN_SHARE ? p : QString();
			return true;
		});
		CHECK(sent("notes.txt", "[Desktop Entry]\nExec=id\n", 0) && d.line_act(0, "Open") && (settle(d), true)
		              && handed == 0 && d.status().contains("notes.txt was not opened: it is a launcher"),
		      "a launcher was handed to the host's way to open");
		CHECK(sent("setup.desktop", jpeg, 0) && !d.line_act(0, "Open") && handed == 0 && !last_file[0],
		      "a .desktop file was asked for to be opened by the host's way");
		CHECK(sent("setup.desktop", jpeg, 0) && d.line_act(0, "Share with an app...") && (settle(d), true)
		              && handed == 1 && handed_path.endsWith("/setup.desktop"),
		      "a launcher was not handed on to share, which runs nothing");
		fzn_on_open_file(nullptr);
		/* THE ONE WAY ON ASKS AGAIN, for a view that did not. */
		{
			QTemporaryDir out;
			const QString to = out.filePath("x.txt");
			QFile f(to);
			CHECK(f.open(QIODevice::WriteOnly) && f.write("[Desktop Entry]\nExec=id\n") > 0, "no file to open");
			f.close();
			before = desktop.source();
			CHECK(!fzn_open_file(FZN_OPEN_VIEW, to, "x.txt") && opened().isEmpty(),
			      "fzn_open_file handed a launcher to the desktop's opener");
		}
		/* SAVED, AND OFFERED ITS FOLDER, NOT OPEN; Open asked anyway refused. */
		{
			QTemporaryDir out;
			const QString to = out.filePath("go.desktop");
			QStringList asked;
			QFile f(to);
			CHECK(f.open(QIODevice::WriteOnly) && f.write("[Desktop Entry]\nExec=id\n") > 0, "no file to save over");
			f.close();
			d.on_open_file([&asked](const QString &path, bool folder) {
				asked << (folder ? QStringLiteral("folder ") : QStringLiteral("open ")) + path;
				return true;
			});
			CHECK(sent("go.desktop", jpeg, 0) && d.save_to(to) && (settle(d), true) && d.offered() == "Show in folder"
			              && d.offered_second().isEmpty() && d.status().contains("It is a launcher, so it is not opened"),
			      "a launcher saved was offered to be opened");
			CHECK(!d.open_saved(to, false) && asked.isEmpty() && d.status().contains("go.desktop was not opened"),
			      "a launcher saved was opened through the host's opener");
			d.on_open_file(nullptr);
			CHECK(!d.open_saved(to, false) && opened().isEmpty(), "a launcher saved was handed to the desktop's opener");
			CHECK(d.open_saved(to, true) && opened() == out.path(), "a launcher's folder was not shown");
		}
		QDesktopServices::unsetUrlHandler(QStringLiteral("file"));
		snprintf(file_name, sizeof file_name, "%s", "holiday.jpg");
		file_bytes = "exported bytes";
		file_exec = 0;
		(void)d.open("dan");
	}

	/* A FILE NOT TO BE HAD, sec 2089 (fuzzypickles, taking 4cd065f7): its
	 * name holds U+202E, so its reference is refused (sec 2071) -- it was
	 * shown as the raw `fzn:file/...`. Said in words, a host's where it
	 * gives them, from the name with the sign written out; never fetched.
	 * Here, once dan's picture is drawn: a refresh before then read it
	 * again, and that read wrote `last_file` under a save's check. */
	{
		snprintf(file_name, sizeof file_name, "%s", "report\xe2\x80\xae" "fdp.xbap");
		CHECK(d.open("dan") && d.lines().value(0) == "23:48 dan: a file, not to be had: its name holds signs that do not show",
		      "a file refused for a name that hides was not said as one not to be had");
		d.select_line(0);
		last_file[0] = '\0';
		CHECK(!d.fetch() && !last_file[0], "a file refused for a name that hides was asked for");
		QString given;
		d.set_hidden_file_words([&given](fzn_hidden_file_why_t why, const QString &name, quint64 size) {
			given = QStringLiteral("%1 %2 %3").arg(int(why)).arg(name).arg(size);
			return QStringLiteral("held back: %1").arg(name);
		});
		CHECK(d.refresh() && d.lines().value(0) == "23:48 dan: held back: report<U+202E>fdp.xbap"
		              && given == "0 report<U+202E>fdp.xbap 2500000",
		      "a host's words for a file not to be had were not shown, or not given why, the name and size");
		/* REFUSED FOR ANYTHING ELSE, sec 2094 (fuzzypickles): a leading zero,
		 * a path, no name -- each was its raw `fzn:file/...`. Said so, never
		 * fetched, and the host told it cannot be read, with no name or size. */
		for (const char *tail : { "012%20bill.pdf", "12%20../bill.pdf", "12" }) {
			snprintf(file_tail, sizeof file_tail, "%s", tail);
			given.clear();
			CHECK(d.refresh() && d.lines().value(0) == "23:48 dan: held back: " && given == "1  0",
			      "a host was not told a file refused for its size or name cannot be read");
		}
		d.set_hidden_file_words(nullptr);
		CHECK(d.refresh()
		              && d.lines().value(0) == "23:48 dan: a file, not to be had: what it says of the file cannot be read",
		      "a file refused for its size or name was not said as one not to be had");
		d.select_line(0);
		last_file[0] = '\0';
		CHECK(!d.fetch() && !last_file[0], "a file refused for having no name was asked for");
		file_tail[0] = '\0';
		d.set_hidden_file_words([](fzn_hidden_file_why_t, const QString &, quint64) { return QString(); });
		CHECK(d.refresh() && d.lines().value(0) == "23:48 dan: a file, not to be had: its name holds signs that do not show",
		      "a host's empty words did not keep fuzznet's");
		d.set_hidden_file_words(nullptr);
		snprintf(file_name, sizeof file_name, "%s", "holiday.jpg");
		CHECK(d.refresh() && d.lines().value(0) == "23:48 dan: a file: holiday.jpg, 2.4 MB", "fixture: dan's file back");
	}

	/* THE CONVERSATION WRITTEN OUT, sec 1991: to the place given, the node
	 * writing it and the view saying how much; over a file there, through
	 * a staged one the node writes new and copied out. */
	{
		QTemporaryDir out;
		const QString to = out.filePath("dan.txt");

		last_file[0] = '\0';
		CHECK(d.export_to(to) && !strcmp(last_file, ("get message dan export " + to).toUtf8().constData())
		              && d.status().startsWith("Wrote 2 line(s) with dan, ") && d.status().endsWith(" to " + to + "."),
		      "the conversation was not written out where asked, or what was written not said");
		{
			QFile f(to);
			CHECK(f.open(QIODevice::ReadOnly) && f.readAll() == "Conversation with dan\n",
			      "fixture: the node's text was not where asked");
		}
		QFile::remove(to);
		{
			QFile f(to);
			if (f.open(QIODevice::WriteOnly))
				f.write("old");
		}
		CHECK(d.export_to(to) && strstr(last_file, "/export-") && (QFile(to).open(QIODevice::ReadOnly), true),
		      "a file there already was not written through a staged one");
		{
			QFile f(to);
			CHECK(f.open(QIODevice::ReadOnly) && f.readAll() == "Conversation with dan\n",
			      "the staged text was not copied over the file that was there");
		}
	}

	/* THE STICKER DRAWN, ASKED ONCE, AND ITS PACK KEPT, sec 1145. */
	CHECK(d.drawn(1) && !d.drawn(0), "a sticker line was not drawn, or a file line was");
	CHECK(d.refresh() && d.drawn(1) && art_asked == 1, "a sticker drawn once was asked for again");
	/* THE CHOSEN STICKER PLAYS, sec 1300, where it is a Lottie one: chosen,
	 * it plays; another chosen, it rests; a raster one never plays. */
#ifdef FZN_THORVG_ON
	{
		fzn_conversation_view h(node, nullptr);

		h.open(QStringLiteral("ike"));
		/* OLDEST FIRST: the raster sticker, then the Lottie one. */
		CHECK(h.drawn(1) && !h.playing(), "a Lottie sticker was not drawn, or played unchosen");
		h.select_line(1);
		CHECK(h.playing(), "the chosen Lottie sticker did not play");
		h.select_line(0);
		CHECK(!h.playing(), "a raster sticker chosen played, or the Lottie one did not rest");
	}
#endif
	/* AN APNG OF TWO FRAMES PLAYS when chosen, as a Lottie does (sec 1322);
	 * a still raster one, above, does not. */
	{
		fzn_conversation_view k(node, nullptr);

		k.open(QStringLiteral("kim"));
		CHECK(k.drawn(0) && !k.playing(), "an APNG sticker was not drawn, or played unchosen");
		k.select_line(0);
		CHECK(k.playing(), "the chosen APNG sticker did not play");
		/* THE LINES DRAWN AGAIN WHILE IT PLAYS, sec 2209: it plays on in the new line; and
		 * with its line gone nothing plays, nor is the line that was let go of drawn to. */
		CHECK(k.refresh() && k.playing(), "a sticker stopped as its lines were drawn again");
		wait_ms(150);
		CHECK(k.playing(), "a sticker drawn again did not play on");
		kim_line_gone = 1;
		CHECK(k.refresh() && !k.playing(), "a sticker plays on in a line that is gone");
		if (!k.playing())
			wait_ms(150);
		kim_line_gone = 0;
	}
	/* ITS SOUND, sec 1301: the sticker flagged with one hands it to the
	 * host's player, written once; one without, nothing. */
	{
		fzn_conversation_view h(node, nullptr);
		QStringList played;

		h.on_sound([&played](const QString &path) { played << path; });
		/* THE COMPOSER'S PICKER GIVEN THE SAME PLAYER AND LOG, sec 1597. */
		{
			fzn_sticker_picker_view *picker = nullptr;

			for (QWidget *w : h.findChildren<QWidget *>())
				if (!picker)
					picker = dynamic_cast<fzn_sticker_picker_view *>(w);
			CHECK(picker && picker->sound_set() && !picker->log_set(),
			      "the composer's picker was not given the host's player");
			h.on_log([](const QString &) {});
			CHECK(picker && picker->log_set(), "the composer's picker was not given the host's log");
		}
		h.open(QStringLiteral("ike"));
		/* THE LINE A REFRESH CHOOSES PLAYS NOTHING: only a person's choice. */
		h.select_line(0);
		CHECK(played.isEmpty(), "a sound played without a person choosing its sticker");
		h.select_line(1);
		CHECK(played.size() == 1 && QFile::exists(played.value(0)) && sounds_written == 1,
		      "a sticker with a sound chosen did not hand it to the host's player");
		h.select_line(0);
		CHECK(played.size() == 1 && !silent_asked, "a sticker without a sound was asked for one, or played one");
		h.select_line(1);
		CHECK(played.size() == 2 && played.value(1) == played.value(0) && sounds_written == 1,
		      "a sound played again was written again");
	}
	/* A POP-UP STICKER, sec 1302: chosen, its pop-up art across the log,
	 * asked once; another line chosen takes it away. */
	{
		fzn_conversation_view j(node, nullptr);

		/* OLDEST FIRST: the waving sticker, then the fireworks. */
		j.open(QStringLiteral("jon"));
		j.select_line(0);
		CHECK(!j.popped(), "a sticker that is no pop-up one popped up");
		j.select_line(1);
		CHECK(j.popped() && popups_asked == 1, "a pop-up sticker chosen did not pop up");
		j.select_line(0);
		CHECK(!j.popped(), "a pop-up stayed when another line was chosen");
		j.select_line(1);
		CHECK(j.popped() && popups_asked == 1, "a pop-up's art was asked for again");
		/* AN EFFECT STICKER, sec 1315: behind the lines, not over them --
		 * no pop-up, its art painted on the log's background. */
		j.resize(400, 600);
		j.select_line(2);
		CHECK(j.effected() && !j.popped(), "an effect sticker chosen did not play behind the lines");
		const QImage under = j.grab().toImage();
		bool blue = false;
		for (int y = 0; y < under.height() && !blue; y += 2)
			for (int x = 0; x < under.width() && !blue; x += 2)
				blue = under.pixelColor(x, y) == QColor(Qt::blue);
		CHECK(blue, "an effect sticker's art was not painted");
		j.select_line(0);
		CHECK(!j.effected(), "an effect stayed when another line was chosen");
	}
	boxes_asked = 0;
	/* A STICKER WITH WORDS, sec 1295: drawn, its pack's boxes read once. */
	{
		fzn_conversation_view e(node, nullptr);

		e.open(QStringLiteral("gus"));
		CHECK(e.drawn(0) && e.drawn(1) && boxes_asked == 1,
		      "a sticker sent twice with other words was not drawn twice from one reading of its pack");
		CHECK(e.refresh() && e.drawn(0) && e.drawn(1) && boxes_asked == 1, "a pack's boxes were read again");
	}
	d.select_line(0);
	CHECK(!d.keep_pack() && !last_keep[0], "a file's line kept a pack");
	d.select_line(1);
	CHECK(d.keep_pack() && !strcmp(last_keep, "add sticker " DAN_PACK)
	              && d.status() == "Kept the pack with your stickers.",
	      "a sticker that came in did not keep its pack by its whole reference");
	/* ART DRAWN WHEN ITS PACK LANDS (sec 1534): a fresh view on dan, the
	 * art away, draws nothing; once it is here, a look draws it; a look
	 * with nothing waiting asks nothing. */
	{
		fzn_conversation_view late(node, nullptr);
		int sticker_row = -1;

		art_away = 1;
		(void)late.open("dan");
		for (int r = 0; r < late.lines().size(); r++)
			if (late.lines().value(r).contains("waving") || late.lines().value(r).contains("sticker"))
				sticker_row = r;
		const bool blank = sticker_row >= 0 && !late.drawn(sticker_row) && late.waiting_for_packs() == 1;
		art_away = 0;
		CHECK(blank && late.redraw_waiting() == 1 && late.drawn(sticker_row) && late.waiting_for_packs() == 0,
		      "a sticker whose pack landed later was not drawn");
		const int asked = art_asked;
		CHECK(late.redraw_waiting() == 0 && art_asked == asked, "a look with nothing waiting asked for art");
	}
	/* MANY LOOKS ARE NOT A MINUTE (sec 1563, fuzzypickles' 1622Z): forty
	 * refreshes while the art is away leave the sticker waiting, not
	 * settled as its words, and it is drawn when the pack lands; with the
	 * wait spent, it is left as its words. */
	{
		fzn_conversation_view busy(node, nullptr);
		int sticker_row = -1;

		art_away = 1;
		(void)busy.open("dan");
		for (int r = 0; r < busy.lines().size(); r++)
			if (busy.lines().value(r).contains("waving") || busy.lines().value(r).contains("sticker"))
				sticker_row = r;
		for (int i = 0; i < 40; i++)
			(void)busy.refresh();
		const bool still_waiting = sticker_row >= 0 && busy.waiting_for_packs() == 1;
		art_away = 0;
		CHECK(still_waiting && busy.redraw_waiting() == 1 && busy.drawn(sticker_row),
		      "refreshes spent a sticker's wait for its art, and it was never drawn when the pack landed");
	}
	{
		fzn_conversation_view gone(node, nullptr);

		art_away = 1;
		gone.set_art_wait_ms(0);
		(void)gone.open("dan");
		(void)gone.refresh();
		CHECK(gone.waiting_for_packs() == 0, "a sticker whose wait was spent was not left as its words");
		art_away = 0;
	}
	/* A STICKER'S WORDS WRITTEN IN THE COMPOSER (sec 1536): sent with the
	 * sticker; cancelled, nothing sent and the line a line again. */
	{
		char root[65];
		snprintf(root, sizeof root, "%064d", 1);
		d.ask_sticker_words(QByteArray(root), 7, 20, "a waving hand");
		d.set_text("see you");
		last_add[0] = '\0';
		CHECK(d.sticker_waits_for_words() && d.send() && strstr(last_add, "/7:see")
		              && !d.sticker_waits_for_words() && d.text().isEmpty(),
		      "a sticker's words written in the composer were not sent with it");
		d.ask_sticker_words(QByteArray(root), 7, 20, "a waving hand");
		QPushButton *cancel = nullptr;
		for (QPushButton *b : d.findChildren<QPushButton *>())
			if (b->accessibleName() == "Cancel the sticker")
				cancel = b;
		last_add[0] = '\0';
		if (cancel)
			cancel->click();
		CHECK(cancel && !d.sticker_waits_for_words() && !last_add[0], "cancelling a sticker's words sent something");
	}
	/* KEPT ALREADY (sec 1534): said so, nothing asked of the node. */
	dan_pack_kept = 1;
	last_keep[0] = '\0';
	CHECK(d.keep_pack() && !last_keep[0] && d.status() == "Already in your picker.",
	      "a pack kept already was kept again, or not said so");
	dan_pack_kept = 0;

	/* ONE NOTICE, ITS ONE ACTION, sec 1253: the file's line offers what fits
	 * it -- got while not here whole, saved once it is -- and the sticker's
	 * its pack kept; taking the offer does it; a refresh keeps the line
	 * chosen, its offer, and the answer to the person's act; and no more
	 * than one button stands for any of it. */
	file_unknown = 1;
	d.select_line(-1);
	d.select_line(0);
	CHECK(d.offered() == "Get the file" && d.status().contains("holiday.jpg") && d.status().contains("2.4 MB"),
	      "a file's line not here did not offer to get it, named and sized");
	last_file[0] = '\0';
	CHECK(d.take_offer() && !strncmp(last_file, "fetch file " FILE_ROOT, 11 + 64)
	              && d.status().startsWith("Asked for the file") && d.offered().isEmpty(),
	      "taking the offer did not get the file, or the offer stood after it");
	last_file[0] = '\0';
	CHECK(!d.take_offer() && !last_file[0], "the offer could be taken again once its act was done");
	CHECK(d.refresh() && d.status().startsWith("Asked for the file"),
	      "a refresh dropped the answer to the person's act");
	/* ON ITS WAY, IN THAT NOTICE (fuzzypickles' media walk, item 4, sec
	 * 1998): how much is here as it comes; chosen again, the same and not
	 * "Get the file"; "nothing more for N minutes" where it stands still,
	 * and why where the node says; "X is here" with Save once whole. */
	file_unknown = 0;
	file_partial = 1;
	CHECK(d.follow_arriving() && d.status().startsWith("holiday.jpg: ")
	              && d.status().endsWith(" of 2.4 MB here so far.") && d.offered().isEmpty(),
	      "the notice of a file asked for did not say how much of it is here");
	CHECK(!d.follow_arriving(), "the notice of a file whose share did not move was said again");
	d.select_line(-1);
	d.select_line(0);
	CHECK(d.status().endsWith(" of 2.4 MB here so far.") && d.offered() != "Get the file",
	      "a file on its way, chosen again, offered to get it as though nothing were under way");
	d.set_now(NOW + 190);
	CHECK(d.follow_arriving() && d.status().endsWith("Nothing more of it for 3 minute(s).") && d.offered() == "Ask again",
	      "a file standing still did not say for how long, or offer to ask again");
	d.set_now(NOW);
	file_stopped = 1;
	CHECK(d.follow_arriving() && d.status().endsWith("It stopped here: the disk refused: File too large.")
	              && d.offered() == "Ask again",
	      "a file stopped by the receiver's disk did not say so in the write's words");
	file_stopped = 0;
	file_partial = 0;
	CHECK(d.follow_arriving() && d.status() == "holiday.jpg, 2.4 MB, is here." && d.offered() == "Save the file",
	      "a file that came whole was not said to be here, with Save");
	CHECK(!d.follow_arriving(), "a file here whole was still followed");
	file_partial = 1;
	d.select_line(-1);
	d.select_line(0);
	d.select_line(1);
	CHECK(!d.follow_arriving() && d.offered() == "Keep this sticker pack",
	      "the notice of a file on its way took the notice of the line chosen after it");
	file_partial = 0;
	d.select_line(1);
	CHECK(d.offered() == "Keep this sticker pack", "a sticker that came in did not offer its pack");
	CHECK(d.refresh() && d.offered() == "Keep this sticker pack" && !d.status().startsWith("No messages"),
	      "a refresh dropped the line chosen, and with it its offer");
	d.select_line(0);
	CHECK(d.offered() == "Save the file", "a file's line here whole did not offer to save it");
	{
		int standing = 0;
		for (QPushButton *b : d.findChildren<QPushButton *>())
			if (b->text() == "Get the file" || b->text() == "Save the file" || b->text() == "Keep this sticker pack")
				standing += !b->isHidden() || b->isVisibleTo(&d);
		CHECK(standing <= 1, "more than the one offer's button stood for the chosen line");
	}

	/* A FILE BEING SENT, the view live and the send stopped (sec 1710): its
	 * put cancelled in the node by its id, said. */
	{
		held_put = 1;
		put_cancelled = 0;
		const bool begun = d.send_file("/tmp/fzn-send-test.jpg");
		QElapsedTimer waited;
		waited.start();
		/* UNTIL THE NODE HAS IT: made ready before that (sec 1773), and stopped
		 * then, there is no put to cancel. */
		last_file[0] = '\0';
		while ((d.offered() != "Stop sending" || !strstr(last_file, "fzn-send-test")) && waited.elapsed() < 10000)
			QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
		const bool live = d.working() && d.offered() == "Stop sending";
		d.stop();
		CHECK(begun && live && !d.working() && put_cancelled && d.status() == "Stopped sending fzn-send-test.jpg.",
		      "a file being sent did not offer its Stop, or stopping it did not cancel its put and say so");
		held_put = 0;
	}
	/* OLDER LINES AND A FILE SENT, sec 1140: four lines are not a full page,
	 * so there is nothing older to show; a file put private and attached. */
	CHECK(!d.show_older() || d.lines().size() == 2, "asking for older lines lost the ones shown");
	last_add[0] = '\0';
	CHECK(settled(d, d.send_file("/tmp/fzn-send-test.jpg")) && !strcmp(last_file, "put file /tmp/fzn-send-test.jpg")
	              && !strncmp(last_add, "add message dan out ", 20) && strstr(last_add, "attach " FILE_ROOT)
	              && strstr(last_add, "fzn-send-test.jpg") && d.status().startsWith("Sent fzn-send-test.jpg"),
	      "a file was not put here and sent to dan as a line");
	/* THE CALLS A HOST'S WINDOW MAKES (sec 1529): a line to bob and a file
	 * to the family group while dan's is open, which stays open; which
	 * conversation is open; and a file the view did not draw saved by its
	 * whole reference. */
	last_add[0] = '\0';
	CHECK(d.send_text_to("bob", "from the files page") && strstr(last_add, "message bob")
	              && strstr(last_add, "files") && d.current_conversation() == "dan" && !d.current_is_group(),
	      "a line was not sent to another conversation, or the open one changed");
	last_add[0] = '\0';
	CHECK(settled(d, d.send_file_to("@family", "/tmp/fzn-send-test.jpg")) && strstr(last_add, "family")
	              && strstr(last_add, "attach " FILE_ROOT) && d.current_conversation() == "dan",
	      "a file was not sent to a group not open here");
	file_partial = 0;
	last_file[0] = '\0';
	/* EVERY ACT'S OUTCOME TOLD THE HOST'S LOG (sec 1533). */
	QStringList logged;
	d.on_log([&logged](const QString &line) { logged << line; });
	CHECK(d.save_file(QByteArray::fromHex(FILE_ROOT FILE_KEY "00000000002625a0") + "holiday.jpg",
	                  "/tmp/holiday-files.jpg")
	              && (settle(d), true) && !strcmp(last_file, "get file " FILE_ROOT FILE_KEY "00000000002625a0 2097152 402848 /tmp/holiday-files.jpg"),
	      "a file the view did not draw was not saved by its whole reference");
	CHECK(logged.size() == 1 && logged.value(0).startsWith("Saved 2.4 MB to /tmp/holiday-files.jpg"),
	      "a saved file was not told the host's log");
	d.on_log(nullptr);
	/* A PHONE'S content:// FILES, sec 1524: a picked one copied to a
	 * private cache file for the node, sent under its own name, the copy
	 * gone after; a save to one exported to such a file and copied out.
	 * A path beginning content: is a plain name on this desktop. */
	{
		QTemporaryDir here, cache;
		const QString was = QDir::currentPath();
		const QByteArray cache_was = qgetenv("XDG_CACHE_HOME");
		QString put_path;

		qputenv("XDG_CACHE_HOME", cache.path().toUtf8());
		QDir::setCurrent(here.path());
		{
			QFile pick(QStringLiteral("content:pick-me.txt"));
			(void)pick.open(QIODevice::WriteOnly);
			(void)pick.write("picked bytes");
		}
		last_add[0] = '\0';
		CHECK(settled(d, d.send_file(QStringLiteral("content:pick-me.txt"))) && !strcmp(staged_read, "picked bytes")
		              && !strstr(last_file, "content:") && strstr(last_add, "pick-me.txt"),
		      "a picked content:// file was not staged for the node and sent under its name");
		put_path = QString::fromUtf8(last_file + 9);
		CHECK(!put_path.isEmpty() && !QFile::exists(put_path), "a staged pick was left in the cache");
		/* EVERY PATH STAGED, a suite's seam (sec 1537): a plain file goes
		 * the phone's way. */
		{
			QFile plain(QStringLiteral("plain.txt"));
			(void)plain.open(QIODevice::WriteOnly);
			(void)plain.write("plain bytes");
		}
		fzn_stage_force(true);
		staged_read[0] = '\0';
		CHECK(settled(d, d.send_file(QStringLiteral("plain.txt"))) && !strcmp(staged_read, "plain bytes"),
		      "a plain file was not staged with staging forced");
		fzn_stage_force(false);
		d.select_line(0);
		(void)d.refresh();
		for (int r = 0; r < d.lines().size(); r++)
			if (d.lines().value(r).contains("holiday"))
				d.select_line(r);
		{
			bool saved = d.save_to(QStringLiteral("content:saved.jpg"));
			settle(d);
			QFile out(QStringLiteral("content:saved.jpg"));
			const bool read = out.open(QIODevice::ReadOnly);
			CHECK(saved && read && out.readAll() == "exported bytes" && !strstr(last_file, "content:"),
			      "a save to a content:// target was not exported to a staged file and copied out");
		}
		/* A PICKED NAME WITH BRACKETS, sec 2015: one QFile cannot open -- a
		 * phone's second save of a name, "blue (1).txt" -- and its resolver
		 * can, the seam standing in for it here. Sent whole, by its name
		 * and not its escaped document id; a save into it written whole,
		 * not 0 bytes; and said by its name, not its address. */
		{
			const QString uri = QStringLiteral("content://com.android.externalstorage.documents/document/"
			                                   "primary%3ADownload%2Fblue%20%281%29.txt");
			const QString real = here.path() + QStringLiteral("/real-blue.txt");
			{
				QFile f(real);
				(void)(f.open(QIODevice::WriteOnly) && f.write("bracketed bytes"));
			}
			fzn_picked_opener() = [&uri, &real](QFile &file, QIODevice::OpenMode mode) {
				if (file.fileName() != uri)
					return false;
				const int fd = ::open(real.toUtf8().constData(),
				                      (mode & QIODevice::WriteOnly) ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY, 0600);
				return fd >= 0 && file.open(fd, mode, QFileDevice::AutoCloseHandle);
			};
			CHECK(qtkit_picked_name(uri) == "blue (1).txt" && fzn_picked_shown(uri) == "blue (1).txt"
			              && qtkit_picked_name("/tmp/a%20b.txt") == "a%20b.txt" && fzn_picked_shown("/tmp/x.txt") == "/tmp/x.txt",
			      "a picked name was not shown decoded, or a path's was changed");
			staged_read[0] = '\0';
			last_add[0] = '\0';
			CHECK(settled(d, d.send_file(uri)) && !strcmp(staged_read, "bracketed bytes")
			              && d.status().startsWith("Sent blue (1).txt,"),
			      "a picked file with brackets in its name could not be read, or was not sent by its name");
			for (int r = 0; r < d.lines().size(); r++)
				if (d.lines().value(r).contains("holiday"))
					d.select_line(r);
			const bool saved = d.save_to(uri);
			settle(d);
			QFile out(real);
			CHECK(saved && out.open(QIODevice::ReadOnly) && out.readAll() == "exported bytes"
			              && d.status().contains(" to blue (1).txt.") && !d.status().contains("content:"),
			      "a save into a picked name with brackets was not written whole, or not said by its name");
			fzn_picked_opener() = nullptr;
		}
		QDir::setCurrent(was);
		if (cache_was.isNull())
			qunsetenv("XDG_CACHE_HOME");
		else
			qputenv("XDG_CACHE_HOME", cache_was);
	}

	/* A GROUP, sec 1126: members named, this user's own as You, the read
	 * position kept by the group's id, a line sent to the group. */
	fzn_conversation_view g(node, nullptr);
	g.set_now(NOW);
	last_set[0] = '\0';
	group_callers = 1;
	CHECK(g.open("@family")
	              && g.lines() == QStringList({ "23:48 carol: hi all", "23:49 bob called everyone in family, 1:05",
	                                            "23:50 You: dinner? (delivered)",
	                                            "23:51 c0c0c0c0c0c0c0c0: who is this" }),
	      "the group's lines were not shown with each member named, and its call among them as the group's, "
	      "said with who rang");
	/* ONE WHO IS NO CONTACT BY WHAT THEY CALL THEMSELVES, sec 2267, once it is known. */
	{
		picture_node pictures;

		g.answer_binary(picture_node::answer, &pictures);
		pictures.call(QByteArray::fromHex("c0c0c0c0c0c0c0c0" "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"), "Cy");
		g.picture_event("cy");
		CHECK(picture_until([&]() { return g.lines().value(3) == "23:51 ~Cy: who is this"; }) && g.lines().value(0) == "23:48 carol: hi all",
		      "a stranger's line is not by what they call themselves");
		pictures.call(QByteArray::fromHex("c0c0c0c0c0c0c0c0" "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"), QByteArray());
		g.picture_event("cy");
		CHECK(picture_until([&]() { return g.lines().value(3) == "23:51 c0c0c0c0c0c0c0c0: who is this"; }), "a name taken back stayed on a line");
		g.answer_binary(nullptr, nullptr);
	}
	group_callers = 0;
	/* A GROUP BY ITS NAME OVER ITS LINES, not by its @ address
	 * (fuzzypickles' Android walk, item 11). */
	{
		QStringList titles;
		for (QLabel *l : g.findChildren<QLabel *>())
			if (l->text().startsWith("With "))
				titles << l->text();
		CHECK(titles == QStringList({ "With family (group)" }), "a group's conversation was titled by its @ address");
	}
	CHECK(!strcmp(last_set, "set message @" GROUP_ID " read " ID3),
	      "the group's read position was not kept by its id");
	g.set_text("on my way");
	CHECK(g.send() && strstr(last_add, "message @family"), "a line was not sent to the group");

	silent = 1;
	CHECK(!v.refresh() && v.status() == "The node did not answer.", "a silent node was not said so");

	/* NOTHING SAID YET, said kindly, sec 1263 (fuzzypickles' sec 286): a
	 * blank page read as one still loading. */
	{
		fzn_conversation_view e(node, nullptr);

		silent = 0;
		e.set_now(NOW);
		CHECK(e.open("eve") && e.lines().isEmpty() && e.status() == "No messages with eve yet. Say hello!",
		      "an empty conversation was not said as one, with whom");
		CHECK(e.open("@quiet") && e.status() == "No messages in quiet yet.",
		      "an empty group was not said as one, by its name");
		CHECK(e.open("fay") && e.lines().value(0) == "23:50 You: on my way (read)",
		      "a line the contact said they read was not shown read");
		/* A REPLY AND A REACTION, sec 1282: the reply quotes the line it
		 * answers, the reaction is folded under the line it names and is
		 * no line of its own; a line chosen offers a reply, and the next
		 * line sent answers it. */
		CHECK(e.open("gil") && e.lines().size() == 2 && e.lines().value(0).endsWith("gil: where shall we eat")
		              && e.lines().value(1).endsWith("You: (in reply to \"where shall we eat\") the usual place "
		                                             "[\xf0\x9f\x91\x8d 1] (delivered)"),
		      "a reply did not quote its line, or a reaction was not folded under the line it names");
		e.select_line(0);
		CHECK(e.offered() == "Reply", "a line chosen did not offer a reply");
		/* THE OFFER TAKEN, ITS QUESTION GONE (fuzzypickles' group week, item
		 * 6): "Answer this line with the next one you send" stood beside
		 * "Replying to", and after the reply was sent. */
		CHECK(e.take_offer() && !e.replying().isEmpty() && e.offered().isEmpty() && e.status().isEmpty(),
		      "a reply taken from the notice left its offer standing");
		CHECK(e.suggested() == QStringList({ "eating" }),
		      "a reply did not offer the stickers that answer its line before a word was typed");
		e.set_text("ok then");
		last_add[0] = '\0';
		CHECK(e.send() && strstr(last_add, "message gil") && strstr(last_add, "fzn:reply/" ID1)
		              && strstr(last_add, "ok") && e.replying().isEmpty(),
		      "the line sent in reply did not name the line it answers, or the reply did not end");
		e.set_text("plain");
		last_add[0] = '\0';
		CHECK(e.send() && !strstr(last_add, "fzn:reply/"), "a line after the reply was sent as one too");
		/* A FILE IN REPLY, sec 1510: sent naming the line it answers, and
		 * the reply ended, as a line in reply is. */
		e.reply_to(QByteArray::fromHex(ID1));
		last_add[0] = '\0';
		CHECK(settled(e, e.send_file("/tmp/fzn-send-test.jpg")) && strstr(last_add, "attach " FILE_ROOT)
		              && strstr(last_add, " reply " ID1) && e.replying().isEmpty(),
		      "a file sent while replying did not name the line it answers, or the reply did not end");
		/* AN EDIT, sec 1783: a line shown with its writer's newest edit made
		 * within a day, marked edited, and no edit shown as a line; one by
		 * anybody else, or later, not read. Edit offered on this user's own
		 * line within the day, its words put in the box, the next send the
		 * edit; no words refused, and Cancel ends it. */
		CHECK(e.open("ivy") && e.lines().size() == 3 && e.lines().value(0).endsWith("ivy: old words")
		              && e.lines().value(1).endsWith("ivy: lunch at 1 (edited)")
		              && e.lines().value(2).endsWith("You: at 9 then (edited) (delivered)"),
		      "an edit was not shown on its line, or was shown from somebody else or too late");
		e.set_now(1700005900u);
		CHECK(e.line_actions(2).contains("Edit") && !e.line_actions(1).contains("Edit"),
		      "Edit was not offered on this user's own line, or was offered on the contact's");
		CHECK(e.line_act(2, "Edit") && e.editing() == QByteArray::fromHex(ID2) && e.text() == "at 9 then"
		              && e.reply_bar() == "Changing your line: at 9 then",
		      "Edit did not put the line's words in the box and say so");
		e.set_text("  ");
		CHECK(!e.send() && e.editing() == QByteArray::fromHex(ID2), "a line changed to nothing was sent");
		e.set_text("at 10 then");
		last_add[0] = '\0';
		CHECK(e.send() && strstr(last_add, "message ivy") && strstr(last_add, "fzn:edit/" ID2 "%20at%2010%20then")
		              && e.editing().isEmpty() && e.reply_bar().isEmpty(),
		      "the edit was not sent naming its line, or the edit did not end");
		CHECK(e.line_act(2, "Edit"), "Edit was not offered again");
		e.reply_to(QByteArray());
		CHECK(e.editing().isEmpty() && e.text().isEmpty(), "Cancel did not end the edit and its words");
		e.set_now(1700005800u + 86400u);
		CHECK(!e.line_actions(2).contains("Edit"), "Edit was offered a day after the line was sent");
		e.set_now(NOW);
		CHECK(e.open("gil"), "gil's conversation did not open again");
		/* A SEARCH HIT SHOWN (sec 1528): found by its id and chosen; one
		 * not in the conversation said so. */
		{
			QListWidget *list = e.findChild<QListWidget *>();
			CHECK(e.show_line(QByteArray::fromHex(ID1)) && list && list->currentItem()
			              && list->currentItem()->text().endsWith("gil: where shall we eat"),
			      "a search hit was not shown and chosen by its id");
			CHECK(!e.show_line(QByteArray::fromHex(ID5)) && e.status() == "That line is no longer in this conversation.",
			      "a hit no longer in the conversation was not said so");
			e.select_line(-1);
		}
		/* REPLYING TO WHOM, SAID, WITH A WAY OUT (sec 1527); and a sticker
		 * or a suggestion sent while replying goes as the reply. */
		e.reply_to(QByteArray::fromHex(ID1));
		CHECK(e.reply_bar() == "Replying to gil: where shall we eat", "the reply bar did not say whom and what");
		{
			QPushButton *cancel = nullptr;
			for (QPushButton *b : e.findChildren<QPushButton *>())
				if (b->accessibleName() == "Cancel the reply")
					cancel = b;
			if (cancel)
				cancel->click();
			CHECK(cancel && e.replying().isEmpty() && e.reply_bar().isEmpty(), "Cancel did not end the reply");
		}
		e.reply_to(QByteArray::fromHex(ID1));
		last_add[0] = '\0';
		CHECK(e.send_sticker("fzn:sticker/1111/2222/1000/7 waving") && strstr(last_add, "fzn:reply/" ID1)
		              && e.replying().isEmpty() && e.reply_bar().isEmpty(),
		      "a sticker sent while replying did not go as the reply");
		e.reply_to(QByteArray::fromHex(ID1));
		last_add[0] = '\0';
		CHECK(e.suggested() == QStringList({ "eating" }) && e.send_suggested(0) && strstr(last_add, "fzn:reply/" ID1)
		              && e.replying().isEmpty(),
		      "a suggestion sent while replying did not go as the reply");
		last_add[0] = '\0';
		CHECK(e.react(QByteArray::fromHex(ID1), fzn_conversation_view::reactions().value(0))
		              && strstr(last_add, "message gil") && strstr(last_add, "fzn:react/" ID1 "%20\xf0\x9f\x91\x8d"),
		      "a reaction was not sent naming its line");
		last_add[0] = '\0';
		CHECK(e.react(QByteArray::fromHex(ID1), QString()) && strstr(last_add, "fzn:react/" ID1)
		              && !strstr(last_add, "fzn:react/" ID1 "%20"),
		      "a reaction taken back was not sent as the bare reference");
		CHECK(!e.react(QByteArray("short"), QStringLiteral("x")), "a reaction to no line was sent");
		/* REACT'S MENU THROUGH THE HOST'S HOOK (sec 1515), no menu of the
		 * button's own: the hook's choice sent for the chosen line. */
		{
			QPushButton *react = nullptr;
			for (QPushButton *b : e.findChildren<QPushButton *>())
				if (b->text() == "React")
					react = b;
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				return menu->actions().value(0);
			});
			QTimer::singleShot(200, []() {
				if (QApplication::activePopupWidget())
					QApplication::activePopupWidget()->close();
			});
			e.select_line(0);
			last_add[0] = '\0';
			if (react)
				react->click();
			fzn_menu_set_exec(nullptr);
			CHECK(react && react->menu() == nullptr && strstr(last_add, "fzn:react/"),
			      "React did not open through the host's hook, or its choice was not sent");
		}
		/* ONE MENU FOR A LINE (sec 1530): gil's line answered and reacted
		 * to from it, and the menu opened by a right-click through the
		 * host's hook; no Unsend on another's line. */
		{
			QListWidget *list = e.findChild<QListWidget *>();
			const QStringList offers = e.line_actions(0);
			CHECK(offers.contains("Reply") && offers.contains("React " + fzn_conversation_view::reactions().value(0))
			              && !offers.contains("Unsend"),
			      "gil's line's menu did not offer a reply and the reactions, or offered Unsend");
			last_add[0] = '\0';
			CHECK(e.line_act(0, "React " + fzn_conversation_view::reactions().value(0))
			              && strstr(last_add, "fzn:react/" ID1),
			      "a reaction chosen from a line's menu was not sent for that line");
			CHECK(!e.line_act(0, "Unsend") && !e.line_act(9, "Reply"), "a line's menu did what it does not offer");
			/* TAKEN BACK ONLY WHERE GIVEN (fuzzypickles' walk,
			 * 20261224T0251Z): gil's reaction to this user's reply is
			 * not this user's to take back; this user's to gil's
			 * question is. */
			CHECK(!e.line_actions(0).contains("Take back your reaction")
			              && !e.line_actions(1).contains("Take back your reaction"),
			      "a reaction never given was offered to be taken back");
			gil_reacted = 1;
			(void)e.refresh();
			CHECK(e.line_actions(0).contains("Take back your reaction")
			              && !e.line_actions(1).contains("Take back your reaction"),
			      "this user's reaction was not offered to be taken back, or another's was");
			gil_reacted = 0;
			(void)e.refresh();
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == "Reply")
						return a;
				return nullptr;
			});
			QTimer::singleShot(200, []() {
				if (QApplication::activePopupWidget())
					QApplication::activePopupWidget()->close();
			});
			if (list && list->item(0))
				list->customContextMenuRequested(list->visualItemRect(list->item(0)).center());
			fzn_menu_set_exec(nullptr);
			CHECK(e.replying() == QByteArray::fromHex(ID1), "a right-click's menu did not reply to the line under it");
			e.reply_to(QByteArray());
			/* A PRESS HELD (sec 1541): a phone's long press opens the same
			 * menu; a tap does not. */
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == "Reply")
						return a;
				return nullptr;
			});
			if (list && list->item(0)) {
				const QPoint at = list->visualItemRect(list->item(0)).center();
				QElapsedTimer held;
				QMouseEvent down(QEvent::MouseButtonPress, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
				                 Qt::LeftButton, Qt::NoModifier);
				QMouseEvent up(QEvent::MouseButtonRelease, at, list->viewport()->mapToGlobal(at), Qt::LeftButton,
				               Qt::NoButton, Qt::NoModifier);
				QApplication::sendEvent(list->viewport(), &down);
				QApplication::sendEvent(list->viewport(), &up);
				held.start();
				while (held.elapsed() < 900)
					app.processEvents(QEventLoop::AllEvents, 50);
				CHECK(e.replying().isEmpty(), "a tap opened a line's menu");
				QApplication::sendEvent(list->viewport(), &down);
				held.restart();
				while (held.elapsed() < 900 && e.replying().isEmpty())
					app.processEvents(QEventLoop::AllEvents, 50);
				QApplication::sendEvent(list->viewport(), &up);
				CHECK(e.replying() == QByteArray::fromHex(ID1), "a held press did not open the line's menu");
			}
			/* THE LINE AT THE BOTTOM, shown (sec 1543): the press chooses it,
			 * its notice shrinks the list, and the hold still opens that
			 * line's menu -- the point alone lay on no line by then. */
			{
				fzn_conversation_view shown(node, nullptr);
				shown.resize(320, 300);
				shown.show();
				(void)shown.open("bob");
				app.processEvents();
				QListWidget *lines = shown.findChild<QListWidget *>();
				/* THE LINE BEFORE THE LAST, the last being a call with no
				 * menu: after the shrink the point lies on the call. */
				const int last = lines ? lines->count() - 2 : -1;
				if (last >= 0) {
					const QPoint at = lines->visualItemRect(lines->item(last)).center();
					QElapsedTimer held;
					QMouseEvent down(QEvent::MouseButtonPress, at, lines->viewport()->mapToGlobal(at), Qt::LeftButton,
					                 Qt::LeftButton, Qt::NoModifier);
					QMouseEvent up(QEvent::MouseButtonRelease, at, lines->viewport()->mapToGlobal(at),
					               Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
					QApplication::sendEvent(lines->viewport(), &down);
					held.start();
					while (held.elapsed() < 900 && shown.replying().isEmpty())
						app.processEvents(QEventLoop::AllEvents, 50);
					QApplication::sendEvent(lines->viewport(), &up);
				}
				CHECK(last >= 0 && shown.replying() == QByteArray::fromHex(ID4),
				      "a held press on the newest line opened no menu once its notice had shrunk the list");
				/* HEARD LATE (sec 2079), as a finger's press reaches the
				 * lines from qtkit 52cc439 on: the hold is counted from the
				 * press's making, and the menu is there before a second,
				 * not at 1.1 s. */
				shown.reply_to(QByteArray());
				app.processEvents();
				const QPoint again = last >= 0 ? lines->visualItemRect(lines->item(last)).center() : QPoint();
				CHECK(last >= 0 && lines->viewport()->rect().contains(again)
				              && fzn_test_late_hold(lines, again, [&shown]() { return !shown.replying().isEmpty(); })
				              && shown.replying() == QByteArray::fromHex(ID4),
				      "a press heard half a second late opened the line's menu half a second after the hold's time");
			}
			fzn_menu_set_exec(nullptr);
			e.reply_to(QByteArray());
			/* THE PICKER'S ADD THROUGH THE VIEW (sec 1541), and a list that
			 * asks no more than two lines' room. */
			{
				int asked = 0;
				e.on_add_packs([&asked]() { asked++; });
				for (QPushButton *b : e.findChildren<QPushButton *>())
					if (b->text() == "Add sticker packs")
						b->click();
				e.on_add_packs(nullptr);
				CHECK(asked == 1 && list && list->minimumHeight() > 0 && list->minimumHeight() < 70,
				      "the picker's add was not reachable through the view, or the list asked a list's own room");
			}
		}
		/* TAKEN BACK, sec 1284: hal's line said so, with nothing after; this
		 * user's own line, under an hour old and unsend on, offers Unsend. */
		CHECK(e.open("hal") && e.lines().value(0) == "23:43 hal: This line was taken back."
		              && e.lines().value(1) == "23:45 You: soon (delivered)",
		      "a line taken back was not said so, or this user's was not shown");
		e.select_line(1);
		CHECK(e.offered() == "Unsend", "this user's line under an hour old did not offer Unsend");
		/* ONE MENU FOR A LINE (sec 1530): this user's recent line offers a
		 * reply and reactions as well as Unsend; hal's taken-back line
		 * offers nothing. */
		CHECK(e.can_unsend_row(1) && !e.can_unsend_row(0) && e.line_actions(1).contains("Unsend")
		              && e.line_actions(1).contains("Reply")
		              && !e.line_actions(1).contains("Take back your reaction") && e.line_actions(0) == QStringList({ "Delete for me", "Choose several" }),
		      "a line's menu did not hold all it allows, or offered what it does not allow");
		e.select_line(0);
		CHECK(e.offered() != "Unsend" && e.offered() != "Reply", "a line taken back offered something");
		last_add[0] = '\0';
		CHECK(e.unsend(QByteArray::fromHex(ID2)) && !strcmp(last_add, "remove message hal " ID2),
		      "Unsend did not ask the node to take the line back");
		/* HOW LONG LINES STAY, sec 2160: said in words on each side's line; theirs chosen says
		 * what it is worth and offers the same, which nothing does by itself. */
		{
			fzn_conversation_view y(node, nullptr);
			y.set_now(NOW);
			CHECK(y.open("ola") && y.lines().value(0).contains("From here on, lines go from the sender's devices after a day.")
			              && y.lines().value(1).contains("From here on, lines go from your devices after 1 h."),
			      "what a side says of how long its lines stay was shown as its reference");
			y.select_line(0);
			CHECK(y.offered() == "Do the same" && !ola_fade
			              && y.status() == "This is a promise by the sender's program: a screenshot, a backup or another program "
			                               "can keep a line. Your devices keep theirs unless you do the same.",
			      "a word of theirs was done here unasked, or its worth was not said");
			CHECK(y.take_offer() && ola_fade == 86400u
			              && y.status() == "Lines written from now on go from your devices after a day.",
			      "the same was not done here once asked");
			y.select_line(1);
			CHECK(y.offered() != "Do the same", "this user's own word was offered to them");
			y.select_line(0);
			CHECK(y.offered() != "Do the same" && y.status() == "Lines here go from your devices after a day too.",
			      "what is done already was offered again");
		}
		/* KEPT, sec 2185: offered where the node knows of keeping, said after the line and to a
		 * screen reader, let go the same way; one refused says why; one taken back is not
		 * offered. */
		CHECK(!e.line_actions(1).contains("Keep"), "keeping was offered where the node knows of none");
		{
			fzn_conversation_view k(node, nullptr);

			k.set_now(NOW);
			hal_keeps = 1;
			last_add[0] = '\0';
			CHECK(k.open("hal") && k.line_actions(1).contains("Keep") && !k.line_actions(1).contains("Keep no more")
			              && !k.line_actions(0).contains("Keep") && k.lines().value(1) == "23:45 You: soon (delivered)",
			      "keeping a line was not offered, or was of one taken back");
			CHECK(k.line_act(1, "Keep") && !strcmp(last_add, "set message " HAL_KEY " keep out " ID2)
			              && k.lines().value(1) == "23:45 You: soon (delivered) (kept)"
			              && k.status() == "Kept, for you alone. It stays when the chat is cleared."
			              && k.line_actions(1).contains("Keep no more") && !k.line_actions(1).contains("Keep"),
			      "a line was not kept, or is not said to be");
			CHECK(k.line_act(1, "Keep no more") && !strcmp(last_add, "set message " HAL_KEY " keep-no-more out " ID2)
			              && k.lines().value(1) == "23:45 You: soon (delivered)" && k.line_actions(1).contains("Keep"),
			      "a line kept was not let go");
			hal_keeps = 3;
			CHECK(k.refresh() && !k.line_actions(1).contains("Keep no more") && !k.keep(QByteArray::fromHex(ID2), false, true)
			              && k.status().contains("that line goes after a time"),
			      "a line refused was said to be kept, or not why");
			hal_keeps = 0;
		}
		/* SENT LATER, sec 2186. */
		{
			fzn_conversation_view before(node, nullptr);
			fzn_conversation_view w(node, nullptr);
			QPushButton *later = nullptr, *file = nullptr, *send = nullptr;
			static QStringList offered;
			static int take;

			w.set_now(NOW);
			w.resize(1000, 600);
			w.show();
			CHECK(before.open("hal") && !before.can_send_later(), "sending later was offered where the node knows of none");
			before.ask_when(&before);
			CHECK(before.later_bar().isEmpty(), "a time was asked for where the node knows of none");
			hal_later = 1;
			CHECK(w.open("hal") && w.can_send_later() && w.later()->strip_words().isEmpty(), "sending later was not offered");
			for (QPushButton *b : w.findChildren<QPushButton *>()) {
				later = b->text() == "Later" ? b : later;
				file = b->text() == "Attach" ? b : file;
				send = b->text() == "Send" ? b : send;
			}
			CHECK(later && later->isVisible() && file && send, "a wide window has no Later beside Send");
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				offered.clear();
				for (QAction *a : menu->actions())
					if (!a->isSeparator())
						offered << a->text();
				/* LATER FROM ATTACH'S MENU, and then the time. */
				for (QAction *a : menu->actions())
					if (a->text() == "Send later...")
						return a;
				return take < 0 ? nullptr : menu->actions().value(take);
			});
			take = 0;
			if (later)
				later->click();
			/* A QUARTER TO MIDNIGHT: this evening has gone. */
			CHECK(offered == QStringList({ "Tomorrow at 08:00", "Monday at 08:00", "Another time..." })
			              && w.later_bar() == "What you send next goes tomorrow at 08:00.",
			      "the times offered, or what the one chosen means, is not said");
			/* CANCEL, and it goes at once. */
			w.send_at(0);
			w.set_text("at once");
			CHECK(w.later_bar().isEmpty() && w.send() && sent_later.size() == 1 && !sent_later[0].contains(" later "),
			      "a time let go still held a line back");
			/* SENT WITH ITS TIME, and what is sent after it at once. */
			sent_later.clear();
			if (later)
				later->click();
			w.set_text("in the morning");
			CHECK(w.send() && sent_later.size() == 1 && sent_later[0].mid(32) == " later 1700035200000 in the morning"
			              && w.later_bar().isEmpty() && w.text().isEmpty() && w.status() == "It goes tomorrow at 08:00.",
			      "a line did not go to wait with its time, or that was not said");
			w.set_text("and this now");
			CHECK(w.send() && sent_later.size() == 2 && !sent_later[1].contains(" later "), "a time chosen once held the next line too");
			/* REFUSED: the words and the time stay. */
			if (later)
				later->click();
			w.set_text("refused");
			hal_later = -1;
			CHECK(!w.send() && w.text() == "refused" && w.later_bar() == "What you send next goes tomorrow at 08:00.",
			      "a refusal lost the words or the time chosen");
			hal_later = 1;
			sent_later.clear();
			CHECK(w.send() && sent_later.size() == 1 && sent_later[0].contains(" later 1700035200000 refused"), "tried again, it did not go");
			/* A REACTION IS FOR NOW, whatever time was chosen. */
			if (later)
				later->click();
			sent_later.clear();
			CHECK(w.react(QByteArray::fromHex(ID2), "+1") && sent_later.size() == 1 && !sent_later[0].contains(" later ")
			              && !w.later_bar().isEmpty(),
			      "a reaction waited for the time chosen");
			/* A FILE, by the time chosen as it was chosen. */
			sent_later.clear();
			CHECK(settled(w, w.send_file("/tmp/fzn-send-test.jpg")) && sent_later.size() == 1
			              && sent_later[0].mid(32).startsWith(" later 1700035200000 attach " FILE_ROOT) && w.later_bar().isEmpty()
			              && w.status().endsWith("goes tomorrow at 08:00."),
			      "a file did not go to wait with its time");
			/* ANOTHER TIME, by its row; one gone by is said. */
			take = 3;
			if (later)
				later->click();
			CHECK(w.later_when()->said() == "When is it to go?" && w.later_bar().isEmpty(), "another time was not asked for");
			CHECK(!w.later_when()->set(QDateTime::fromSecsSinceEpoch(NOW - 60)) && w.later_when()->said().startsWith("That time has gone by."),
			      "a time gone by was taken");
			fzn_test_shot(&w, "conversation_view_later_when");
			CHECK(w.later_when()->set(QDateTime::fromSecsSinceEpoch(NOW + 9 * 86400)) && w.later_bar() == "What you send next goes on 23 November at 23:46.",
			      "another time was not taken");
			/* SEND HELD asks when, and sends nothing. */
			w.send_at(0);
			sent_later.clear();
			w.set_text("held");
			take = 0;
			offered.clear();
			if (send) {
				QMouseEvent down(QEvent::MouseButtonPress, QPointF(5, 5), send->mapToGlobal(QPointF(5, 5)), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
				QMouseEvent up(QEvent::MouseButtonRelease, QPointF(5, 5), send->mapToGlobal(QPointF(5, 5)), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);

				QApplication::sendEvent(send, &down);
				QElapsedTimer t;
				t.start();
				while (offered.isEmpty() && t.elapsed() < 5000)
					QApplication::processEvents(QEventLoop::WaitForMoreEvents, 50);
				QApplication::sendEvent(send, &up);
			}
			CHECK(offered.size() == 3 && sent_later.isEmpty() && w.text() == "held" && !w.later_bar().isEmpty(),
			      "Send held did not ask when, or sent");
			/* A PHONE'S WIDTH: no fifth button, and File's menu has it. */
			w.resize(320, 480);
			QApplication::processEvents();
			CHECK(later && !later->isVisible() && w.minimumSizeHint().width() <= 320, "Later does not fit a phone's width");
			fzn_test_shot(&w, "conversation_view_later_bar");
			w.send_at(0);
			w.resize(320, 480);
			QApplication::processEvents();
			take = 1;
			if (file)
				file->click();
			CHECK(offered.contains("Tomorrow at 08:00") && w.later_bar() == "What you send next goes on Monday at 08:00."
			              && file && file->accessibleName() == "Send a file or a poll, or send later",
			      "a phone's Attach did not lead to sending later");
			w.send_at(0);
			w.set_text("");
			/* ONE THAT WAITS, seen under the lines and opened. */
			hal_later = 2;
			CHECK(w.refresh() && w.later()->strip_words() == "Goes tomorrow at 08:00. \"see you at six\"", "what waits is not said in its conversation");
			w.later()->open();
			CHECK(w.later()->rows() == QStringList({ "Goes tomorrow at 08:00.\nsee you at six" }) && w.later()->strip_words().isEmpty(),
			      "what waits was not listed");
			/* ITS WORDS CHANGED: in the box, in answer to what it answered, under its id. */
			CHECK(w.later()->change_words() && !w.later()->opened() && w.text() == "see you at six"
			              && w.replying() == QByteArray::fromHex(ID2) && w.later_bar() == "Changing the line that goes tomorrow at 08:00.",
			      "the words of a waiting line were not put in the box");
			sent_later.clear();
			w.set_text("see you at seven");
			CHECK(w.send() && sent_later == QStringList({ ID4 " later 1700035200000 fzn:reply/" ID2 " see you at seven" }) && w.later_bar().isEmpty()
			              && w.replying().isEmpty(),
			      "a waiting line was not changed where it waits");
			w.later()->open();
			(void)w.later()->change_words();
			for (QPushButton *b : w.findChildren<QPushButton *>())
				if (b->accessibleName() == "Cancel sending it later")
					b->click();
			CHECK(w.text().isEmpty() && w.later_bar().isEmpty() && w.replying().isEmpty(), "Cancel left a waiting line's words to be sent anew");
			/* WHAT WAS BEING TYPED is put aside for a change, and back at its end, sent or not; and
			 * the window closed in the middle keeps it, and not the waiting line's words. */
			for (int way = 0; way < 4; way++) {
				fzn_conversation_view c(node, nullptr);

				draft_rows.clear();
				c.set_now(NOW);
				CHECK(c.open("hal"), "fixture: hal's opened again");
				c.set_text("half a thought");
				if (way == 3) {
					CHECK(c.edit_line(QByteArray::fromHex(ID2)) && c.text() != "half a thought", "fixture: a line sent, changed");
					c.reply_to(QByteArray());
				} else {
					c.later()->open();
					CHECK(c.later()->change_words() && c.text() == "see you at six", "fixture: a waiting line, changed");
				}
				if (way == 0)
					CHECK(c.send(), "fixture: the change sent");
				for (QPushButton *b : c.findChildren<QPushButton *>())
					if (way == 1 && b->accessibleName() == "Cancel sending it later")
						b->click();
				if (way == 2) {
					hal_later = 1;
					CHECK(c.refresh() && c.text() == "half a thought\nsee you at six" && c.later_bar().isEmpty() && c.replying().isEmpty()
					              && c.status().startsWith("The line you were changing waits no more"),
					      "a line that went while it was being changed left its change to be refused");
					hal_later = 2;
				} else {
					CHECK(c.text() == "half a thought", "a change of a line, or its Cancel, lost what was being typed");
				}
			}
			{
				fzn_conversation_view c(node, nullptr);

				draft_rows.clear();
				c.set_now(NOW);
				(void)c.open("hal");
				c.set_text("half a thought");
				c.later()->open();
				CHECK(c.later()->change_words(), "fixture: a waiting line, changed");
			}
			CHECK(draft_rows.values() == QList<QByteArray>({ "half a thought" }), "a waiting line's words were kept as a draft, to be sent beside it");
			draft_rows.clear();
			/* A CHANGE OF A LINE SENT goes at once: a time chosen before is not for it, nor one asked
			 * for meanwhile, and nothing says that it waits. */
			w.send_at(TOMORROW_8);
			CHECK(w.edit_line(QByteArray::fromHex(ID2)) && w.later_bar().isEmpty() && !w.reply_bar().isEmpty(), "a change of a line has a time to go at");
			w.ask_when(&w);
			CHECK(w.later_bar().isEmpty() && w.status() == "A change of a line already sent goes at once.", "a time was asked for a change");
			sent_later.clear();
			w.set_text("said better");
			CHECK(w.send() && sent_later.size() == 1 && sent_later[0].mid(32) == " fzn:edit/" ID2 " said better" && !w.status().startsWith("It goes"),
			      "a change of a line went for later, or was said to");
			(void)w.refresh();
			/* MOVED, SENT NOW, and not sent only when asked twice. */
			w.later()->open();
			CHECK(w.later()->move(MONDAY_8) && !strcmp(last_later, "set message " HAL_KEY " later " ID4 " 1700467200000")
			              && w.later()->said() == "It goes on Monday at 08:00.",
			      "a waiting line was not moved");
			CHECK(w.later()->send_now() && !strcmp(last_later, "set message " HAL_KEY " later " ID4 " now"), "a waiting line was not sent now");
			last_later[0] = '\0';
			CHECK(!w.later()->drop() && !last_later[0] && w.later()->said().startsWith("Its words are deleted and it is not sent.")
			              && w.later()->drop() && !strcmp(last_later, "remove message " HAL_KEY " later " ID4),
			      "a waiting line was deleted unasked, or not at all");
			/* EVERY STATE, and the one that went late said on its line. */
			hal_later = 3;
			CHECK(w.refresh() && w.lines().value(1) == "23:45 You: soon (delivered) (was to go today at 22:33)", "a line that went late does not say so");
			CHECK(w.later()->rows()
			              == QStringList({ "Not sent today at 22:13: you could not write there any more.\ntoo late now",
			                               "Not sent: it was written on a device you took out, to go today at 22:30.\nfrom my lost phone",
			                               "Was to go today at 23:36. It waits until this device knows that its clock is right.\nis it time",
			                               "Goes tomorrow at 08:00.\nsee you at six", "Goes on Monday at 08:00.\na file: plan.txt, 19 bytes" }),
			      "a line that waits or was not sent does not say why");
			w.later()->select(4);
			CHECK(w.later()->change_words() && w.text().isEmpty() && w.later_bar() == "Changing the line that goes on Monday at 08:00.",
			      "a file that waits cannot be given words, or its reference was put in the box as some");
			sent_later.clear();
			w.set_text("the plan");
			CHECK(w.send() && sent_later.size() == 1 && sent_later[0].contains("fzn:file/") && sent_later[0].contains(" plan.txt")
			              && sent_later[0].endsWith("%0athe plan") && w.text().isEmpty(),
			      "the words of a file that waits were not sent with the file");
			(void)w.refresh();
			w.later()->open();
			w.later()->select(0);
			CHECK(!w.later()->change_words(), "a line not sent was changed as if it waited");
			fzn_test_shot(&w, "conversation_view_later_list");
			w.later()->close_it();
			CHECK(w.later()->strip_words() == "1 line(s) whose time has come wait until this device knows that its clock is right. "
			                                  "2 more wait(s) for a later time. 2 line(s) not sent.",
			      "how many wait, and what for, and how many were not sent is not said");
			last_later[0] = '\0';
			for (QPushButton *b : w.findChildren<QPushButton *>())
				if (b->accessibleName() == "Send now what waits for the clock" && b->isVisible())
					b->click();
			CHECK(!strcmp(last_later, "set message " HAL_KEY " later 66666666666666666666666666666666 now"),
			      "what waits for the clock cannot be sent from where that is said");
			fzn_test_shot(&w, "conversation_view_later_strip");
			/* ANOTHER CONVERSATION has none of it. */
			w.send_at(TOMORROW_8);
			CHECK(w.open("bob") && w.later_bar().isEmpty() && w.later()->strip_words().isEmpty() && w.later()->late().isEmpty(),
			      "a time chosen, or what waits, followed to another conversation");
			fzn_menu_set_exec(nullptr);
			hal_later = 0;
		}
		/* DELETED FOR THIS USER ALONE, sec 2158: asked first, saying whose copies stay; then
		 * by which way the line went; and nothing done once another conversation is open. */
		last_add[0] = '\0';
		CHECK(e.line_actions(1).contains("Delete for me") && e.line_act(1, "Delete for me") && !last_add[0]
		              && e.offered() == "Delete"
		              && e.status() == "Delete this line on all your devices? hal keeps theirs.",
		      "a line was deleted unasked, or the question did not say whose copies go");
		CHECK(e.take_offer() && !strcmp(last_add, "remove message hal here out " ID2),
		      "Delete did not ask the node to let the line go for this user alone");
		last_add[0] = '\0';
		CHECK(e.line_act(0, "Delete for me") && e.take_offer() && !strncmp(last_add, "remove message hal here in ", 27),
		      "a line that came in, taken back since, could not be deleted");
		/* A GROUP'S LINE READ BY THREE, sec 1273; one by one; one that
		 * came in says nothing. */
		CHECK(fzn_conversation_view::state_said(true, FZN_RPC_LINE_READ, 3) == " (read by 3)"
		              && fzn_conversation_view::state_said(true, FZN_RPC_LINE_READ, 1) == " (read by 1)"
		              && fzn_conversation_view::state_said(true, FZN_RPC_LINE_READ, 0) == " (read)"
		              && fzn_conversation_view::state_said(false, FZN_RPC_LINE_READ, 3).isEmpty(),
		      "a group line's readers were not said, or said for a line that came in");
		/* SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, sec 2043: said so, never as delivered. */
		CHECK(fzn_conversation_view::state_said(true, FZN_RPC_LINE_TAKEN_OUT, 0)
		              == " (sent from a device you took out, not by you)",
		      "a line sent from a device taken out was not said to be");
		/* A LINE THAT CAME IN, DISOWNED BY ITS WRITER'S PERSON, sec 2062: said so after it; never on
		 * this user's own line. */
		CHECK(fzn_conversation_view::state_said(false, FZN_RPC_LINE_DISOWNED, 0)
		                      == " (they say a device they took out sent this, not they)"
		              && fzn_conversation_view::state_said(true, FZN_RPC_LINE_DISOWNED, 0).isEmpty(),
		      "a line its writer's person disowned was not said to be, or said on this user's own");
	}

	/* WHAT IS TYPED STAYS WITH WHOM IT WAS TYPED TO, sec 1760: through another
	 * conversation and a closed window, until it is sent. */
	{
		const QString many = QStringLiteral("a line, 100% typed ").repeated(120);

		people = EVERYBODY;
		draft_rows.clear();
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open(QStringLiteral("bob"));
			d.set_text(many);
			(void)d.open(QStringLiteral("dan"));
			CHECK(d.text().isEmpty(), "a line typed to one person is in the line to the next");
			d.set_text(QStringLiteral("for dan"));
			(void)d.open(QStringLiteral("bob"));
			CHECK(d.text() == many, "a long line is not there when its conversation is opened again");
			(void)d.open(QStringLiteral("bob"));
			CHECK(d.text() == many, "or the same one opened twice loses it");
			d.set_text(QStringLiteral("to bob"));
		}
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open(QStringLiteral("dan"));
			CHECK(d.text() == QStringLiteral("for dan"), "a closed window lost what was typed");
			d.ask_sticker_words(QByteArray(32, 'p'), 1, 20, QString());
			CHECK(d.text().isEmpty(), "fixture: the line asks for a sticker's words");
			d.set_text(QStringLiteral("hey"));
			for (QPushButton *b : d.findChildren<QPushButton *>())
				if (b->accessibleName() == QStringLiteral("Cancel the sticker"))
					b->click();
			CHECK(d.text() == QStringLiteral("for dan"), "a sticker's words took the line's place for good");
			CHECK(d.send() && d.text().isEmpty() && !draft_rows.contains(kept_at("dan"))
			              && draft_rows.value(kept_at("bob")) == "to bob",
			      "a line sent is still kept to be sent");
			/* HALF A SECOND AFTER THE LAST KEY, with nobody leaving. */
			d.set_text(QStringLiteral("more"));
			for (int i = 0; i < 40 && !draft_rows.contains(kept_at("dan")); i++) {
				QThread::msleep(50);
				QCoreApplication::processEvents();
			}
			CHECK(draft_rows.value(kept_at("dan")) == "more", "nothing is kept until the window closes");
			d.set_text(QString());
		}
		CHECK(!draft_rows.contains(kept_at("dan")), "a line rubbed out came back");
		/* TWO WINDOWS, sec 2420: what was typed in one and left is not gone for a letter in the
		 * other, which read the line as empty before. A line sent there is not put back here. */
		{
			fzn_conversation_view one(node, nullptr);
			fzn_conversation_view two(node, nullptr);

			draft_rows.clear();
			CHECK(one.open("dan") && two.open("dan") && one.text().isEmpty() && two.text().isEmpty(), "fixture: two windows");
			one.set_text("a long thought");
			(void)one.open("bob");
			two.set_text("x");
			(void)two.open("bob");
			CHECK(draft_rows.value(kept_at("dan")) == "a long thought x",
			      "what was typed in one window went as a letter was typed in the other");
			CHECK(one.open("dan") && two.open("dan") && two.text() == "a long thought x" && one.send() && one.text().isEmpty(),
			      "fixture: sent from one");
			two.set_text("a long thought x and y");
			(void)two.open("bob");
			CHECK(draft_rows.value(kept_at("dan")) == "a long thought x and y", "typed on after the other sent, a line was doubled");
			(void)two.open("dan");
			two.set_text("");
			(void)two.open("bob");
			draft_rows.clear();
			/* ONE LINE IN BOTH, corrected in one and sent from the other: what the one has stays its
			 * own, and is not in the field it was sent from. */
			(void)one.open("bob");
			draft_rows[kept_at("dan")] = "see you at";
			CHECK(one.open("dan") && two.open("dan") && one.text() == "see you at" && two.text() == "see you at", "fixture: one line in both");
			two.set_text("see you at seven");
			(void)two.open("bob");
			CHECK(one.send() && one.text().isEmpty() && draft_rows.value(kept_at("dan")) == "see you at seven",
			      qPrintable("the other window's line came into the one that had sent its own: " + one.text()));
			(void)one.open("bob");
			draft_rows.clear();
		}
		/* WHAT THE NODE TOOK AND DID NOT ANSWER FOR is this window's own: corrected, it is not put
		 * beside what it was; sent, it is not there to be sent again. */
		for (const bool sent : { false, true }) {
			fzn_conversation_view one(node, nullptr);

			CHECK(one.open("dan"), "fixture: one window");
			draft_unheard = 1;
			one.set_text("hello");
			/* KEPT ON ITS CLOCK, the line still in the field. */
			CHECK(pictures_until([&]() { return draft_rows.value(kept_at("dan")) == "hello"; }) && one.text() == "hello",
			      "fixture: taken, and not answered for");
			draft_unheard = 0;
			one.set_text(sent ? "" : "help");
			(void)one.open("bob");
			CHECK(draft_rows.value(kept_at("dan")) == (sent ? "" : "help"),
			      qPrintable("a line whose keeping was not answered for is now " + QString::fromUtf8(draft_rows.value(kept_at("dan")))));
			draft_rows.clear();
		}
		draft_refused = 1;
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open(QStringLiteral("bob"));
			d.set_text(QStringLiteral("older node"));
			(void)d.open(QStringLiteral("dan"));
			CHECK(d.text().isEmpty(), "a node that keeps none mixes the two again");
			(void)d.open(QStringLiteral("bob"));
			CHECK(d.text() == QStringLiteral("older node"), "or loses the first");
		}
		draft_refused = 0;
		draft_rows.clear();
	}

	/* A DRAFT NOT READ IS NOT WRITTEN OVER (fuzzypickles' newcomer walk):
	 * a line begun on another device while the node said nothing is read
	 * again before the first write there, and what was typed since put
	 * after it; what the node did not take, given it on a clock and at the
	 * leaving. */
	{
		draft_rows.clear();
		draft_rows[kept_at("eve")] = "begun elsewhere";
		draft_rows[kept_at("fay")] = "from the phone";
		{
			fzn_conversation_view d(node, nullptr);

			draft_silent_gets = 1;
			(void)d.open(QStringLiteral("eve"));
			CHECK(d.text().isEmpty() && !draft_silent_gets, "fixture: the first read goes unanswered");
			d.set_text(QStringLiteral("and more"));
			(void)d.open(QStringLiteral("dan"));
			CHECK(draft_rows.value(kept_at("eve")) == "begun elsewhere and more",
			      "a draft the node did not say was written over by what was typed after");
			(void)d.open(QStringLiteral("eve"));
			CHECK(d.text() == QStringLiteral("begun elsewhere and more"), "or is not there to go on with");

			/* STILL OPEN: the field is given what the node had. */
			draft_silent_gets = 1;
			(void)d.open(QStringLiteral("fay"));
			d.set_text(QStringLiteral("hi"));
			for (int i = 0; i < 40 && draft_rows.value(kept_at("fay")) != "from the phone hi"; i++) {
				QThread::msleep(50);
				QCoreApplication::processEvents();
			}
			CHECK(draft_rows.value(kept_at("fay")) == "from the phone hi"
			              && d.text() == QStringLiteral("from the phone hi"),
			      "a draft read late was not put before what was typed, in the node and the field");

			/* GIVEN AT THE LEAVING: one place held while the node is silent. */
			draft_silent = 1;
			(void)d.open(QStringLiteral("hal"));
			d.set_text(QStringLiteral("held for hal"));
			(void)d.open(QStringLiteral("ivy"));
			draft_silent = 0;
		}
		CHECK(draft_rows.value(kept_at("hal")) == "held for hal", "what the node did not take went with the window");
		/* ON A CLOCK, with nobody typing or leaving. */
		{
			fzn_gui_rpc r;
			QString field;

			fzn_gui_rpc_init(&r, node, nullptr);
			fzn_draft_keeper k(&r.c, [&field]() { return field; }, nullptr, [&field](const QString &s) { field = s; });

			k.set_again_ms(100);
			draft_silent = 1;
			field = k.open(QStringLiteral("chat/jo"));
			field = QStringLiteral("typed away");
			k.keep();
			CHECK(k.holding() && !draft_rows.contains("chat/jo"), "fixture: a silent node keeps nothing");
			draft_silent = 0;
			for (int i = 0; i < 40 && k.holding(); i++) {
				QThread::msleep(50);
				QCoreApplication::processEvents();
			}
			CHECK(!k.holding() && draft_rows.value("chat/jo") == "typed away",
			      "what was held was not tried again until somebody typed or left");
			CHECK(fzn_draft_keeper::after("a", "", "b") == "a b" && fzn_draft_keeper::after("t\nbody", "", "x") == "t\nbody\nx"
			              && fzn_draft_keeper::after("a ", "", "b") == "a b" && fzn_draft_keeper::after("a", "a", "ab") == "ab"
			              && fzn_draft_keeper::after("a", "s", "sb") == "a b" && fzn_draft_keeper::after("a", "s", "s") == "a",
			      "what was typed after a draft not read was put after it wrongly");
			k.open(QString());
		}
		draft_rows.clear();
	}

	/* KEPT BY WHOSE IT IS, NOT BY WHAT THEY ARE CALLED, sec 2162. */
	{
		const auto said_on = [](const fzn_conversation_view &v, const char *what) {
			for (QLabel *l : v.findChildren<QLabel *>())
				if (l->text().contains(what))
					return true;
			return false;
		};
		const QByteArray ada = "chat/" + key_at("ad"), new_ada = "chat/" + key_at("ae");
		QByteArray sent_was;

		people = { { "ada", "ad" }, { "dan", "da" } };
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open("ada");
			d.set_text("see you at the old place");
			(void)d.open("dan");
			CHECK(draft_rows.value(ada) == "see you at the old place" && !draft_rows.contains("chat/ada"),
			      "what was typed to ada was kept by her name");
			/* RENAMED, and somebody else is ada. */
			people = { { "ada", "ae" }, { "ada_b", "ad" }, { "dan", "da" } };
			(void)d.open("ada");
			CHECK(d.text().isEmpty(), "what was typed to one waits in the line of whoever has the name now");
			(void)d.open("ada_b");
			CHECK(d.text() == "see you at the old place", "a rename lost what was typed");
			d.set_text(QString());
			(void)d.open("dan");
			CHECK(draft_rows.isEmpty(), "a line rubbed out stayed kept");
			/* RENAMED WHILE OPEN: opened again, it is the other's; sent, it goes to nobody. */
			people = { { "ada", "ad" }, { "dan", "da" } };
			(void)d.open("ada");
			d.set_text("half a word");
			people = { { "ada", "ae" }, { "ada_b", "ad" }, { "dan", "da" } };
			sent_was = last_add;
			CHECK(!d.send() && sent_was == last_add && d.text().isEmpty() && said_on(d, "somebody else now")
			              && draft_rows.value(ada) == "half a word" && !draft_rows.contains(new_ada),
			      "a line written to one was sent to whoever has the name now, or was lost");
			/* A FILE AND A STICKER no more than a line. */
			people = { { "ada", "ad" }, { "dan", "da" } };
			(void)d.open("ada");
			people = { { "ada", "ae" }, { "ada_b", "ad" }, { "dan", "da" } };
			CHECK(!d.send_file(QStringLiteral("gui/test/conversation_view_test.cpp")) && said_on(d, "somebody else now")
			              && !said_on(d, "Sending"),
			      "a file for one was sent to whoever has the name now");
			people = { { "ada", "ad" }, { "dan", "da" } };
			(void)d.open("ada");
			people = { { "ada", "ae" }, { "ada_b", "ad" }, { "dan", "da" } };
			CHECK(!d.send_sticker(QStringLiteral("fzn:sticker/x")) && sent_was == last_add && said_on(d, "somebody else now"),
			      "a sticker for one was sent to whoever has the name now");
			people = { { "ada", "ad" }, { "dan", "da" } };
			(void)d.open("ada");
			CHECK(d.text() == "half a word", "the same name another's again kept the line that was there");
			d.set_text(QString());
		}
		/* WORDS BEING PUT IN A LINE'S PLACE are what was written to them, no less: kept for them,
		 * as is said. Nothing changed yet, nothing is kept. */
		for (int changed = 0; changed < 2; changed++) {
			const QByteArray ivy = "chat/" + key_at("ad");

			draft_rows.clear();
			people = { { "ivy", "ad" }, { "dan", "da" } };
			fzn_conversation_view d(node, nullptr);
			d.set_now(1700005900u);
			CHECK(d.open("ivy") && d.line_act(2, "Edit") && d.text() == "at 9 then", "fixture: ivy's line edited");
			if (changed)
				d.set_text("at 10 then");
			people = { { "ivy", "ae" }, { "ivy_b", "ad" }, { "dan", "da" } };
			sent_was = last_add;
			CHECK(!d.send() && sent_was == last_add && d.text().isEmpty() && d.editing().isEmpty() && said_on(d, "somebody else now")
			              && draft_rows.value(ivy) == (changed ? "at 10 then" : ""),
			      qPrintable("the words of a change were lost where they were said to be kept: " + QString(draft_rows.value(ivy))));
			(void)d.open("ivy_b");
			CHECK(d.text() == (changed ? "at 10 then" : "") && d.editing().isEmpty(), qPrintable(d.text()));
		}
		draft_rows.clear();
		/* AND WHERE THE LINE GOES while it is changed: the new words stay in the box, a line of
		 * their own; the old ones, unchanged, go with it. */
		for (int changed = 0; changed < 2; changed++) {
			people = { { "ivy", "ad" }, { "dan", "da" } };
			fzn_conversation_view d(node, nullptr);
			d.set_now(1700005900u);
			CHECK(d.open("ivy") && d.line_act(2, "Edit") && d.text() == "at 9 then", "fixture: ivy's line edited");
			if (changed)
				d.set_text("at 10 then");
			ivy_line_gone = 1;
			(void)d.refresh();
			ivy_line_gone = 0;
			CHECK(d.editing().isEmpty() && d.reply_bar().isEmpty() && d.text() == (changed ? "at 10 then" : "")
			              && d.status().startsWith("The line you were changing is deleted.")
			              && d.status().contains("What you wrote is kept") == (changed != 0),
			      qPrintable("what a line that is gone was being changed to went with it: " + d.text() + " | " + d.status()));
			d.set_text(QString());
		}
		draft_rows.clear();
		/* AN ACT ASKED FIRST AND DONE LATER is of whom it was asked about. */
		{
			people = { { "hal", "ad" }, { "dan", "da" } };
			fzn_conversation_view d(node, nullptr);
			d.set_now(1700005600u);
			last_add[0] = '\0';
			CHECK(d.open("hal") && d.line_act(1, "Delete for me") && d.offered() == "Delete", "fixture: hal's line asked about");
			people = { { "hal", "ae" }, { "hal_b", "ad" }, { "dan", "da" } };
			CHECK(d.take_offer() && last_add == "remove message " + key_at("ad") + " here out " ID2, last_add);
		}
		/* A PHOTO asked for with one open, and taken when another has the name. */
		{
			people = { { "ada", "ad" }, { "dan", "da" } };
			fzn_conversation_view d(node, nullptr);
			std::function<void(const QString &)> taken;
			QTemporaryDir made;
			QFile photo(made.filePath("photo.txt"));

			CHECK(photo.open(QIODevice::WriteOnly) && photo.write("a photo") == 7, "fixture: a photo");
			photo.close();
			d.on_take_photo([&taken](std::function<void(const QString &)> t) { taken = std::move(t); });
			CHECK(d.open("ada") && d.take_photo() && taken, "fixture: a photo asked for");
			(void)d.open("dan");
			people = { { "ada", "ae" }, { "ada_b", "ad" }, { "dan", "da" } };
			/* An answer begun to whoever has the name now is not the photo's. */
			CHECK(d.open("ada"), "fixture: who has the name now opened");
			d.reply_to(QByteArray::fromHex(ID1));
			last_add[0] = '\0';
			sends_to_look_at = 1;
			taken(photo.fileName());
			settle(d);
			sends_to_look_at = 0;
			CHECK(!strncmp(last_add, ("add message " + key_at("ad") + " out ").constData(), 12 + 64 + 5) && strstr(last_add, " attach "),
			      last_add[0] ? last_add : qPrintable("nothing was sent: " + d.status()));
			CHECK(!strstr(last_add, " " ID1), last_add);
		}
		people = { { "ada", "ad" }, { "dan", "da" } };
		/* WHAT AN OLDER BUILD KEPT BY THE NAME: taken over once, before what is
		 * there already, and gone from the name. */
		draft_rows.clear();
		draft_rows["chat/ada"] = "from before";
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open("ada");
			CHECK(d.text() == "from before" && draft_rows.value(ada) == "from before" && draft_rows.value("chat/ada").isEmpty(),
			      "a draft an older build kept was not taken over");
			(void)d.open("dan");
			draft_rows["chat/ada"] = "older";
			people = { { "ada", "ae" }, { "ada_b", "ad" } };
		}
		{
			fzn_conversation_view d(node, nullptr);

			draft_rows[new_ada] = "newer";
			(void)d.open("ada");
			CHECK(d.text() == "older newer" && draft_rows.value(new_ada) == "older newer" && draft_rows.value("chat/ada").isEmpty(),
			      qPrintable(d.text()));
			d.set_text(QString());
		}
		/* TWO CONTACTS OF ONE NAME: whose the older build's is, nobody knows; it
		 * is shown to neither and stays, and what is typed is kept by no name. */
		draft_rows.clear();
		draft_rows["chat/ada"] = "to one of them";
		people = { { "ada", "ad" }, { "ada", "ae" }, { "dan", "da" } };
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open("ada");
			CHECK(d.text().isEmpty(), "a draft was given to one of two of the name");
			d.set_text("to which");
			(void)d.open("dan");
			(void)d.open("ada");
			CHECK(d.text() == "to which" && draft_rows.size() == 1 && draft_rows.value("chat/ada") == "to one of them",
			      "what was typed to a name two have was lost, or written for one of them");
			/* ONE OF THEM IS OPENED BY KEY, where a list has no other word. */
			(void)d.open(QString::fromLatin1(key_at("ae")));
			d.set_text("to the second");
			(void)d.open("dan");
			CHECK(draft_rows.value(new_ada) == "to the second", "one opened by the key was not kept by it");
			/* THE OTHER RENAMED, the name is one's again. */
			people = { { "ada", "ad" }, { "ada_b", "ae" }, { "dan", "da" } };
			(void)d.open("ada");
			CHECK(d.text() == "to one of them to which" && draft_rows.value(ada) == "to one of them to which",
			      qPrintable(d.text()));
			d.set_text(QString());
		}
		/* A NODE THAT DOES NOT SAY WHO ADA IS: held here, and kept as hers when it
		 * does, after what was there. */
		draft_rows.clear();
		draft_rows[ada] = "there already";
		people = { { "ada", "ad" }, { "dan", "da" } };
		people_silent = 1;
		{
			fzn_conversation_view d(node, nullptr);

			(void)d.open("ada");
			d.set_text("typed");
			(void)d.open("dan");
			CHECK(draft_rows.value(ada) == "there already" && draft_rows.size() == 1, "a draft was kept for nobody known");
			people_silent = 0;
			(void)d.open("ada");
			CHECK(d.text() == "there already typed" && draft_rows.value(ada) == "there already typed", qPrintable(d.text()));
			d.set_text(QString());
		}
		draft_rows.clear();
		people.clear();
	}

	/* COPIED, SENT ON, AND A LINK FOLLOWED, sec 1765. */
	{
		fzn_conversation_view f(node, nullptr);
		QString opened;

		f.on_open_link([&opened](const QString &url) {
			opened = url;
			return true;
		});
		forwarding = 1;
		CHECK(f.open("gil") && f.line_words(1) == "the usual place"
		              && f.line_actions(1).contains("Copy") && f.line_act(1, "Copy")
		              && QApplication::clipboard()->text() == "the usual place",
		      "a reply's own words were not what was copied");
		const QStringList to = f.forward_to();
		CHECK(!to.contains("gil") && to.size() >= 1, "where a line may go names the conversation it is in, or nobody");
		last_add[0] = '\0';
		CHECK(f.line_actions(1).contains("Forward") && f.forward(1, "bob")
		              && strstr(last_add, "add message bob ") && strstr(last_add, "the%20usual%20place")
		              && !strstr(last_add, "fzn:reply") && f.status().startsWith("Sent on to bob"),
		      "a line sent on went with what it answered, or not at all");
		/* TO SEVERAL AT ONCE, sec 2291: every conversation with a box, on a page in the
		 * lines' place. */
		fzn_send_on *page = f.send_on_page();
		const auto went = [&f]() { return pictures_until([&f]() { return !f.sending_on(); }); };
		f.resize(360, 640);
		f.show();
		CHECK(f.line_act(1, "Forward") && page->opened() && page->said() == "Send \"the usual place\" on to:"
		              && page->rows() == QStringList({ "ada", "bo&b", "family (group)" }) && !page->may_send()
		              && page->to() == "Nobody is chosen yet.",
		      qPrintable("Forward asked nobody where, or of a conversation already chosen: " + page->rows().join('|')));
		{
			/* BY THE ROW, AND BY SPACE. */
			QListWidget *list = page->findChild<QListWidget *>();
			QKeyEvent space(QEvent::KeyPress, Qt::Key_Space, Qt::NoModifier);

			Q_EMIT list->itemClicked(list->item(0));
			CHECK(page->chosen().size() == 1 && page->button() == "Send on", "a press on a conversation did not choose it");
			list->setCurrentRow(2);
			QApplication::sendEvent(list, &space);
			CHECK(page->chosen().size() == 2 && page->to() == "To ada and family (group)." && page->button() == "Send on to 2",
			      qPrintable("Space did not choose a conversation, or whom it goes to is not said: " + page->to()));
		}
		fzn_test_shot(&f, "send_on");
		if (const QString shots = qEnvironmentVariable("FZN_SHOT_DIR"); !shots.isEmpty()) {
			QCoreApplication::processEvents();
			(void)f.grab().save(shots + "/send_on-360.png");
			f.resize(800, 600);
			QCoreApplication::processEvents();
			(void)f.grab().save(shots + "/send_on-800.png");
			f.resize(360, 640);
		}
		/* ONE REFUSED: said of whom, the rest sent, and Send again is for that one alone. */
		asked_of_lines.clear();
		ask_lines = true;
		refuse_to = ID3 ID3;
		CHECK(page->send() && !page->may_send() && went() && page->opened() && asked_of_lines.size() == 2
		              && page->said().startsWith("Sent on to family (group).\nNot to ada: ") && page->chosen().size() == 1
		              && page->chosen().value(0).name == "ada",
		      qPrintable("what came of each conversation is not said, or not who is left: " + page->said()));
		fzn_test_shot(&f, "send_on_refused");
		refuse_to.clear();
		asked_of_lines.clear();
		CHECK(page->send() && went() && asked_of_lines.size() == 1 && asked_of_lines.value(0).contains(ID3 ID3) && !page->opened()
		              && f.status() == "Sent on to ada.",
		      qPrintable("sent again, it went to those who had it, or was not said: " + asked_of_lines.join('|') + f.status()));
		/* SENT TWICE OVER where one who has it is ticked again beside another who has not. */
		refuse_to = ID3 ID3;
		CHECK(f.line_act(1, "Forward") && page->choose("ada") && page->choose("bo&b") && page->send() && went(), "fixture: one refused");
		refuse_to.clear();
		asked_of_lines.clear();
		CHECK(page->choose("bo&b") && page->send() && went() && asked_of_lines.size() == 1, "one who had the line was sent it again");
		/* LOOKED FOR, one chosen before still among them. */
		CHECK(f.line_act(1, "Forward") && page->choose("ada"), "fixture: one chosen");
		page->find("FAM");
		CHECK(page->rows() == QStringList({ "family (group)" }) && page->choose("family (group)") && page->chosen().size() == 2
		              && page->to() == "To ada and family (group).",
		      "a conversation was not found by its name, or looking for one let another go");
		{
			/* TWO BY ONE NAME are two, each told by its key, and the one chosen is the one sent to. */
			const QByteArray a = QByteArray::fromHex(ID2 ID2), b = QByteArray::fromHex(ID3 ID3);
			fzn_send_on two;
			QVector<fzn_send_place> sent;

			two.on_send([&sent](const QVector<fzn_send_place> &chosen) { sent = chosen; });
			two.open("Send it on to:", { { "ada", a }, { "ada", b }, { "bo", a } });
			CHECK(two.rows() == QStringList({ "ada (key 22222222)", "ada (key 33333333)", "bo" }) && two.choose("ada (key 33333333)")
			              && two.send() && sent.size() == 1 && sent.value(0).key == b,
			      qPrintable("two by one name cannot be told apart, or the other was sent to: " + two.rows().join('|')));
		}
		/* STOPPED, and Back: no more of it goes. */
		asked_of_lines.clear();
		CHECK(page->send(), "fixture: sending");
		page->close_it();
		CHECK(!f.sending_on() && (pictures_settle(100), true) && asked_of_lines.isEmpty() && f.status().startsWith("Stopped."),
		      "what was stopped went on");
		/* A LINE GONE FROM THE TOP while it asked: the one chosen goes, though
		 * its row is another's now; and nothing, opened elsewhere meanwhile. */
		CHECK(f.line_act(1, "Forward") && page->choose("ada"), "fixture: one chosen");
		delete f.findChildren<QListWidget *>().first()->takeItem(0);
		asked_of_lines.clear();
		CHECK(page->send() && went() && asked_of_lines.size() == 1 && asked_of_lines.value(0).contains("the%20usual%20place"),
		      "the line after the one chosen was sent on");
		CHECK(f.refresh(), "the lines did not come back");
		asked_of_lines.clear();
		CHECK(f.line_act(1, "Forward") && page->choose("ada") && f.open("bob") && !page->opened() && !page->send()
		              && asked_of_lines.isEmpty(),
		      "a line of another conversation was sent on");
		ask_lines = false;

		CHECK(f.open("lia") && f.line_link(0) == "https://example.org/a?b=1,c&d"
		              && f.line_actions(0).contains("Open example.org") && f.line_act(0, "Open example.org")
		              && opened == "https://example.org/a?b=1,c&d",
		      "a link in a sentence was not opened as it is");
		opened.clear();
		CHECK(f.line_link(1).isEmpty() && f.line_actions(1).filter("Open").isEmpty(),
		      "a link dressed as a bank's was offered");
		forwarding = 0;

		last_add[0] = '\0';
		CHECK(f.open("dan") && !f.line_actions(0).contains("Copy") && f.line_actions(0).contains("Forward")
		              && f.forward(0, "bob") && strstr(last_add, "add message bob ")
		              && strstr(last_add, "attach " FILE_ROOT " holiday.jpg"),
		      "a file sent on was not given from here");
		last_add[0] = '\0';
		CHECK(f.forward(1, "bob") && strstr(last_add, "fzn:sticker/"), "a sticker was not sent on");
		CHECK(f.open("hal") && !f.line_actions(0).contains("Copy") && !f.line_actions(0).contains("Forward")
		              && !f.forward(0, "bob"),
		      "a line taken back can be copied or sent on");
	}

	/* THE CONVERSATION GONE WHILE A MENU OF ITS STOOD (sec 2182), as a program
	 * that closes its window from another event does: React's, a line's,
	 * and the choice between a photo and a file. Nothing is sent, and the program
	 * goes on. */
	for (int which = 0; which < 3; which++) {
		static fzn_conversation_view *gone;
		static int menus;
		QPushButton *react = nullptr, *file = nullptr;

		forwarding = 1;
		menus = 0;
		gone = new fzn_conversation_view(node, nullptr);
		gone->on_take_photo([](std::function<void(const QString &)>) {});
		CHECK(gone->open("gil") && gone->line_actions(0).contains("Forward"), "fixture: a conversation");
		gone->select_line(0);
		QListWidget *lines = gone->findChild<QListWidget *>();
		for (QPushButton *b : gone->findChildren<QPushButton *>()) {
			if (b->text() == "React")
				react = b;
			if (b->text() == "Attach")
				file = b;
		}
		CHECK(react && file && lines && lines->item(0), "fixture: its buttons");
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			QAction *any = menu->actions().value(0);

			menus++;
			delete gone;
			gone = nullptr;
			return any;
		});
		last_add[0] = '\0';
		if (which == 0 && react)
			react->click();
		else if (which == 1 && file)
			file->click();
		else if (lines)
			lines->customContextMenuRequested(lines->visualItemRect(lines->item(0)).center());
		fzn_menu_set_exec(nullptr);
		CHECK(!gone && menus == 1 && !last_add[0], "closed under its menu, a conversation sent something, or opened none");
		delete gone;
		gone = nullptr;
		forwarding = 0;
	}

	/* AND GONE WHILE ITS FILE DIALOG STOOD, for a file not here yet: it is
	 * not asked for, by nobody. */
	{
		static fzn_conversation_view *gone;

		file_partial = 1;
		gone = new fzn_conversation_view(node, nullptr);
		CHECK(gone->open("dan"), "fixture: a file, not here yet");
		QTimer::singleShot(300, []() {
			delete gone;
			gone = nullptr;
		});
		last_file[0] = '\0';
		CHECK(!gone->open_line(0, QString()) && !gone && strncmp(last_file, "fetch file ", 11),
		      "a file was asked for by a conversation closed under its dialog");
		file_partial = 0;
	}

	/* A PICTURE SEEN, sec 1767. */
	{
		QImage beach(1600, 1200, QImage::Format_RGB32);
		QBuffer buf(&picture_png);
		QPainter p(&beach);

		p.fillRect(0, 0, 1600, 700, QColor(120, 180, 230));
		p.fillRect(0, 700, 1600, 500, QColor(230, 200, 140));
		p.setBrush(QColor(250, 220, 60));
		p.drawEllipse(1100, 120, 260, 260);
		p.end();
		buf.open(QIODevice::WriteOnly);
		QBuffer other(&picture_bmp);
		other.open(QIODevice::WriteOnly);
		CHECK(beach.save(&buf, "PNG") && picture_png.size() > 8192
		              && beach.scaled(160, 120).save(&other, "BMP") && picture_bmp.size() > 3 * 8192,
		      "no picture to send");
		CHECK(fzn_picture_decode(picture_png, QSize(80, 80)).size() == QSize(80, 60)
		              && fzn_picture_decode(picture_bmp, QSize(80, 80)).isNull(),
		      "a decoder that is none of the four was given what somebody sent");
		fzn_conversation_view f(node, nullptr);
		f.resize(320, 480);
		f.show();
		CHECK(f.open("pia") && pictures_until([&f]() { return f.pictured(0) && bmp_reads > 0; }), "a picture here was not drawn on its line");
		CHECK(!f.findChild<QListWidget *>()->item(0)->data(Qt::UserRole + 48).isValid(), "emphasis was read in a file's name");
		CHECK(!f.pictured(1) && bmp_reads == 1, "what is no picture was drawn, or read past its start");
		CHECK(pictures_fetched == "c" && !f.pictured(2) && !f.pictured(3),
		      "what was fetched unasked is not the one picture small enough");
		const int reads = picture_reads;
		CHECK(f.refresh() && f.pictured(0) && (pictures_settle(200), true) && picture_reads == reads
		              && pictures_fetched == "c",
		      "a refresh read, or asked for, what it had");
		picture_arrived = 1;
		CHECK(pictures_until([&f]() { return f.pictured(2); }), "a picture that arrived was not drawn until something else happened");
		QPushButton *large = nullptr;
		for (QPushButton *b : f.findChildren<QPushButton *>())
			if (b->isFlat())
				large = b;
		CHECK(!f.picture_shown() && f.line_actions(0).contains("Show the picture") && f.line_act(0, "Show the picture")
		              && pictures_until([&f]() { return f.picture_shown(); }) && large
		              && large->accessibleName().startsWith("beach.png") && large->iconSize().width() > 240,
		      "a picture was not shown large");
		const QString shots = qEnvironmentVariable("FZN_SHOT_DIR");
		if (!shots.isEmpty())
			(void)f.grab().save(shots + "/picture_large-320.png");
		if (large)
			large->click();
		CHECK(!f.picture_shown() && !f.show_picture(1) && !f.show_picture(3), "it did not close, or one not here was shown");
		/* A TAP SHOWS IT, and the line chosen offers it (fuzzypickles'
		 * Android walk, item 6). */
		{
			QListWidget *list = f.findChild<QListWidget *>();
			f.select_line(1);
			f.select_line(0);
			const bool offered = f.offered() == "Show the picture";
			const QPoint at = list ? list->visualItemRect(list->item(0)).center() : QPoint();
			if (list) {
				const QPointF global(list->viewport()->mapToGlobal(at));
				QMouseEvent press(QEvent::MouseButtonPress, QPointF(at), global, Qt::LeftButton, Qt::LeftButton,
				                  Qt::NoModifier);
				QMouseEvent release(QEvent::MouseButtonRelease, QPointF(at), global, Qt::LeftButton, Qt::NoButton,
				                    Qt::NoModifier);
				QApplication::sendEvent(list->viewport(), &press);
				QApplication::sendEvent(list->viewport(), &release);
			}
			CHECK(offered && pictures_until([&f]() { return f.picture_shown(); }),
			      "a picture's line chosen did not offer to show it, or a tap did not show it");
			if (large)
				large->click();
		}
		CHECK(f.show_picture(0) && pictures_until([&f]() { return f.picture_shown(); }) && f.open("bob") && !f.picture_shown(),
		      "a picture stayed over another conversation");
		(void)f.open("pia");
		(void)pictures_until([&f]() { return f.pictured(0) && f.pictured(2); });
		fzn_test_shot(&f, "conversation_pictures");
		/* SENT FROM ANOTHER DEVICE OF THIS USER'S, sec 2208: fetched as one that came
		 * in is, by the same size, and drawn. */
		pictures_fetched.clear();
		picture_arrived = 0;
		{
			fzn_conversation_view other(node, nullptr);
			other.resize(320, 480);
			CHECK(other.open("mia") && other.lines().size() == 2 && pictures_fetched == "c",
			      "a picture this user sent from another device was not fetched, or one too large was");
			picture_arrived = 1;
			CHECK(pictures_until([&other]() { return other.pictured(0); }), "a picture this user sent was not drawn once here");
		}
		/* LET GO OF HERE, sec 2301: not fetched back for its conversation being looked at. */
		pictures_fetched.clear();
		picture_arrived = 0;
		{
			fzn_conversation_view gone(node, nullptr);
			gone.answer_binary_here(let_go_node, nullptr);
			CHECK(gone.open("mia") && gone.lines().size() == 2 && pictures_fetched.isEmpty(),
			      "a picture let go of here was fetched back by its conversation being opened");
			/* ITS FILES, from the button a file is sent by, in the lines' place. */
			typing_contacts = 1;
			CHECK(gone.open("bob"), "fixture: a contact whose key is known");
			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				for (QAction *a : menu->actions())
					if (a->text() == "Files kept here...")
						return a;
				return nullptr;
			});
			for (QPushButton *b : gone.findChildren<QPushButton *>())
				if (b->text() == "Attach")
					b->click();
			fzn_menu_set_exec(nullptr);
			fzn_space_view *page = gone.space_page();
			QListWidget *lines = gone.findChild<QListWidget *>();
			CHECK(!page->isHidden() && lines && lines->isHidden(), "a conversation's files kept here were not shown in the lines' place");
			page->back();
			CHECK(page->isHidden() && !lines->isHidden(), "the lines did not come back from the files kept here");
			gone.show_space();
			CHECK(!page->isHidden() && gone.open("mia") && page->isHidden(), "the files of one conversation stood over another");
			typing_contacts = 0;
		}
		pictures_fetched.clear();
		picture_arrived = 0;
		pictures_off = 1;
		fzn_conversation_view off(node, nullptr);
		CHECK(off.open("pia") && pictures_until([&off]() { return off.pictured(0); }) && pictures_fetched.isEmpty(),
		      "with the setting off a picture was fetched, or one here not drawn");
	}

	/* PICTURES THAT ARE NOT SIMPLY DRAWN, sec 1999 (fuzzypickles' media walk,
	 * items 9 to 12 and 15). */
	{
		QImage pixels(800, 600, QImage::Format_RGB32);
		QPainter p(&pixels);
		p.fillRect(0, 0, 800, 600, QColor(120, 180, 230));
		p.fillRect(0, 300, 800, 300, QColor(230, 200, 140));
		p.end();
		QByteArray png, jpeg, too, wide;
		QBuffer to_png(&png), to_jpeg(&jpeg), to_too(&too), to_wide(&wide);
		to_png.open(QIODevice::WriteOnly);
		to_jpeg.open(QIODevice::WriteOnly);
		to_too.open(QIODevice::WriteOnly);
		to_wide.open(QIODevice::WriteOnly);
		QImage nine(9000, 9000, QImage::Format_Mono);
		nine.fill(0);
		QImage long_one(21000, 900, QImage::Format_Grayscale8);
		long_one.fill(128);
		CHECK(pixels.save(&to_png, "PNG") && pixels.save(&to_jpeg, "JPG", 90) && nine.save(&to_too, "PNG")
		              && too.size() < 4 * 1024 * 1024 && long_one.save(&to_wide, "JPG"),
		      "no pictures to send");
		pix_bytes.insert('4', too);
		pix_bytes.insert('5', wide);
		pix_bytes.insert('6', jpeg.left(jpeg.size() / 2));
		pix_bytes.insert('7', gif_of(2));
		pix_bytes.insert('8', png.left(png.size() / 2));
		/* WHAT EACH COMES TO, by its bytes alone. */
		const fzn_picture_got got_too = fzn_picture_read(too, QSize(240, 240)),
		                      got_wide = fzn_picture_read(wide, QSize(240, 240)),
		                      got_cut = fzn_picture_read(pix_bytes.value('6'), QSize(240, 240)),
		                      got_moving = fzn_picture_read(gif_of(2), QSize(240, 240)),
		                      got_still = fzn_picture_read(gif_of(1), QSize(240, 240)),
		                      got_half = fzn_picture_read(pix_bytes.value('8'), QSize(240, 240)),
		                      got_whole = fzn_picture_read(jpeg, QSize(240, 240));
		CHECK(got_too.said == FZN_PICTURE_TOO_LARGE && got_too.image.isNull(),
		      "a picture of more pixels than Qt holds was not said too large");
		CHECK(got_wide.said == FZN_PICTURE_WELL && got_wide.image.width() == 240,
		      "a JPEG past the longest side was not drawn smaller as it was read");
		CHECK(got_cut.said == FZN_PICTURE_DAMAGED && !got_cut.image.isNull() && got_half.said == FZN_PICTURE_DAMAGED
		              && got_half.image.isNull(),
		      "a picture cut short was not said damaged");
		CHECK(got_whole.said == FZN_PICTURE_WELL && !got_whole.moves && got_still.said == FZN_PICTURE_WELL
		              && !got_still.moves,
		      "a whole picture was said damaged, or a still one moving");
		/* WHAT IS PACKED BESIDE IT is not unpacked, sec 2182: a text is let
		 * go and the picture drawn; more packed than its rows, or scans
		 * without end, is no picture. */
		const fzn_picture_got got_text = fzn_picture_read(fzn_test_with(png, fzn_test_text(100000), 3), QSize(240, 240)),
		                      got_rows = fzn_picture_read(fzn_test_long_rows(3000000), QSize(240, 240)),
		                      got_scans = fzn_picture_read(fzn_test_scans(pixels.scaled(64, 64), 60000), QSize(240, 240)),
		                      got_steps = fzn_picture_read(fzn_test_saved(pixels, "JPG", true), QSize(240, 240));
		CHECK(got_text.said == FZN_PICTURE_WELL && !got_text.image.isNull() && got_text.image.textKeys().isEmpty(),
		      "a text packed into a picture was unpacked, or the picture not drawn for it");
		CHECK(got_rows.said == FZN_PICTURE_TOO_LARGE && got_rows.image.isNull() && got_scans.said == FZN_PICTURE_TOO_LARGE
		              && got_scans.image.isNull(),
		      "a picture that packs more than it shows was unpacked");
		CHECK(got_steps.said == FZN_PICTURE_WELL && !got_steps.image.isNull(), "a JPEG that comes in steps was refused");
		CHECK(got_moving.said == FZN_PICTURE_WELL && got_moving.moves && !got_moving.bytes.isEmpty()
		              && fzn_picture_read(gif_of(2).chopped(1), QSize(240, 240)).said == FZN_PICTURE_DAMAGED,
		      "a GIF of two frames was not said to move, or one cut short not damaged");

		fzn_conversation_view f(node, nullptr);
		f.resize(320, 300);
		f.show();
		QListWidget *list = f.findChild<QListWidget *>();
		QScrollBar *bar = list ? list->verticalScrollBar() : nullptr;
		CHECK(f.open("quinn") && pictures_until([&f]() { return f.pictured(1) && f.pictured(2) && f.pictured(3)
		                                                          && f.lines().value(4).contains("damaged")
		                                                          && f.lines().value(0).contains("Too large"); }),
		      "quinn's pictures were not drawn");
		const QStringList lines = f.lines();
		CHECK(!f.pictured(0) && lines.value(0).contains("too.png") && lines.value(0).contains("Too large to show here.")
		              && !f.pictured(5) && lines.value(5).contains("Too large to show here."),
		      "a picture too large to draw was a bare file -- media walk item 9");
		CHECK(!lines.value(1).contains("Too large") && !lines.value(1).contains("damaged"),
		      "a long JPEG drawn smaller was said to be wrong");
		CHECK(lines.value(2).contains("The file is damaged") && !f.pictured(4) && lines.value(4).contains("The file is damaged"),
		      "a picture cut short was not said damaged -- media walk item 10");
		CHECK(lines.value(3).contains("It moves") && lines.filter("It moves").size() == 1,
		      "a moving GIF did not say it moves -- media walk item 11");
		CHECK(f.refresh() && f.lines() == lines, "what a picture came to was said twice, or lost, by a refresh");
		/* A READER AT THE END STAYS THERE as pictures land (item 15). */
		CHECK(bar && bar->maximum() > 0 && bar->value() == bar->maximum(),
		      "pictures that landed pushed the newest line out of sight -- media walk item 15");
		f.select_line(1);
		f.select_line(0);
		CHECK(f.status().contains("Too large to show here.") && f.offered() == "Save the file",
		      "a picture too large to show offered nothing but to save it, or did not say why");

		/* ENLARGED: its name, Save and Back (item 12), and a moving one plays. */
		QPushButton *back = nullptr, *save = nullptr;
		QLabel *named = nullptr;
		for (QPushButton *b : f.findChildren<QPushButton *>()) {
			if (b->text() == "Back")
				back = b;
			if (b->text() == "Save")
				save = b;
		}
		CHECK(f.show_picture(3) && pictures_until([&f]() { return f.picture_shown() && f.picture_moving(); }),
		      "a moving picture shown large did not play -- media walk item 11");
		for (QLabel *l : f.findChildren<QLabel *>())
			if (l->isVisible() && l->text() == "moving.gif")
				named = l;
		CHECK(named && back && back->isVisible() && save && save->isVisible(),
		      "a picture shown large had no name, Save or Back -- media walk item 12");
		QTemporaryDir saved;
		CHECK(f.save_shown_picture(saved.filePath("moving.gif")), "the picture shown large could not be saved");
		if (back)
			back->click();
		CHECK(!f.picture_shown() && !f.picture_moving(), "Back did not close the picture, or it played on");
		/* CLOSED UNDER A PERSON WHO TYPES, it leaves them the keys. */
		CHECK(f.show_picture(3) && pictures_until([&f]() { return f.picture_shown(); }), "fixture: a picture shown again");
		if (QPlainTextEdit *box = f.findChild<QPlainTextEdit *>()) {
			f.activateWindow();
			box->show();
			box->setFocus();
			CHECK(box->hasFocus(), "fixture: a box with the keys");
			f.close_picture();
			CHECK(box->hasFocus(), "a picture that closed took the keys from whoever types");
		}
		CHECK(f.show_picture(2) && pictures_until([&f]() { return f.picture_shown(); }) && !f.picture_moving(), "a damaged picture was not shown");
		named = nullptr;
		for (QLabel *l : f.findChildren<QLabel *>())
			if (l->isVisible() && l->text().startsWith("cut.jpg") && l->text().contains("damaged"))
				named = l;
		CHECK(named, "a damaged picture shown large did not say so");
		QKeyEvent escape(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
		if (save)
			QApplication::sendEvent(save, &escape);
		CHECK(!f.picture_shown(), "Escape on Save did not close the picture");

		/* WHAT A PHONE WRITES, sec 2196: its own kinds said for what they are,
		 * by the name or by the bytes; a screenshot rolled down a long page
		 * drawn, and one of twenty-four million pixels in steps, which takes
		 * a second, with the window going on meanwhile. */
		{
			const char *const were[] = { pix_names[0], pix_names[1] };
			const QHash<char, QByteArray> bytes_were = pix_bytes;
			const QByteArray heic = QByteArray("\0\0\0\x18" "ftypheic", 12) + QByteArray(100, '\0');
			QImage page(1080, 26400, QImage::Format_RGB32), large(6000, 4000, QImage::Format_RGB32);

			page.fill(QColor(240, 240, 240));
			large.fill(Qt::blue);
			pix_names[0] = "IMG_1.HEIC";
			pix_names[1] = "named.jpg";
			pix_bytes['4'] = pix_bytes['5'] = heic;
			pix_bytes['6'] = fzn_test_saved(page, "PNG");
			pix_bytes['8'] = fzn_test_saved(large, "JPG", true);
			fzn_conversation_view phone(node, nullptr);
			phone.resize(320, 300);
			phone.show();
			CHECK(phone.open("quinn") && pictures_until([&phone]() { return phone.pictured(2) && phone.pictured(4)
			                                                                  && phone.lines().value(1).contains("HEIC or AVIF"); }),
			      "a tall screenshot, or a large picture, was never drawn, or a HEIC not said to be one");
			CHECK(phone.lines().value(0).contains("HEIC or AVIF") && !phone.lines().value(0).contains("damaged")
			              && !phone.lines().value(2).contains("Too large"),
			      "a HEIC by its name was not said to be one, or a tall screenshot too large");
			CHECK(phone.show_picture(4) && !phone.picture_shown() && pictures_until([&phone]() { return phone.picture_shown(); }),
			      "a large picture was decoded before its window went on, or never shown");
			pix_names[0] = were[0];
			pix_names[1] = were[1];
			pix_bytes = bytes_were;
		}

		/* SCROLLED UP, a reader stays where they are as pictures land. */
		fzn_conversation_view up(node, nullptr);
		up.resize(320, 300);
		up.show();
		QListWidget *up_list = up.findChild<QListWidget *>();
		CHECK(up.open("quinn") && up_list, "quinn's conversation did not open again");
		if (up_list) {
			QCoreApplication::processEvents();
			up_list->verticalScrollBar()->setValue(0);
			CHECK(pictures_until([&up]() { return up.pictured(3); }) && up_list->verticalScrollBar()->value() == 0,
			      "a reader scrolled up was taken to the end by a picture landing");
		}
	}

	/* A YEAR'S CONVERSATION, sec 2006 (fuzzypickles: the window's "older"
	 * read and drew every line again at each page, 4.1 s at the 35th):
	 * 450 lines with deb. Opened, the newest page is asked alone; older,
	 * the next page alone, put above the rows shown, which stay as they
	 * were; the last page, and then nothing more asked; a refresh asks the
	 * newest page and keeps every older line held. */
	{
		fzn_conversation_view y(node, nullptr);

		deb_asked.clear();
		CHECK(y.open("deb") && y.lines().size() == 200 && deb_asked == deb_pages(0u, 200u, true)
		              && y.lines().last().contains("deb line 449") && y.lines().first().contains("deb line 250"),
		      "a deep conversation opened asked more than its newest page, or showed other lines");
		const QStringList first = y.lines();
		deb_asked.clear();
		CHECK(y.show_older() && y.lines().size() == 400 && deb_asked == deb_pages(200u, 400u)
		              && y.lines().mid(200) == first && y.lines().first().contains("deb line 50"),
		      "older lines asked every line again, or did not put the next page above the ones shown");
		deb_asked.clear();
		CHECK(y.show_older() && y.lines().size() == DEB_LINES && deb_asked == deb_pages(400u, DEB_LINES)
		              && y.lines().first().contains("deb line 0"),
		      "the oldest page was not asked alone, or not shown");
		deb_asked.clear();
		CHECK(y.show_older() && deb_asked.isEmpty() && y.lines().size() == DEB_LINES,
		      "older lines with none left asked the node again");
		CHECK(y.refresh() && deb_asked == deb_pages(0u, 200u, true) && y.lines().size() == DEB_LINES
		              && y.lines().mid(250) == first,
		      "a refresh asked more than the newest page, or let the older lines held go");
		deb_asked.clear();
		CHECK(y.open("deb") && y.lines().size() == 200 && deb_asked == deb_pages(0u, 200u, true),
		      "a conversation opened again did not start at its newest page");
	}

	/* A VOICE MESSAGE, sec 1768: recorded, sent, and one that came in played --
	 * a tone of 500 Hz heard as one, for as long as it was. */
	{
		fzn_conversation_view f(node, nullptr);
		fzn_voice_message *voice = f.voice();
		int heard = 0, crossings = 0, told = 0;
		int16_t before = 0;
		unsigned long phase = 0;

		CHECK(fzn_voice_named("voice-72s.opus") == 72 && fzn_voice_words(72) == "a voice message, 1:12"
		              && fzn_voice_named("voice-72s.opus.exe") < 0 && fzn_voice_named("my voice-72s.opus") < 0,
		      "a voice message is not told by its name");
		voice->set_test_io(
		        [&phase](int16_t *pcm, size_t cap) {
			        const size_t n = cap < 960u ? cap : 960u;
			        for (size_t i = 0; i < n; i++)
				        pcm[i] = (int16_t)(12000.0 * sin(6.283185307 * 500.0 * (double)phase++ / 48000.0));
			        return n;
		        },
		        [&](const int16_t *pcm, size_t n) {
			        for (size_t i = 0; i < n; i++) {
				        crossings += (pcm[i] >= 0) != (before >= 0);
				        before = pcm[i];
			        }
			        heard += (int)n;
		        });
		if (voice->can_record()) {
			QPushButton *record = nullptr, *send = nullptr;

			f.resize(320, 480);
			CHECK(f.open("bob"), "bob's conversation did not open");
			for (QPushButton *b : f.findChildren<QPushButton *>()) {
				record = b->text() == "Voice" ? b : record;
				send = b->text() == "Send" ? b : send;
			}
			CHECK(f.minimumSizeHint().width() <= 320, "the buttons are wider than a phone");
			CHECK(record && !record->isHidden() && record->isEnabled() && send, "Voice is not offered with a microphone");
			f.set_text("half a line");
			CHECK(!f.record_voice() && !voice->recording() && f.text() == "half a line", "words typed were recorded over");
			f.set_text(QString());
			if (record)
				record->click();
			CHECK(voice->recording() && record && record->text() == "Discard", "Voice did not begin recording");
			for (int i = 0; i < 100; i++)
				voice->tick();
			CHECK(voice->seconds() >= 2 && f.findChild<QPlainTextEdit *>()->placeholderText().startsWith("Recording, 0:0"),
			      "how long it has recorded is not said");
			const QString shots = qEnvironmentVariable("FZN_SHOT_DIR");
			if (!shots.isEmpty()) {
				f.show();
				QCoreApplication::processEvents();
				(void)f.grab().save(shots + "/voice_recording-320.png");
			}
			last_add[0] = '\0';
			if (send)
				send->click();
			settle(f);
			CHECK(!voice->recording() && voice_put.startsWith("OggS") && voice_put.size() < 20000
			              && voice_path.contains("/voice-2s.opus") && strstr(last_add, "add message bob out ")
			              && strstr(last_add, "attach " FILE_ROOT " voice-2s.opus"),
			      "what was recorded was not sent as a voice message");
			CHECK(fzn_voice_samples((const uint8_t *)voice_put.constData(), (size_t)voice_put.size()) >= 2u * 48000u - 312u,
			      "the file is not as long as what was recorded");
			const QByteArray sent = voice_put;
			CHECK(f.kept_files().isEmpty() && !QFile::exists(voice_path), "a voice message sent was kept");
			/* NOT SENT (sec 2036): kept, offered again and sent from where it
			 * was kept; let go, gone. Before, it was lost to the next. */
			for (int round = 0; round < 2; round++) {
				refuse_send = 1;
				CHECK(f.record_voice(), "a voice message to fail was not begun");
				for (int i = 0; i < 100; i++)
					voice->tick();
				(void)f.send();
				settle(f);
				const QStringList kept = f.kept_files();
				CHECK(f.status().startsWith("voice-2s.opus could not be sent: ") && f.offered() == "Send again"
				              && f.offered_second() == "Let it go" && kept.size() == 1 && QFile::exists(kept.value(0)),
				      "a voice message not sent was not kept and offered again");
				refuse_send = 0;
				last_add[0] = '\0';
				if (round == 0)
					CHECK(settled(f, f.take_offer()) && strstr(last_add, "attach " FILE_ROOT " voice-2s.opus")
					              && f.kept_files().isEmpty() && !QFile::exists(kept.value(0)),
					      "a voice message sent again was not sent, or was kept after");
				else
					CHECK(f.take_second_offer() && !last_add[0] && f.kept_files().isEmpty()
					              && !QFile::exists(kept.value(0)),
					      "a voice message let go was sent, or kept");
			}
			voice_put.clear();
			CHECK(f.record_voice(), "a second was not begun");
			voice->tick();
			CHECK(!f.send() && voice_put.isEmpty() && !voice->recording(), "a fiftieth of a second was sent");
			CHECK(f.record_voice() && (voice->tick(), f.open("dan")) && !voice->recording() && f.status().contains("let go"),
			      "what was recorded for one went on in another's conversation");
			/* NOTHING RECORDED, let go or sent, as a host does to free the
			 * microphone for a call: the box keeps its hint (fuzzypickles'
			 * walk, 20261224T0251Z). */
			{
				auto *box = f.findChild<QPlainTextEdit *>();

				f.discard_voice();
				(void)f.send_voice();
				CHECK(box && box->placeholderText() == "Write a line" && box->isEnabled(),
				      "the box lost its hint when nothing recorded was let go");
			}
			/* THE MICROPHONE REFUSED (fuzzypickles' Android walk, item 12):
			 * said, and the host's way on offered where it gives one. */
			{
				int allowed = 0;
				voice->set_test_refused(true);
				const bool said = !f.record_voice() && f.status().contains("may not use the microphone")
				                  && f.offered().isEmpty();
				fzn_on_allow([&allowed](int what) {
					allowed = what;
					return true;
				});
				CHECK(said && !f.record_voice() && f.offered() == "Allow it" && f.take_offer()
				              && allowed == FZN_ALLOW_MICROPHONE,
				      "a refused microphone was not said, or the host's way to allow it not offered");
				fzn_on_allow(nullptr);
				voice->set_test_refused(false);
			}

			/* ONE THAT CAME IN, fetched as it is looked at, and played. */
			voice_put = sent;
			pictures_off = 0;
			CHECK(f.open("zoe") && voice_fetched == 1 && f.line_actions(0).filter("Play").isEmpty() && !f.play_voice(0),
			      "a voice message not here was offered to play, or not fetched");
			/* AND OFFERED TO PLAY when chosen (fuzzypickles' Android walk,
			 * item 6), not to be saved. */
			CHECK(f.refresh() && (f.select_line(0), f.offered() == "Play"), "a voice message chosen did not offer to play");
			CHECK(f.refresh() && f.line_actions(0).contains("Play") && f.line_act(0, "Play")
			              && pictures_until([&]() { return voice->playing(); }) && f.voice_strip()->said().endsWith(" of 0:02"),
			      "a voice message that came was not played");
			CHECK(pictures_until([&]() { return !voice->playing(); }) && heard > 90000 && heard <= 100000
			              && crossings > 1900 && crossings < 2100,
			      "what was heard is not what was recorded");
			voice->on_change([&told]() { told++; });
			CHECK(!voice->play(voice_put.left(40)) && !voice->playing() && !voice->trouble().isEmpty()
			              && voice->play(voice_put) && !voice->play(picture_png) && !voice->playing(),
			      "what is no voice message was played");
			/* AND DRAWN AS IT GOES (sec 2015): the hint changed, the box
			 * not painted again, and "Recording, 0:00" stood still. A view
			 * of its own, so nothing above is recorded longer. */
			{
				fzn_conversation_view shown(node, nullptr);
				fzn_voice_message *its = shown.voice();
				QPlainTextEdit *box = shown.findChild<QPlainTextEdit *>();
				paint_count counted;

				its->set_test_io(
				        [](int16_t *pcm, size_t cap) {
					        const size_t n = cap < 960u ? cap : 960u;
					        memset(pcm, 0, n * sizeof *pcm);
					        return n;
				        },
				        [](const int16_t *, size_t) {});
				shown.resize(320, 480);
				shown.show();
				const bool begun = shown.open("bob") && shown.record_voice();
				/* SHOWN AND PAINTED, so only what comes after is counted. */
				pictures_settle(300);
				const QString was = box->placeholderText();
				box->viewport()->installEventFilter(&counted);
				for (int i = 0; i < 60; i++)
					its->tick();
				for (int i = 0; i < 5; i++)
					QCoreApplication::processEvents();
				CHECK(begun && box->placeholderText() != was && counted.paints > 0,
				      "how long it has recorded changed and was not drawn");
				box->viewport()->removeEventFilter(&counted);
				shown.discard_voice();
			}
			voice->stop();

			/* FASTER, MOVED WITHIN, AND THE NEXT ONE AFTER, sec 2321. Twelve seconds: 300 Hz for
			 * six and 600 after, so that what is heard says where it is from. */
			{
				fzn_voice_message made;
				unsigned long at = 0;
				made.set_test_io(
				        [&at](int16_t *pcm, size_t) {
					        for (size_t i = 0; i < 960u; i++, at++)
						        pcm[i] = (int16_t)(12000.0
						                           * sin(6.283185307 * (at < 288000u ? 300.0 : 600.0) * (double)at / 48000.0));
					        return (size_t)960;
				        },
				        nullptr);
				CHECK(made.record(), "twelve seconds were not begun");
				for (int i = 0; i < 600; i++)
					made.tick();
				voice_put = made.finish();
			}
			/* HEARD OR NOT YET, sec 2360. */
			{
				fzn_conversation_view u(node, nullptr);
				fzn_voice_message *its = u.voice();
				its->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
				const auto plays = [&](int row) { return u.play_voice(row) && pictures_until([&]() { return its->playing(); }); };
				const auto ticks = [&](int n) {
					for (int i = 0; i < n && its->playing(); i++)
						its->tick();
				};
				const auto fresh = [&]() {
					QString rows;
					for (const QString &line : u.lines())
						rows += line.endsWith(QLatin1String(" (not heard yet)")) ? QLatin1Char('n') : QLatin1Char('-');
					return rows;
				};
				QListWidget *list = u.findChild<QListWidget *>();

				uma_on = voice_fetched = 1;
				u.resize(900, 600);
				u.show();
				CHECK(u.open("uma") && u.refresh() && fresh() == "-n-nn",
				      "what was not heard yet is not said, or is of one's own or of one from before it was kept");
				CHECK(QAccessible::queryAccessibleInterface(list)->child(1)->text(QAccessible::Name).contains("not heard yet"),
				      "a screen reader is not told that it was not heard yet");
				for (const bool dark : { false, true }) {
					const QPalette was = u.palette();
					if (dark) {
						QPalette p;
						p.setColor(QPalette::Window, QColor(0x22, 0x24, 0x28));
						p.setColor(QPalette::Base, QColor(0x1a, 0x1c, 0x20));
						p.setColor(QPalette::Button, QColor(0x30, 0x33, 0x38));
						p.setColor(QPalette::AlternateBase, QColor(0x31, 0x36, 0x3b));
						for (const auto role : { QPalette::WindowText, QPalette::Text, QPalette::ButtonText })
							p.setColor(role, QColor(0xe8, 0xe8, 0xe8));
						u.setPalette(p);
					}
					for (const QSize &size : { QSize(320, 560), QSize(640, 360), QSize(900, 600) }) {
						u.set_touch(size.width() < 900);
						u.resize(size);
						pictures_settle(50);
						CHECK(u.width() == size.width(), "what was not heard made the window wider than a phone");
						if (!shots.isEmpty())
							(void)u.grab().save(QStringLiteral("%1/voice_heard-%2x%3%4.png")
							                            .arg(shots)
							                            .arg(size.width())
							                            .arg(size.height())
							                            .arg(dark ? "-dark" : ""));
					}
					u.setPalette(was);
				}
				u.set_touch(0);

				/* A START IS NOT HEARING IT; three seconds are, said once. */
				CHECK(plays(1), "the second did not play");
				ticks(125);
				CHECK(!uma_told && its->position_ms() > 2000 && fresh() == "-n-nn", "two seconds of it were taken for hearing it");
				ticks(75);
				CHECK(uma_told == 1 && uma_said == "set message " UMA_KEY " heard " ID2 && its->playing() && fresh() == "---nn",
				      "one listened to was not said to be, or is shown as not heard yet");
				ticks(50);
				CHECK(uma_told == 1, "it was said more than once");
				its->stop();
				/* NOT TAKEN: said again as it is played again, and not at each tick. */
				uma_on = 3;
				CHECK(plays(3), "the fourth did not play");
				ticks(250);
				CHECK(uma_told == 2 && fresh() == "---nn", "one not taken was asked at every tick, or is shown as heard");
				its->stop();
				uma_on = 1;
				/* SHORTER THAN THAT, all of it; and the next goes on, not heard yet. */
				{
					const QByteArray whole = voice_put;
					voice_put = sent;
					CHECK(plays(3), "the fourth did not play again");
					ticks(300);
					CHECK(uma_told == 3 && fresh() == "----n", "a short one played to its end is not heard");
					CHECK(pictures_until([&]() { return its->playing(); }) && u.line_actions(4).contains("Pause"),
					      "one not heard yet did not play after it");
					its->stop();
					voice_put = whole;
				}
				/* HEARD ON ANOTHER DEVICE, as the node then says: shown so, and not played on to, in a
				 * window that never played it. */
				uma_heard += " " ID5;
				CHECK(u.refresh() && fresh() == "-----", "one heard on another device is not shown so");
				fzn_conversation_view w(node, nullptr);
				w.voice()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
				w.show();
				CHECK(w.open("uma") && w.refresh() && w.play_voice(3) && pictures_until([&]() { return w.voice()->playing(); }),
				      "the fourth did not play in another window");
				w.voice()->seek(w.voice()->length_ms() - 200);
				for (int i = 0; i < 200 && w.voice()->playing(); i++)
					w.voice()->tick();
				pictures_settle(300);
				CHECK(!w.voice()->playing() && uma_told == 3, "one heard on another device was played on to, or one heard said again");
				/* A NODE OF BEFORE keeps none: nothing is said of any. */
				uma_on = 2;
				uma_heard.clear();
				fzn_conversation_view old(node, nullptr);
				CHECK(old.open("uma") && old.refresh() && old.lines().size() == 5 && !old.lines().join(' ').contains("not heard yet"),
				      "a node that keeps no such thing had them all said to be new");
				uma_on = voice_fetched = 0;
			}
			/* ON AN OLDER PAGE, which goes as the conversation is opened anew: it plays on. */
			{
				fzn_conversation_view y(node, nullptr);
				int row = -1;

				y.voice()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
				deb_voice = voice_fetched = 1;
				y.show();
				(void)y.open("deb");
				(void)y.show_older();
				(void)y.refresh();
				for (int i = 0; i < y.lines().size(); i++)
					if (y.line_actions(i).contains("Play"))
						row = i;
				CHECK(row >= 0 && y.play_voice(row) && pictures_until([&]() { return y.voice()->playing(); }), "one on an older page did not play");
				CHECK(y.open("deb") && y.voice()->playing() && !y.status().contains("is gone"),
				      "a conversation opened anew stopped what played on its older page, or said that it is gone");
				y.voice()->stop();
				deb_voice = voice_fetched = 0;
			}
			fzn_conversation_view v(node, nullptr), other(node, nullptr);
			long got = 0, rises = 0;
			int16_t last = 0;
			const auto ear = [&](const int16_t *pcm, size_t n) {
				for (size_t i = 0; i < n; i++) {
					rises += last < 0 && pcm[i] >= 0;
					last = pcm[i];
				}
				got += (long)n;
			};
			fzn_voice_message *its = v.voice();
			fzn_voice_strip *strip = v.voice_strip();
			fzn_voice_place *place = strip->place();
			its->set_test_io([](int16_t *, size_t) { return (size_t)0; }, ear);
			other.voice()->set_test_io([](int16_t *, size_t) { return (size_t)0; }, [](const int16_t *, size_t) {});
			/* A SECOND OF THE MESSAGE or what there is, and its pitch. */
			const auto hear = [&](int ticks) {
				got = rises = 0;
				for (int i = 0; i < ticks && its->playing(); i++)
					its->tick();
				return got ? (double)rises * 48000.0 / (double)got : 0.0;
			};
			const auto near_to = [](double is, double want, double by) { return fabs(is - want) <= by; };
			const auto plays = [&](int row) {
				return v.play_voice(row) && pictures_until([&]() { return its->playing(); });
			};
			const auto key = [](QWidget *on, int k) {
				QKeyEvent down(QEvent::KeyPress, k, Qt::NoModifier), up(QEvent::KeyRelease, k, Qt::NoModifier);
				QCoreApplication::sendEvent(on, &down);
				QCoreApplication::sendEvent(on, &up);
			};
			const auto mouse = [&](QEvent::Type type, double of) {
				const QPointF to(place->width() * of, place->height() / 2.0);
				QMouseEvent e(type, to, place->mapToGlobal(to), Qt::LeftButton,
				              type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
				QCoreApplication::sendEvent(place, &e);
			};
			QPushButton *hold = strip->buttons().value(0), *fast = strip->buttons().value(1);

			v.resize(360, 640);
			v.show();
			CHECK(v.open("vox") && v.refresh() && v.lines().size() == 6 && strip->isHidden(), "vox's messages are not shown");
			v.select_line(0);
			CHECK(v.offered() == "Play" && plays(0) && strip->isVisible() && v.offered().isEmpty()
			              && near_to(its->length_ms(), 12000, 60) && strip->said() == "0:00 of 0:12" && hold->text() == "Pause",
			      "a message that plays does not show where it is");
			CHECK(near_to(hear(50), 300, 12) && near_to(its->position_ms(), 1000, 150) && strip->said() == "0:01 of 0:12"
			              && near_to(place->sliderPosition(), its->position_ms(), 110),
			      "where it is did not follow");

			/* BY THE KEYS, five seconds at a time. */
			key(place, Qt::Key_Right);
			CHECK(near_to(its->position_ms(), 6000, 150) && strip->said() == "0:06 of 0:12" && near_to(hear(50), 600, 20),
			      "the right arrow did not go five seconds on");
			key(place, Qt::Key_Left);
			CHECK(near_to(its->position_ms(), 2000, 150) && near_to(hear(50), 300, 12), "the left arrow did not go five seconds back");
			QAccessibleInterface *read = QAccessible::queryAccessibleInterface(place);
			CHECK(read && read->role() == QAccessible::Slider && read->valueInterface()
			              && read->valueInterface()->currentValue().toInt() == its->position_ms() / 1000
			              && read->valueInterface()->maximumValue().toInt() == 12
			              && read->text(QAccessible::Value) == strip->said(),
			      "a screen reader is not told where it is in seconds");

			/* DRAGGED: shown as it goes, and heard from where it is let go. */
			mouse(QEvent::MouseButtonPress, 0.3);
			mouse(QEvent::MouseMove, 0.75);
			const QString said = strip->said();
			its->tick();
			CHECK(said == strip->said() && (said == "0:08 of 0:12" || said == "0:09 of 0:12") && its->position_ms() < 3500,
			      "dragged, it does not say where to, or went before it was let go");
			mouse(QEvent::MouseButtonRelease, 0.75);
			CHECK(near_to(its->position_ms(), 9000, 500) && near_to(hear(25), 600, 30), "let go, it is not heard from there");

			/* FASTER while it plays, its pitch kept, and nothing of it left out. */
			key(place, Qt::Key_Home);
			CHECK(fast->text() == "1x" && fast->accessibleName() == "Speed: 1 times", "the speed is not said");
			fast->click();
			CHECK(fast->text() == "1.5x" && its->speed() == 150 && near_to(hear(100), 300, 12)
			              && near_to(its->position_ms(), 3000, 150),
			      "at 1.5 it is not that much faster, or is higher");
			fast->click();
			CHECK(fast->text() == "2x" && near_to(hear(50), 300, 12) && near_to(its->position_ms(), 5000, 100), "at 2 it is not twice as fast");
			fast->click();
			CHECK(fast->text() == "1x" && its->speed() == 100, "after 2 it is not 1 again");
			fast->click();
			fast->click();

			/* HELD, and on from there: by its button, and by its line. */
			hold->click();
			const int held = its->position_ms();
			its->tick();
			CHECK(!its->playing() && its->paused() && strip->isVisible() && hold->text() == "Play" && its->position_ms() == held
			              && v.line_actions(0).contains("Play"),
			      "held, it went on, or its strip did not stay");
			its->seek(8000);
			CHECK(v.play_voice(0) && its->playing() && near_to(its->position_ms(), 8000, 2) && v.line_actions(0).contains("Pause")
			              && v.play_voice(0) && its->paused() && v.play_voice(0) && its->playing(),
			      "its line pressed did not hold it and go on with it");

			/* THE NEXT THAT CAME AFTER, at the speed chosen; not past one of this user's own. */
			const auto to_end = [&]() {
				its->seek(its->length_ms() - 200);
				(void)hear(200);
			};
			to_end();
			CHECK(pictures_until([&]() { return its->playing(); }) && v.line_actions(1).contains("Pause") && its->speed() == 200,
			      "the next did not play after the first");
			to_end();
			CHECK(pictures_until([&]() { return its->playing(); }) && v.line_actions(2).contains("Pause"), "the third did not play");
			to_end();
			pictures_settle(300);
			CHECK(!its->playing() && strip->isHidden(), "one written by oneself was played, or the strip stayed");
			CHECK(plays(0), "the first did not play again");
			to_end();
			pictures_settle(300);
			CHECK(!its->playing(), "one heard already was played after it");
			CHECK(plays(3), "one's own did not play");
			to_end();
			pictures_settle(300);
			CHECK(!its->playing(), "after one's own another was played");

			/* A DOUBLE CLICK plays one, and does not hold it. */
			{
				int asked = 0;
				QListWidget *rows = v.findChild<QListWidget *>();
				v.on_play([&asked](const QByteArray &, const QString &) { asked++; });
				Q_EMIT rows->itemClicked(rows->item(4));
				Q_EMIT rows->itemClicked(rows->item(4));
				CHECK(pictures_until([&]() { return its->playing(); }) && !asked, "a double click did not play it, or twice");
				Q_EMIT rows->itemClicked(rows->item(4));
				CHECK(its->playing() && !asked, "a double click held what it had begun");
				pictures_settle(QApplication::doubleClickInterval() + 50);
				Q_EMIT rows->itemClicked(rows->item(4));
				CHECK(its->paused() && !asked, "a press on the line that plays did not hold it");
				its->stop();
				v.on_play(nullptr);
			}

			/* A CALL RINGS, and another window plays: held, its place kept. */
			CHECK(plays(4), "the fifth did not play");
			(void)hear(25);
			fzn_hush();
			CHECK(its->paused() && strip->isVisible() && near_to(its->position_ms(), 1000, 150), "a call rang and it went on");
			hold->click();
			CHECK(its->playing() && other.open("vox") && other.refresh() && other.play_voice(0)
			              && pictures_until([&]() { return other.voice()->playing(); }) && its->paused(),
			      "two were played at once");
			hold->click();
			CHECK(its->playing() && other.voice()->paused() && !other.voice_strip()->isHidden(), "the one gone on with did not hold the other");
			other.voice()->stop();
			CHECK(other.voice_strip()->isHidden(), "stopped by its host, its strip stayed");
			CHECK(v.play_voice(2), "the third was not asked for");
			fzn_hush();
			pictures_settle(300);
			CHECK(!its->playing(), "what was read while a call began to ring was played over it");

			/* ITS SPEAKER GONE. */
			its->stop();
			CHECK(plays(0), "the first did not play");
			its->speaker_gone();
			CHECK(its->paused() && v.status().contains("is gone") && (hold->click(), its->playing()), "its speaker gone, it was not held");

			/* LET GO OF by Escape, and the keys are the lines' again. */
			v.activateWindow();
			place->setFocus();
			QCoreApplication::processEvents();
			key(place, Qt::Key_Escape);
			CHECK(!its->playing() && !its->paused() && strip->isHidden() && v.findChild<QListWidget *>() == v.focusWidget(),
			      "Escape did not stop it, or left the keys nowhere");

			/* RECORDING and leaving end it. */
			CHECK(plays(0) && v.record_voice() && !its->playing() && !its->paused() && strip->isHidden(), "it played on while one is recorded");
			v.discard_voice();
			CHECK(plays(0) && v.open("bob") && !its->playing() && strip->isHidden(), "it played on in another conversation");
			CHECK(v.open("vox") && v.refresh(), "vox's are not shown again");

			/* TAKEN BACK while it plays, and its file let go of here. */
			CHECK(plays(1) && v.refresh() && its->playing(), "a refresh stopped it");
			vox_gone = 2;
			CHECK(v.refresh() && !its->playing() && strip->isHidden() && v.status().contains("is gone from this conversation"),
			      "one taken back was played on");
			vox_gone = 0;
			CHECK(v.refresh(), "vox's are not shown");
			v.select_line(2);
			CHECK(v.offered() == "Play", "the third is not offered to play");
			vox_let_go = 1;
			CHECK(v.play_voice(2) && pictures_until([&]() { return v.offered() == "Get the file"; }) && !its->playing(),
			      "one whose file was let go of here was said to be no voice message");
			vox_let_go = 0;

			/* A FINGER'S TARGETS, and nothing wider than a phone. */
			CHECK(v.open("bob") && v.open("vox") && v.refresh() && plays(0), "the first did not play");
			v.set_touch(1);
			for (const QSize &size : { QSize(320, 560), QSize(360, 640), QSize(640, 360), QSize(800, 600) }) {
				its->seek(4000);
				v.resize(size);
				pictures_settle(50);
				bool fits = place->height() >= 48 && place->width() >= 120 && v.width() == size.width();
				for (QPushButton *b : strip->buttons())
					fits = fits && b->height() >= 48 && b->width() >= b->sizeHint().width()
					       && strip->rect().contains(QRect(b->mapTo(strip, QPoint()), b->size()));
				/* SIDEWAYS A PHONE HAS NO HEIGHT for two rows. */
				fits = fits && (size.width() < 640 || strip->height() < 72);
				CHECK(fits, "a button of the strip is small, cut or beside the window");
				if (!shots.isEmpty())
					(void)v.grab().save(QStringLiteral("%1/voice_strip-%2x%3.png").arg(shots).arg(size.width()).arg(size.height()));
			}
			its->stop();
		} else {
			fprintf(stderr, "conversation_view_test: voice messages SKIPPED -- this build has no Opus\n");
		}
	}

	/* A PHOTOGRAPH SENT, sec 1773: smaller, upright and without where it was
	 * taken; whole where that is chosen, and still without; a video as it was but
	 * for the place; and any other file itself, not a copy. */
	{
		QTemporaryDir dir;
		fzn_conversation_view f(node, nullptr);
		auto file = [&dir](const char *name, const QByteArray &bytes) {
			QFile out(dir.filePath(name));
			(void)(out.open(QIODevice::WriteOnly) && out.write(bytes) == bytes.size());
			return out.fileName();
		};
		/* photo.jpg's own EXIF, its place and its turn, in a larger one. */
		const QByteArray small = fixture("photo.jpg");
		const int at = (int)small.indexOf("\xff\xe1"), n = ((uint8_t)small.at(at + 2) << 8 | (uint8_t)small.at(at + 3)) + 2;
		QImage scene(4000, 3000, QImage::Format_RGB32);
		QByteArray large;
		QBuffer buf(&large);
		for (int y = 0; y < scene.height(); y++)
			for (int x = 0; x < scene.width(); x++)
				scene.setPixel(x, y, qRgb((x * 7 + y * 3) & 255, (x ^ y) & 255, (y * 5) & 255));
		buf.open(QIODevice::WriteOnly);
		CHECK(scene.save(&buf, "JPG", 90), "no photograph");
		large.insert(2, small.mid(at, n));
		CHECK(says_where(large) && large.size() > 3000000, "the photograph to send says nowhere");

		sends_to_look_at = 1;
		CHECK(f.open("bob") && settled(f, f.send_file(file("beach.jpg", large))), "a photograph was not sent");
		const QImage got = QImage::fromData(sent_bytes);
		CHECK(qMax(got.width(), got.height()) == 2560 && sent_bytes.size() < large.size() && !sent_bytes.contains("Exif")
		              && !says_where(sent_bytes) && strstr(last_add, " beach.jpg")
		              && f.status().endsWith("made smaller, without where it was taken."),
		      "a photograph went whole, or says where it was taken");
		QImageReader turned(dir.filePath("beach.jpg"));
		turned.setAutoTransform(true);
		CHECK((got.width() > got.height()) == !(turned.transformation() & QImageIOHandler::TransformationRotate90),
		      "a photograph was not sent the way up it was taken");
		CHECK(!QFile::exists(sent_from), "the copy made to send is still there");
		pictures_whole = 1;
		CHECK(settled(f, f.send_file(dir.filePath("beach.jpg"))) && sent_bytes.size() == large.size()
		              && sent_bytes != large && QImage::fromData(sent_bytes).size().width() >= 3000
		              && f.status().endsWith(", without where it was taken.") && !f.status().contains("smaller"),
		      "a photograph to go whole did not, or says where");
		pictures_whole = 0;
		const QByteArray video = fixture("video.mov");
		CHECK(settled(f, f.send_file(file("clip.mov", video))) && sent_bytes.size() == video.size() && sent_bytes != video
		              && says_where(video) && !sent_bytes.contains("+018") && strstr(last_add, " clip.mov"),
		      "a video says where it was taken, or went otherwise changed");
		const QString plain = file("list.txt", "Exif is a word, and so is GPS: +59.3293+018.0686/");
		fzn_notice_line *notice = nullptr;
		for (QFrame *frame : f.findChildren<QFrame *>())
			if (auto *line = dynamic_cast<fzn_notice_line *>(frame))
				notice = line;
		if (notice)
			notice->set_brief_ms(100);
		CHECK(settled(f, f.send_file(plain)) && sent_from == plain && f.status() == "Sent list.txt, 4.0 KB.",
		      "a file that is no picture was not sent itself");
		/* AND THAT GOES BY ITSELF (fuzzypickles' Android walk, item 8). */
		CHECK(notice && pictures_until([&f]() { return f.status().isEmpty(); }),
		      "what a file sent came to stood over the line until dismissed");
		if (notice)
			notice->set_brief_ms(FZN_NOTICE_LINE_BRIEF_MS);
		/* A DAMAGED ONE IS SAID BEFORE IT GOES, and goes where the person says
		 * so (sec 1999, fuzzypickles' media walk, item 10). */
		sent_from.clear();
		const QString cut = file("cut.jpg", large.left(large.size() / 2));
		CHECK(!f.send_file(cut) && sent_from.isEmpty() && f.status() == "cut.jpg is damaged: part of the picture is missing."
		              && f.offered() == "Send it anyway",
		      "a damaged picture was sent without a word to its sender");
		CHECK(settled(f, f.take_offer()) && !sent_from.isEmpty() && strstr(last_add, " cut.jpg"),
		      "a damaged picture the sender said to send was not sent");
		sent_from.clear();
		CHECK(!f.send_file(cut) && sent_from.isEmpty() && f.offered() == "Send it anyway",
		      "a damaged picture sent once went again without a word");
		/* A PHOTO THE HOST'S CAMERA TOOK (fuzzypickles' Android walk, item
		 * 7): asked of the host, and sent as a file is; none taken, nothing. */
		{
			const QString snap = file("snap.txt", "taken a moment ago");
			bool give = false;
			CHECK(!f.take_photo(), "a photo was asked of a host that takes none");
			f.on_take_photo([&give, snap](std::function<void(const QString &)> taken) { taken(give ? snap : QString()); });
			last_add[0] = '\0';
			const bool none = settled(f, f.take_photo()) && !last_add[0];
			give = true;
			CHECK(none && settled(f, f.take_photo()) && strstr(last_add, " snap.txt"),
			      "a photo the host took was not sent, or one not taken was");
			/* NOT SENT (sec 2036): offered again, the host's file left. */
			refuse_send = 1;
			CHECK(settled(f, f.take_photo()) && f.status().startsWith("snap.txt could not be sent: ")
			              && f.offered() == "Send again" && f.offered_second().isEmpty(),
			      "a photo not sent was not offered again");
			refuse_send = 0;
			last_add[0] = '\0';
			CHECK(settled(f, f.take_offer()) && strstr(last_add, " snap.txt") && QFile::exists(snap),
			      "a photo offered again was not sent, or the host's file was taken");
			/* TAKEN WHILE ANOTHER FILE IS BEING SENT (sec 2071, fuzzypickles
			 * 20261225T1436Z): it waits, said, and goes after -- it was told
			 * to wait and then was in no list. */
			sent_names.clear();
			/* AND ASKED BY THE HOST, sec 2089: what waits, in order, and told
			 * each time it changes -- once as the photo waits, once as it goes. */
			QStringList told;
			f.on_waiting_changed([&f, &told]() {
				QStringList now;
				for (const QPair<QString, QString> &w : f.waiting())
					now << w.first + " " + w.second.section(QLatin1Char('/'), -1);
				told << now.join(",");
			});
			const bool none_before = f.waiting().isEmpty();
			const bool sending = f.send_file(file("first.txt", "sent before the photo")) && f.working();
			const bool waits = f.take_photo() && f.status() == "snap.txt will be sent after the file being sent.";
			const QList<QPair<QString, QString>> waiting = f.waiting();
			CHECK(none_before && waiting.size() == 1 && waiting.value(0).first == "bob"
			              && waiting.value(0).second == snap && told == QStringList({ "bob snap.txt" }),
			      "a photo waiting to be sent was not given to the host, or its change not told");
			CHECK(sending && waits
			              && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); })
			              && sent_names == "first.txt snap.txt " && strstr(last_add, " snap.txt"),
			      "a photo taken while a file was being sent was not sent after it");
			CHECK(f.waiting().isEmpty() && told == QStringList({ "bob snap.txt", "" }),
			      "a photo sent after the file was still said to wait, or its going not told");
			f.on_waiting_changed(nullptr);
			f.on_take_photo(nullptr);
		}
		/* A PHONE'S NAME PAST 64 BYTES (fuzzypickles' walk): sent under its
		 * stem shortened and its extension kept, said so, not refused. */
		CHECK(settled(f, f.send_file(file("PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_SEQUENCE_ok.txt",
		                                  "words")))
		              && strstr(last_add, " PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_.txt")
		              && f.status().startsWith("Sent PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_.txt,"),
		      "a name past 64 bytes was refused, or not shortened to its stem and extension");
		CHECK(fzn_attachment_name(QString::fromUtf8("Kv\xc3\xa4ll vid sj\xc3\xb6n med familjen och hunden p\xc3\xa5 "
		                                            "bryggan i solnedg\xc3\xa5ngen 2026.jpg"))
		                      == QString::fromUtf8("Kv\xc3\xa4ll vid sj\xc3\xb6n med familjen och hunden p\xc3\xa5 "
		                                           "bryggan i solne.jpg")
		              && fzn_attachment_name(QStringLiteral("short.jpg")) == QStringLiteral("short.jpg"),
		      "a name was cut inside a character or past 64 bytes, or one that fit was changed");
		/* A SENDER'S OWN FILE NAMED TO HIDE ITS ENDING (sec 2071): sent under
		 * its name without what draws nothing or turns the writing, said as
		 * sent; an emoji's joiner kept, Hebrew as it is. */
		CHECK(settled(f, f.send_file(file("10 report\xe2\x80\xae" "fdp.txt", "words")))
		              && strstr(last_add, " 10%20reportfdp.txt") && f.status().startsWith("Sent 10 reportfdp.txt,"),
		      "a file named with U+202E was refused, or sent with it");
		CHECK(fzn_attachment_name(QString::fromUtf8("a\xe2\x81\xa7" "b\xe2\x80\x8b" "c.pdf")) == "abc.pdf"
		              && fzn_attachment_name(QString::fromUtf8("\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa9.jpg"))
		                         == QString::fromUtf8("\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa9.jpg")
		              && fzn_attachment_name(QString::fromUtf8("x\xe2\x80\x8d.jpg")) == "x.jpg"
		              && fzn_attachment_name(QString::fromUtf8("\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.pdf"))
		                         == QString::fromUtf8("\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.pdf"),
		      "what hides was not left out of a name sent, or an emoji's joiner or Hebrew was");
		CHECK(QFile(dir.filePath("beach.jpg")).size() == large.size() && fixture("video.mov") == video,
		      "what was sent was changed where it lies");
		sends_to_look_at = 0;
	}

	/* DROPPED AND PASTED, sec 1774: files offered, and sent one after another
	 * when the person says so; a picture copied elsewhere; words left to the line. */
	{
		QTemporaryDir dir;
		fzn_conversation_view f(node, nullptr);
		QMimeData two, words, picture, page;
		QList<QUrl> urls;
		QPlainTextEdit *line = nullptr;

		for (const char *name : { "one.txt", "two.txt" }) {
			QFile out(dir.filePath(name));
			(void)(out.open(QIODevice::WriteOnly) && out.write("a file of some length") > 0);
			urls << QUrl::fromLocalFile(out.fileName());
		}
		two.setUrls(urls);
		words.setText("see you at eight");
		QImage copied(30, 20, QImage::Format_RGB32);
		copied.fill(Qt::red);
		picture.setImageData(copied);
		page.setImageData(copied);
		page.setText("a table's cells");
		sends_to_look_at = 1;
		sent_names.clear();
		CHECK(!f.offer_dropped(&two), "a file dropped with no conversation open was taken");
		CHECK(f.open("bob") && f.offer_dropped(&two) && f.staged().size() == 2 && sent_names.isEmpty()
		              && f.staged_said() == "2 file(s) are ready to send. What you write goes with the first.",
		      "files dropped were not staged, or went without being asked");
		CHECK(f.send() && f.staged().isEmpty() && f.staged_said().isEmpty() && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); })
		              && sent_names == "one.txt two.txt " && strstr(last_add, " two.txt"),
		      "the files dropped were not sent one after another");
		/* ONE OF SEVERAL REFUSED (sec 2036): said once the last has gone,
		 * not written over by the next one's "Sent", and sent again. */
		{
			QFile bad(dir.filePath("bad.txt"));
			(void)(bad.open(QIODevice::WriteOnly) && bad.write("refused") > 0);
			bad.close();
			put_refused = "/bad.txt";
			sent_names.clear();
			CHECK(f.send_files_to("bob", { dir.filePath("one.txt"), bad.fileName(), dir.filePath("two.txt") })
			              && pictures_until([&f]() { return sent_names.count(' ') == 3 && !f.working(); })
			              && f.status().startsWith("2 of 3 sent; bad.txt could not be sent: ")
			              && f.offered() == "Send again" && f.offered_second().isEmpty(),
			      "a file of several not sent was not said once all had gone, or not offered again");
			put_refused.clear();
			sent_names.clear();
			CHECK(f.take_offer() && pictures_until([&f]() { return !sent_names.isEmpty() && !f.working(); })
			              && sent_names == "bad.txt " && f.status().startsWith("Sent bad.txt,"),
			      "Send again did not send the one that was not sent, and it alone");
			sent_names.clear();
			CHECK(f.send_files_to("bob", { dir.filePath("one.txt"), dir.filePath("two.txt") })
			              && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); })
			              && f.status() == "Sent all 2 files.",
			      "several all sent were not said as all sent");
			/* ONE OF THEM DAMAGED, sec 2420: passed by, told of once the others have gone, and sent
			 * where the person says so -- those after it waited for that word, and never went. */
			{
				const QString cut = dir.filePath("cut.jpg");
				QImage noise(200, 200, QImage::Format_RGB32);
				QBuffer whole;

				for (int y = 0; y < noise.height(); y++)
					for (int x = 0; x < noise.width(); x++)
						noise.setPixel(x, y, (uint)(x * 7919 + y * 104729));
				(void)whole.open(QIODevice::WriteOnly);
				CHECK(noise.save(&whole, "JPG"), "fixture: a picture to cut");
				QFile half(cut);
				(void)(half.open(QIODevice::WriteOnly) && half.write(whole.data().left(whole.data().size() / 2)) > 0);
				half.close();
				sent_names.clear();
				CHECK(f.send_files_to("bob", { dir.filePath("one.txt"), cut, dir.filePath("two.txt") })
				              && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); })
				              && sent_names == "one.txt two.txt "
				              && f.status() == "2 of 3 sent; cut.jpg could not be sent: it is damaged, part of the picture is missing."
				              && f.offered() == "Send anyway",
				      qPrintable("the files after a damaged picture were not sent: " + sent_names + "; " + f.status()));
				sent_names.clear();
				CHECK(f.take_offer() && pictures_until([&f]() { return !sent_names.isEmpty() && !f.working(); }) && sent_names == "cut.jpg ",
				      "a damaged picture of several, the person having said to send it, was not sent");
				sent_names.clear();
				CHECK(!f.send_file(cut) && sent_names.isEmpty() && f.offered() == "Send it anyway",
				      "a damaged picture told of among several went later without a word");
				/* AND TWO THAT WAIT for a file being sent: the first's refusal is not said over by the second. */
				QStringList snaps = { cut, dir.filePath("two.txt") };
				f.on_take_photo([&snaps](std::function<void(const QString &)> taken) { taken(snaps.takeFirst()); });
				sent_names.clear();
				CHECK(f.send_file(dir.filePath("one.txt")) && f.take_photo() && f.take_photo() && f.waiting().size() == 2
				              && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working() && f.waiting().isEmpty(); })
				              && f.status() == "1 of 2 sent; cut.jpg could not be sent: it is damaged, part of the picture is missing.",
				      qPrintable("a picture that waited and did not go was said over by the next: " + f.status()));
			}
		}
		CHECK(!f.offer_dropped(&words) && !f.offer_dropped(&page), "words, or a table copied with its picture, were taken for a file");
		sent_names.clear();
		QApplication::clipboard()->setMimeData([&copied]() {
			auto *m = new QMimeData;
			m->setImageData(copied);
			return m;
		}());
		for (QPlainTextEdit *e : f.findChildren<QPlainTextEdit *>())
			line = e->accessibleName() == "A line to send" ? e : line;
		QKeyEvent paste(QEvent::KeyPress, Qt::Key_V, Qt::ControlModifier);
		QApplication::sendEvent(line, &paste);
		CHECK(f.staged_said().startsWith("picture-") && f.staged_said().endsWith(" is ready to send. What you write goes with it.")
		              && f.send()
		              && pictures_until([&f]() { return !sent_names.isEmpty() && !f.working(); })
		              && QImage::fromData(sent_bytes).size() == copied.size(),
		      "a picture pasted was not sent");
		/* A PICTURE PASTED AND NOT SENT (sec 2036): kept and offered again,
		 * gone once sent, and gone when let go. */
		CHECK(f.kept_files().isEmpty(), "a picture pasted and sent was kept");
		for (int round = 0; round < 2; round++) {
			refuse_send = 1;
			sent_names.clear();
			QKeyEvent pasted(QEvent::KeyPress, Qt::Key_V, Qt::ControlModifier);
			QApplication::sendEvent(line, &pasted);
			const bool offered = f.send()
			                     && pictures_until([&f]() { return !sent_names.isEmpty() && !f.working(); })
			                     && f.status().startsWith("picture-") && f.status().contains(" could not be sent: ")
			                     && f.offered() == "Send again" && f.offered_second() == "Let it go";
			const QStringList kept = f.kept_files();
			CHECK(offered && kept.size() == 1 && QFile::exists(kept.value(0)),
			      "a picture pasted and not sent was not kept and offered again");
			refuse_send = 0;
			if (round == 0) {
				sent_names.clear();
				CHECK(f.take_offer() && pictures_until([&f]() { return !sent_names.isEmpty() && !f.working(); })
				              && f.status().startsWith("Sent picture-") && f.kept_files().isEmpty()
				              && !QFile::exists(kept.value(0)),
				      "a picture pasted, sent again, was not sent, or was kept after");
			} else
				CHECK(f.take_second_offer() && f.kept_files().isEmpty() && !QFile::exists(kept.value(0)),
				      "a picture pasted and let go was kept");
		}
		QApplication::clipboard()->setText("words");
		QKeyEvent again(QEvent::KeyPress, Qt::Key_V, Qt::ControlModifier);
		QApplication::sendEvent(line, &again);
		CHECK(f.text() == "words", "words pasted did not go into the line");
		/* SEVERAL BY THE BUTTON (fuzzypickles' media walk, item 8): the
		 * picker's every file sent, one after another, as dropped ones go. */
		sent_names.clear();
		f.on_pick_files([&dir]() { return QStringList({ dir.filePath("one.txt"), dir.filePath("two.txt") }); });
		CHECK(f.send_file(QString()) && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); })
		              && sent_names == "one.txt two.txt ",
		      "two files picked by the button were not both sent");
		f.on_pick_files(nullptr);
		sends_to_look_at = 0;

		/* PLAYED BY THE HOST, what is here: pia's beach is no video. */
		QString played;
		picture_arrived = 0;
		CHECK(f.open("vic") && !f.play_line(0) && f.line_actions(0).filter("Play").isEmpty(), "a video was played by nobody");
		f.on_play([&played](const QByteArray &root, const QString &name) { played = QString::fromLatin1(root.toHex().left(2)) + name; });
		CHECK(f.line_actions(0).contains("Play") && f.line_act(0, "Play") && played == "aaholiday.MP4",
		      "a video here was not played by the host");
		/* CHOSEN, IT OFFERS PLAY, AND A TAP PLAYS IT (sec 2015): what the
		 * host plays -- a voice message on a build with no Opus, a phone's
		 * -- offered Save alone, Play only under a long press. */
		{
			QListWidget *list = f.findChild<QListWidget *>();

			played.clear();
			f.select_line(1);
			f.select_line(0);
			const bool offered = f.offered() == "Play" && f.take_offer() && played == "aaholiday.MP4";
			played.clear();
			if (list && list->item(0))
				Q_EMIT list->itemClicked(list->item(0));
			CHECK(offered && played == "aaholiday.MP4" && f.line_actions(0).contains("Save the file"),
			      "what the host plays was not offered to play, or a tap did not play it, or Save went");
		}
		played.clear();
		CHECK(!f.play_line(1) && f.line_actions(1).filter("Play").isEmpty() && played.isEmpty(),
		      "a video not here was played");
	}

	/* WORDS WITH A FILE, sec 2290: one line, shown with the file and sent with it. */
	{
		fzn_conversation_view f(node, nullptr);
		QTemporaryDir dir;
		QStringList copied;
		const QString us = dir.filePath("us.txt"), two = dir.filePath("two.txt");

		for (const QString &name : { us, two }) {
			QFile out(name);
			(void)(out.open(QIODevice::WriteOnly) && out.write("a file of some length") > 0);
		}
		f.set_now(1700005950u);
		f.resize(360, 640);
		f.show();
		picture_arrived = 0;
		sends_to_look_at = 1;
		CHECK(f.open("bea") && f.lines().size() == 3, "fixture: bea's files");
		CHECK(f.lines().value(0).startsWith("23:46 bea: a file: lake.png, ")
		              && f.lines().value(0).endsWith("\n    us at^[ the lake\n    see https://example.org/a"),
		      "the words a file came with are not under it, or an escape in them was let through");
		CHECK(f.lines().value(1).contains("You: a file: plan.pdf, 2.4 MB\n    the day after") && !f.lines().value(1).contains("other.jpg")
		              && f.lines().value(1).contains("edited"),
		      "the words of a file changed are not its words now, or took the file with them");
		CHECK(f.lines().value(2).contains("a photo: us at^[ the lake") && f.lines().value(2).contains("a file: map.pdf, 2.4 MB\n    here"),
		      "a file with words sent in answer does not say what it answers, or is its reference");
		f.select_line(2);
		pictures_fetched.clear();
		CHECK(f.fetch() && pictures_fetched == "c", "a file sent in answer cannot be had");
		{
			/* ON MOBILE DATA, sec 2400: asked for as the window's and no person's, said to
			 * wait once, and a person's Now for all of them or for the one chosen. */
			fzn_conversation_view w(node, nullptr);

			on_mobile_data = 1;
			w.set_now(1700005950u);
			w.resize(320, 560);
			w.show();
			CHECK(w.open("mia") && w.lines().size() == 2 && metered_asked == "itself,"
			              && w.status() == "Large pictures wait for Wi-Fi." && w.offered() == "Get them now",
			      "a large picture on mobile data was asked for as by a person, or not said to wait");
			metered_asked.clear();
			CHECK(w.take_offer() && metered_asked == "now", "a person's Now was not said to the node");
			metered_asked.clear();
			w.select_line(1);
			w.select_line(0);
			fzn_test_shot(&w, "conversation_waits");
			fzn_test_shots([]() {
				auto *one = new fzn_conversation_view(node, nullptr);
				one->set_now(1700005950u);
				(void)one->open("mia");
				return one;
			}, "conversation_mobile");
			metered_asked.clear();
			CHECK(w.status() == "mine.jpg, 2.9 MB, waits for Wi-Fi." && w.offered() == "Get it now" && w.take_offer()
			              && metered_asked == "asked,",
			      "a picture that waits was not said to, or not asked for by the person who chose it");
			/* A NAME THAT RUNS THE OTHER WAY is set apart from the words around it, sec 2370. */
			mine_name = "\xd7\xa1\xd7\xa8\xd7\x98";
			{
				fzn_conversation_view o(node, nullptr);

				o.set_now(1700005950u);
				CHECK(o.open("mia") && (o.select_line(1), o.select_line(0), true)
				              && o.status() == QChar(0x2068) + QString::fromUtf8(mine_name) + QChar(0x2069) + ", 2.9 MB, waits for Wi-Fi.",
				      "a picture's name in Hebrew was not set apart where it waits");
			}
			mine_name = "mine.jpg";
			on_mobile_data = 0;
			metered_asked.clear();
			pictures_fetched.clear();
		}
		CHECK(pictures_until([&f]() { return f.pictured(0); }), "a picture that came with words was not drawn");
		/* ITS WORDS ARE WORDS: copied without the reference, a link in them opened. */
		CHECK(f.line_words(0) == "us at\x1b the lake\nsee https://example.org/a" && f.line_actions(0).contains("Copy")
		              && f.line_link(0) == "https://example.org/a",
		      "the words of a picture cannot be copied, or their link opened");
		{
			QListWidget *list = f.findChild<QListWidget *>();
			const int at = list->item(0)->data(Qt::UserRole + 49).toInt(), row_at = list->item(0)->data(Qt::UserRole + 48).toInt();

			CHECK(list->item(0)->data(Qt::UserRole + 3).toString().mid(at).startsWith("us at")
			              && list->item(0)->text().mid(row_at).startsWith("us at"),
			      "where a file's words begin is not known to what draws their emphasis");
		}
		fzn_test_shot(&f, "caption_shown");
		if (const QString shots = qEnvironmentVariable("FZN_SHOT_DIR"); !shots.isEmpty()) {
			f.findChild<QListWidget *>()->scrollToTop();
			QCoreApplication::processEvents();
			(void)f.grab().save(shots + "/caption_picture-360.png");
		}
		f.reply_to(QByteArray::fromHex(ID1));
		CHECK(f.reply_bar().startsWith("Replying to bea: a photo: us at^[ the lake"), "the bar over an answer gives a picture's name and not its words");
		f.reply_to(QByteArray());

		/* SENT ON WITH THEM. */
		last_add[0] = '\0';
		CHECK(f.forward(0, "bob") && strstr(last_add, "attach " PIC_A " lake.png words us%20at%1b%20the%20lake%0asee%20"),
		      "a picture was sent on without its words");

		/* STAGED, and sent with what is written as one line, in answer where one is. */
		CHECK(!f.stage_files({}) && f.stage_files({ us }) && f.staged_said() == "us.txt, 21 bytes, is ready to send. What you write goes with it."
		              && !f.working(),
		      "a file chosen was not staged, or went by itself");
		f.set_text("  us, at last ");
		fzn_test_shot(&f, "caption_staged");
		last_add[0] = '\0';
		CHECK(settled(f, f.send()) && strstr(last_add, "attach " FILE_ROOT " us.txt words us%2c%20at%20last") && f.text().isEmpty()
		              && f.staged_said().isEmpty(),
		      "a file and the words written with it did not go as one line");
		f.reply_to(QByteArray::fromHex(ID1));
		(void)f.stage_files({ us });
		f.set_text("this one");
		CHECK(settled(f, f.send()) && strstr(last_add, " reply " ID1) && strstr(last_add, " words this%20one") && f.replying().isEmpty(),
		      "a file with words sent in answer does not answer");
		/* SEVERAL: the words once, with the first. */
		sent_names.clear();
		(void)f.stage_files({ us, two });
		f.set_text("both of them");
		CHECK(f.send() && pictures_until([&f]() { return sent_names.count(' ') == 2 && !f.working(); }) && sent_names == "us.txt two.txt "
		              && strstr(last_add, " two.txt") && !strstr(last_add, "words"),
		      "words were sent under each of several files");

		/* TOO LONG FOR A LINE WITH A FILE: said by how much, and nothing sent or lost. */
		(void)f.stage_files({ us });
		f.set_text(QString(250, 'x'));
		last_add[0] = '\0';
		CHECK(!f.send() && !last_add[0] && f.status().startsWith("That is too long to go with a file, by 6 letter(s).") && f.text().size() == 250
		              && f.staged().size() == 1,
		      "words too long for a file's line were sent, or cut, or lost");
		/* NOT SENT: both back where they were. */
		f.set_text("once more");
		refuse_send = 1;
		CHECK(settled(f, f.send()) && f.text() == "once more" && f.staged() == QStringList({ us })
		              && f.status().startsWith("us.txt could not be sent: "),
		      "a file refused took the words written with it");
		refuse_send = 0;
		/* AND WHERE THE PERSON HAS GONE ON, offered again with them; chosen anew, without. */
		refuse_send = 1;
		CHECK(f.send(), "fixture: sent again");
		f.set_text("something else");
		CHECK(pictures_until([&f]() { return !f.working(); }) && f.text() == "something else" && f.offered() == "Send again",
		      "a file refused was put into what was being written since");
		refuse_send = 0;
		last_add[0] = '\0';
		CHECK(settled(f, f.take_offer()) && strstr(last_add, "us.txt words once%20more"), "sent again, a file went without its words");
		f.set_text("once more");
		(void)f.stage_files({ us });
		refuse_send = 1;
		CHECK(f.send(), "fixture: sent and refused");
		f.set_text("something else");
		CHECK(pictures_until([&f]() { return !f.working(); }), "fixture: refused");
		refuse_send = 0;
		last_add[0] = '\0';
		CHECK(settled(f, f.send_file(us)) && strstr(last_add, " us.txt") && !strstr(last_add, "words"),
		      "a file chosen anew went with the words of a time before");
		(void)f.stage_files({ us });
		/* KEPT FOR WHOM IT WAS CHOSEN FOR, and put away by Remove. */
		CHECK(f.open("bob") && f.staged().isEmpty() && f.staged_said().isEmpty() && f.open("bea") && f.staged().size() == 1,
		      "a file chosen for one conversation followed to another, or was lost");
		f.unstage();
		f.set_text("");
		CHECK(f.staged().isEmpty() && f.staged_said().isEmpty() && QFile::exists(us), "Remove kept the file, or deleted the person's own");

		/* A LINE'S WORDS CHANGED, and the file left: nothing says it goes with what is staged. */
		(void)f.stage_files({ us });
		CHECK(f.edit_line(QByteArray::fromHex(ID2)) && f.text() == "the day after" && f.staged_said().isEmpty()
		              && f.reply_bar() == "Changing your line: a file, plan.pdf: the day after",
		      "a file's words were not put in the box to change, by themselves");
		f.set_text("tomorrow");
		last_add[0] = '\0';
		CHECK(f.send() && strstr(last_add, "fzn:edit/" ID2 "%20tomorrow") && !f.staged_said().isEmpty(), "a file's words were not changed");
		CHECK(f.edit_line(QByteArray::fromHex(ID2)), "fixture: changed again");
		f.set_text(QString(245, 'x'));
		CHECK(!f.send() && f.status() == "That is too long to go with a file, by 1 letter(s).", "a change too long was sent, or not said");
		f.set_text("");
		CHECK(f.send() && strstr(last_add, "fzn:edit/" ID2 "%20fzn:file/") && !strstr(last_add, "%0a"), "a file's words cannot be taken away");
		/* WHAT ANOTHER PROGRAM SHARES MEANWHILE, sec 2320, is a line of its own. */
		f.set_text("before");
		CHECK(f.edit_line(QByteArray::fromHex(ID2)), "fixture: changed a third time");
		f.set_text("half a change");
		CHECK(f.share_in("bea", {}, "and this") && f.text() == "before\nand this" && f.status() == "The line you were changing is left as it was.",
		      "words shared were put into a line being changed");
		f.set_text("");
		f.unstage();

		/* BY THE BUTTON AND THE CAMERA, staged too. */
		f.on_pick_files([us]() { return QStringList({ us }); });
		f.on_take_photo([two](std::function<void(const QString &)> taken) { taken(two); });
		static QString choose;
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions())
				if (a->text() == choose)
					return a;
			return nullptr;
		});
		for (QPushButton *b : f.findChildren<QPushButton *>())
			if (b->text() == "Attach") {
				choose = "Choose a file";
				b->click();
				choose = "Take a photo";
				b->click();
			}
		fzn_menu_set_exec(nullptr);
		CHECK(f.staged() == QStringList({ us, two }) && !f.working(), "a file chosen by the button, or a photo taken, was not staged for words");
		sends_to_look_at = 0;
	}

	/* A PICTURE CHANGED BEFORE IT IS SENT, sec 2302: shown small in the row, opened from there, and
	 * what goes is the new one alone. */
	{
		QTemporaryDir dir;
		QStringList made;
		const QString card = dir.filePath("card.png"), beach = dir.filePath("beach.jpg"), words = dir.filePath("list.txt");
		const QByteArray small = fixture("photo.jpg");
		const int at = (int)small.indexOf("\xff\xe1"), n = ((uint8_t)small.at(at + 2) << 8 | (uint8_t)small.at(at + 3)) + 2;
		QImage scene(1200, 900, QImage::Format_RGB32);
		QByteArray jpeg;
		{
			QPainter p(&scene);
			QLinearGradient sky(0, 0, 0, 900);

			sky.setColorAt(0, QColor(120, 170, 230));
			sky.setColorAt(1, QColor(240, 220, 170));
			p.fillRect(scene.rect(), sky);
			p.setBrush(QColor(230, 180, 150));
			p.drawEllipse(QPoint(400, 380), 110, 140);
			p.setBrush(QColor(60, 90, 140));
			p.drawRect(280, 520, 240, 380);
			p.fillRect(760, 560, 330, 190, QColor(40, 110, 90));
			p.setPen(Qt::white);
			p.setFont(QFont(p.font().family(), 22));
			p.drawText(780, 680, "4539 1488 0343");
			QBuffer buf(&jpeg);
			buf.open(QIODevice::WriteOnly);
			CHECK(scene.save(card) && scene.save(&buf, "JPG", 95), "fixture: two pictures");
			QFile out(beach), text(words);
			jpeg.insert(2, small.mid(at, n));
			CHECK(out.open(QIODevice::WriteOnly) && out.write(jpeg) == jpeg.size() && text.open(QIODevice::WriteOnly) && text.write("no picture at all") > 0,
			      "fixture: two files");
		}
		{
			fzn_conversation_view f(node, nullptr);
			fzn_picture_edit *page = f.picture_page();
			fzn_staged_bar *row = f.staged_row();
			QListWidget *const lines = f.findChild<QListWidget *>();
			const auto press = [page](int which) { page->buttons()[which]->click(); };
			const auto cut = [page](const QRect &to) {
				/* THE FRAME BY ITS TWO CORNERS, as a hand takes them. */
				fzn_picture_canvas *c = page->canvas();
				for (const bool first : { true, false }) {
					const QRectF was = c->on_screen(c->held()), is = c->on_screen(to);
					const QPointF from = first ? was.topLeft() : was.bottomRight(), there = first ? is.topLeft() : is.bottomRight();
					QMouseEvent down(QEvent::MouseButtonPress, from, c->mapToGlobal(from), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier),
					        move(QEvent::MouseMove, there, c->mapToGlobal(there), Qt::NoButton, Qt::LeftButton, Qt::NoModifier),
					        up(QEvent::MouseButtonRelease, there, c->mapToGlobal(there), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
					QApplication::sendEvent(c, &down);
					QApplication::sendEvent(c, &move);
					QApplication::sendEvent(c, &up);
				}
				return c->steps().frame;
			};
			const auto went = [&f](bool begun) { return settled(f, begun); };
			const auto shots = [&f](const char *name) {
				const QString to = qEnvironmentVariable("FZN_SHOT_DIR");

				for (const QSize &size : { QSize(320, 560), QSize(360, 640), QSize(640, 360), QSize(800, 600) }) {
					if (to.isEmpty())
						return;
					f.resize(size);
					QCoreApplication::processEvents();
					(void)f.grab().save(QStringLiteral("%1/%2-%3.png").arg(to, QLatin1String(name)).arg(size.width()));
				}
				f.resize(360, 640);
				QCoreApplication::processEvents();
			};

			f.resize(360, 640);
			f.show();
			sends_to_look_at = 1;
			CHECK(f.open("bob") && f.stage_files({ words, card, beach }), "fixture: three files staged");
			CHECK(pictures_until([&]() { return row->edit_button(beach); }) && row->edit_button(card) && !row->edit_button(words) && row->picture(words).isNull()
			              && !row->picture(card).isNull() && row->edit_button(beach)->accessibleName() == "Edit the picture beach.jpg",
			      "the pictures staged are not shown, or a list of words is");
			CHECK(row->picture(card).width() > row->picture(card).height() && row->edit_button(card)->mapTo(row, QPoint()).x() < row->edit_button(beach)->mapTo(row, QPoint()).x(),
			      "a small picture is not the picture, or stands in another's place");
			shots("picture_staged");

			/* NOTHING GOES WHILE ONE IS OPEN, by Return as by Send. */
			row->edit_button(card)->click();
			CHECK(page->opened() && lines->isHidden() && f.staged_said().isEmpty(), "a picture pressed was not opened in the lines' place");
			sent_names.clear();
			f.set_text("my card");
			CHECK(!f.send() && sent_names.isEmpty() && f.status() == "The picture is still being edited. Press Done or Cancel first." && f.staged().size() == 3
			              && f.text() == "my card",
			      "the picture was sent as it was, while it was being changed");
			CHECK(pictures_until([&]() { return page->ready(); }), "a picture was not opened");
			QCoreApplication::processEvents();
			const QRect left = cut(QRect(700, 500, 440, 300));
			CHECK(QRect(690, 490, 460, 320).contains(left) && left.contains(760, 560) && left.contains(1080, 740), "the frame is not where it was dragged");
			shots("picture_crop");
			press(1);
			press(2);
			{
				fzn_test_touch finger;
				f.set_touch(true);
				QCoreApplication::processEvents();
				CHECK(page->buttons()[5]->height() >= FZN_NOTICE_LINE_TOUCH_PX && page->canvas()->height() >= 120, "a finger has no room on the page");
				f.resize(320, 560);
				QCoreApplication::processEvents();
				CHECK(page->buttons()[6]->geometry().bottom() < page->height(), "on a small phone Cancel is under the box");
				f.resize(360, 640);
				shots("picture_touch");
				f.set_touch(-1);
			}
			const QRect black = page->canvas()->held();
			shots("picture_cover");
			press(5);
			CHECK(!f.send() && sent_names.isEmpty() && pictures_until([&]() { return !page->opened(); }) && !lines->isHidden() && f.status().isEmpty(),
			      "the changed picture was not made, or it is still said to be");
			const QString changed = f.staged().value(1);
			made << changed;
			CHECK(f.staged().size() == 3 && changed != card && changed.endsWith("/card.png") && f.kept_files() == QStringList({ changed }) && f.text() == "my card"
			              && f.staged_said().startsWith("3 file(s)"),
			      "the changed picture is not in the place of the one it was");
			CHECK(pictures_until([&]() { return row->edit_button(changed); }) && !row->edit_button(card), "the row shows the picture as it was");

			/* THE ONE SENT. */
			f.unstage();
			CHECK(!QFile::exists(changed) && f.kept_files().isEmpty() && QImage(card) == scene, "a changed picture taken back is still on the disk, or the person's own is changed");
			(void)f.stage_files({ card });
			CHECK(f.edit_staged(card) && pictures_until([&]() { return page->ready(); }), "a picture was not opened a second time");
			QCoreApplication::processEvents();
			CHECK(cut(QRect(700, 500, 440, 300)) == left, "fixture: cut as before");
			press(1);
			press(2);
			press(5);
			CHECK(pictures_until([&]() { return !page->opened(); }), "no second picture was made");
			made << f.staged().value(0);
			sent_names.clear();
			f.set_text("my card");
			CHECK(went(f.send()) && sent_names == "card.png " && strstr(last_add, " card.png words my%20card"), "the changed picture did not go under its name");
			{
				const QImage got = QImage::fromData(sent_bytes).convertToFormat(QImage::Format_RGB32);
				QImage want = scene.copy(left);
				QPainter p(&want);

				p.fillRect(black.translated(-left.topLeft()), Qt::black);
				p.end();
				CHECK(got == want, "what was sent is not what was left of the picture");
			}
			CHECK(f.kept_files().isEmpty() && !QFile::exists(made.last()), "the changed picture was kept after it was sent");

			/* A PHOTOGRAPH OF A CAMERA, which says where, and has a small one of itself. */
			(void)f.stage_files({ beach });
			CHECK(f.edit_staged(beach) && pictures_until([&]() { return page->ready(); }), "a photograph was not opened");
			press(3);
			press(5);
			CHECK(pictures_until([&]() { return !page->opened(); }) && says_where(jpeg), "a photograph was not turned");
			made << f.staged().value(0);
			CHECK(went(f.send()) && !sent_bytes.contains("Exif") && !says_where(sent_bytes) && sent_bytes.startsWith("\xff\xd8\xff")
			              && !QImage::fromData(sent_bytes).isNull(),
			      "a photograph changed was sent with what the camera wrote");

			/* OPENED AGAIN, and everything taken back: the picture as it was. */
			(void)f.stage_files({ card });
			(void)f.edit_staged(card);
			(void)pictures_until([&]() { return page->ready(); });
			press(3);
			press(5);
			(void)pictures_until([&]() { return !page->opened(); });
			const QString turned = f.staged().value(0);
			CHECK(turned != card && f.edit_staged(turned) && pictures_until([&]() { return page->ready(); }) && page->canvas()->steps().turns == 1,
			      "a changed picture was opened as though nothing had been done to it");
			press(3);
			press(5);
			(void)pictures_until([&]() { return !page->opened(); });
			CHECK(!QFile::exists(turned) && f.staged().value(0) != card && f.kept_files().size() == 1, "a picture made before is still on the disk");
			(void)f.edit_staged(f.staged().value(0));
			(void)pictures_until([&]() { return page->ready(); });
			press(4);
			press(4);
			press(5);
			CHECK(!page->opened() && f.staged() == QStringList({ card }) && f.kept_files().isEmpty(), "with every step taken back, the picture is not the one chosen");

			/* CANCEL: the original goes. */
			(void)f.edit_staged(card);
			(void)pictures_until([&]() { return page->ready(); });
			press(3);
			press(6);
			QFile own(card);
			CHECK(!page->opened() && went(f.send()) && own.open(QIODevice::ReadOnly) && sent_bytes == own.readAll(), "Cancel did not leave the picture as it was");

			/* ANOTHER CONVERSATION OPENED MEANWHILE: what was done is let go of, and said. */
			(void)f.stage_files({ card });
			(void)f.edit_staged(card);
			(void)pictures_until([&]() { return page->ready(); });
			press(3);
			CHECK(f.open("bea") && !page->opened() && f.status() == "The changes to card.png were not kept." && !lines->isHidden(),
			      "changes to a picture were lost, and nobody told");
			CHECK(f.open("bob") && f.staged() == QStringList({ card }), "the picture was not left as it was");
			f.unstage();

			/* ONE PASTED, which this view made: it and the one made of it go together. */
			QMimeData pasted;
			pasted.setImageData(scene);
			CHECK(f.offer_dropped(&pasted) && f.staged().size() == 1, "fixture: a picture pasted");
			const QString first = f.staged().value(0);
			(void)f.edit_staged(first);
			(void)pictures_until([&]() { return page->ready(); });
			press(3);
			press(5);
			(void)pictures_until([&]() { return !page->opened(); });
			made << first << f.staged().value(0);
			CHECK(f.kept_files().size() == 2 && went(f.send()) && f.kept_files().isEmpty() && !QFile::exists(first) && !QFile::exists(made.last()),
			      "a picture pasted is still on the disk, uncut, after what was made of it was sent");

			/* AND WITH THE VIEW, not sent. */
			(void)f.stage_files({ card });
			(void)f.edit_staged(card);
			(void)pictures_until([&]() { return page->ready(); });
			press(3);
			press(5);
			(void)pictures_until([&]() { return !page->opened(); });
			made << f.staged().value(0);
			CHECK(QFile::exists(made.last()), "fixture: one not sent");
			sends_to_look_at = 0;
		}
		for (const QString &path : made)
			CHECK(!QFile::exists(path) && !QFileInfo::exists(QFileInfo(path).path()), "a changed picture is on the disk after its view");
	}

	/* ONE OF SEVERAL TAKEN OUT, what another program shares, and what is kept of both, sec 2320. */
	{
		QTemporaryDir dir;
		QStringList over;
		const QString beach = dir.filePath("beach.png"), lake = dir.filePath("lake.png"), plan = dir.filePath("the plan for the whole of next summer.txt");
		const auto drop = [&over](const QString &path) {
			over << path.section(QLatin1Char('/'), -1);
			QFile::remove(path);
		};
		const auto files_of = [](const char *name) { return draft_rows.value(kept_at(name).replace("chat/", "files/")); };
		{
			QImage img(400, 300, QImage::Format_RGB32);
			QFile text(plan);
			img.fill(QColor(200, 150, 90));
			CHECK(img.save(beach), "fixture: a picture");
			img.fill(QColor(90, 140, 200));
			CHECK(img.save(lake) && text.open(QIODevice::WriteOnly) && text.write("at ten") == 6, "fixture: two files more");
		}
		people = EVERYBODY;
		draft_rows.clear();
		sends_to_look_at = 1;
		{
			fzn_conversation_view f(node, nullptr);
			fzn_staged_bar *row = f.staged_row();
			QStringList &heard = fzn_test_heard();
			const auto shots = [&f](const char *name) {
				const QString to = qEnvironmentVariable("FZN_SHOT_DIR");

				for (const QSize &size : { QSize(320, 560), QSize(360, 640), QSize(640, 360), QSize(800, 600) }) {
					if (to.isEmpty())
						return;
					/* TWICE: the row goes beside its words once it is that wide. */
					for (int i = 0; i < 4; i++) {
						f.resize(size);
						QCoreApplication::processEvents();
					}
					(void)f.grab().save(QStringLiteral("%1/%2-%3.png").arg(to, QLatin1String(name)).arg(size.width()));
				}
				f.resize(360, 640);
				QCoreApplication::processEvents();
			};

			f.resize(360, 640);
			f.show();
			f.activateWindow();
			QCoreApplication::processEvents();
			CHECK(f.open("bob") && f.stage_files({ beach }) && pictures_until([&]() { return row->edit_button(beach); }) && !row->take_button(beach),
			      "one file alone has two things that remove it");
			CHECK(f.stage_files({ plan, lake }) && pictures_until([&]() { return row->edit_button(lake); }) && row->take_button(beach) && row->take_button(plan)
			              && row->take_button(plan)->accessibleName() == "Take out the plan for the whole of next summer.txt" && row->button()->text() == "Remove all",
			      "of several files one cannot be taken out");
			QCoreApplication::processEvents();
			CHECK(row->take_button(beach)->isVisible() && row->take_button(beach)->mapTo(row, QPoint()).x() < row->take_button(plan)->mapTo(row, QPoint()).x()
			              && row->take_button(plan)->mapTo(row, QPoint()).x() < row->take_button(lake)->mapTo(row, QPoint()).x(),
			      "the files stand in another order than they go");
			shots("staged_several");
			/* BY THE KEYBOARD, along the row and out of it. */
			row->edit_button(beach)->setFocus();
			CHECK(row->edit_button(beach)->nextInFocusChain() == row->take_button(beach) && row->take_button(beach)->nextInFocusChain() == row->take_button(plan)
			              && row->take_button(plan)->nextInFocusChain() == row->edit_button(lake),
			      "Tab does not go along the row");
			heard.clear();
			fzn_test_press(row->edit_button(beach), Qt::Key_Delete);
			CHECK(f.staged() == QStringList({ plan, lake }) && QApplication::focusWidget() == row->take_button(plan) && QFile::exists(beach)
			              && heard.contains("beach.png is taken out. 2 file(s) are ready to send. What you write goes with the first."),
			      "Delete took another out, or said nothing, or left the keyboard nowhere");
			/* BY A PRESS; the last one's is Remove's own. */
			row->take_button(lake)->click();
			CHECK(f.staged() == QStringList({ plan }) && !row->take_button(plan) && QApplication::focusWidget() == row->button()
			              && f.staged_said().startsWith("the plan for the whole of next summer.txt, 6 bytes, is ready"),
			      "one taken out by its button went, or took the rest");
			QCoreApplication::processEvents();
			row->button()->click();
			CHECK(f.staged().isEmpty() && !f.unstage(plan) && !draft_rows.contains(kept_at("bob").replace("chat/", "files/")) + files_of("bob").isEmpty(),
			      "files removed are kept to be sent");
			/* WITH A FINGER, the line being written keeps the keyboard. */
			{
				fzn_test_touch finger;
				f.set_touch(true);
				(void)f.stage_files({ beach, plan, lake });
				CHECK(pictures_until([&]() { return row->edit_button(lake) && row->edit_button(beach); }), "fixture: staged for a finger");
				shots("staged_touch");
				for (int i = 0; i < 5; i++)
					QCoreApplication::processEvents();
				CHECK(row->edit_button(beach)->height() >= row->edit_button(beach)->sizeHint().height()
				              && row->edit_button(beach)->visibleRegion().boundingRect().height() == row->edit_button(beach)->height(),
				      "the pictures in the row are cut off for a finger");
				/* HELD SIDEWAYS, all of it on the screen still. */
				const QSize upright = f.size();
				f.resize(640, 360);
				for (int i = 0; i < 5; i++)
					QCoreApplication::processEvents();
				f.resize(640, 360);
				CHECK(f.height() == 360, "files staged push Send off a phone held sideways");
				f.resize(upright);
				for (int i = 0; i < 5; i++)
					QCoreApplication::processEvents();
				CHECK(row->take_button(beach)->width() >= FZN_NOTICE_LINE_TOUCH_PX && row->take_button(beach)->height() >= FZN_NOTICE_LINE_TOUCH_PX
				              && row->take_button(beach)->focusPolicy() == Qt::TabFocus,
				      "a finger has no room to take one out, or shuts the keyboard by it");
				f.set_touch(-1);
			}
			f.unstage();

			/* SHARED IN: after what is typed there, nothing sent, and its copies told of. */
			f.set_text("for bob");
			(void)f.open("dan");
			f.set_text("here it is");
			(void)f.open("bob");
			sent_names.clear();
			last_add[0] = '\0';
			CHECK(!f.share_in("dan", {}, " ") && !f.share_in("dan", { dir.filePath("gone.png") }, QString()), "nothing at all was shared in");
			CHECK(f.share_in("dan", { beach, lake }, "https://example.org/walk", drop) && f.current_conversation() == "dan" && f.staged() == QStringList({ beach, lake })
			              && f.text() == "here it is\nhttps://example.org/walk" && !f.working() && !last_add[0] && sent_names.isEmpty(),
			      "what another program shared was sent unseen, or is not in its conversation");
			CHECK(pictures_until([&]() { return row->edit_button(beach) && row->edit_button(lake); }), "a picture shared in cannot be changed");
			/* ALL OF EACH, and not its upper half. */
			for (int i = 0; i < 5; i++)
				QCoreApplication::processEvents();
			CHECK(row->edit_button(beach)->visibleRegion().boundingRect().height() == row->edit_button(beach)->sizeHint().height(), "the pictures in the row are cut off");
			shots("shared_in");
			CHECK(f.unstage(lake) && over == QStringList({ "lake.png" }) && !QFile::exists(lake), "a copy taken out was not told of");
			CHECK(f.send() && pictures_until([&]() { return !f.working(); }) && sent_names == "beach.png " && strstr(last_add, " beach.png words here%20it%20is")
			              && over == QStringList({ "lake.png", "beach.png" }) && f.open("bob") && f.text() == "for bob" && f.staged().isEmpty(),
			      "what was shared did not go as one line with the words, or its copy is still wanted");
			f.set_text("");
		}

		/* THE WINDOW CLOSED with files ready to go, and opened again. */
		{
			QImage img(400, 300, QImage::Format_RGB32);
			img.fill(Qt::darkGreen);
			CHECK(img.save(beach) && img.save(lake), "fixture: the pictures again");
			over.clear();
			fzn_conversation_view f(node, nullptr);
			QMimeData pasted;
			pasted.setImageData(img);
			CHECK(f.open("bob") && f.stage_files({ plan }) && f.offer_dropped(&pasted) && f.staged().size() == 2, "fixture: one file, and one pasted");
			f.set_text("see this");
			CHECK(f.share_in("dan", { lake }, QString(), drop), "fixture: shared in to dan");
		}
		CHECK(over == QStringList({ "lake.png" }) && !QFile::exists(lake), "a copy made for a share is on the disk after the view");
		{
			fzn_conversation_view f(node, nullptr);
			CHECK(f.open("bob") && f.staged() == QStringList({ plan }) && f.text() == "see this" && f.status().startsWith("picture-")
			              && f.status().endsWith(".png was ready to be sent and is no longer here. Choose it again to send it."),
			      "files ready to go were lost with the window, or nobody told of the one that was");
			CHECK(f.share_in("dan", {}, "look") && f.staged().isEmpty() && f.status() == "lake.png was ready to be sent and is no longer here. Choose it again to send it.",
			      "a copy that went with its window is still offered");
			CHECK(f.open("bob") && f.staged() == QStringList({ plan }) && !f.status().contains("no longer"), "it was said twice");
			(void)f.open("dan");
			f.set_text("");
		}
		/* A NODE THAT DID NOT SAY what was kept is not written over. */
		{
			fzn_conversation_view f(node, nullptr);
			draft_silent = 1;
			(void)f.open("bob");
			/* THE READS alone unanswered: what is written would be taken. */
			draft_silent = 0;
			draft_silent_gets = 2;
			/* ONE CHOSEN MEANWHILE is here, and goes beside what was kept once that is said. */
			const QString reef = QFileInfo(beach).dir().filePath("reef.png");
			CHECK(QFile::copy(beach, reef) && f.staged().isEmpty() && f.stage_files({ reef }) && f.staged() == QStringList({ reef }),
			      "fixture: silent");
			CHECK(!draft_silent_gets, "fixture: and asked of both times");
			CHECK(f.stage_files({ beach }) && f.staged() == QStringList({ plan, reef, beach }) && files_of("bob").contains("summer.txt") && files_of("bob").contains("beach.png"),
			      "files kept were written over by one chosen before the node answered");
			/* NOR ONE THAT REFUSES ITS LIST, or gives one that does not read, taken to have none: what is ready
			 * stays so, and is asked of again. */
			draft_refused = 1;
			CHECK(f.refresh() && f.staged() == QStringList({ plan, reef, beach }) && !f.staged_said().isEmpty(), "a list refused emptied the row");
			draft_refused = 0;
			draft_damaged = 1;
			CHECK(f.refresh() && f.staged() == QStringList({ plan, reef, beach }), "a list that does not read emptied the row");
			draft_damaged = 0;
			sent_names.clear();
			CHECK(f.send() && pictures_until([&]() { return sent_names.count(' ') >= 3 && !f.working(); }) && files_of("bob").isEmpty(), "files sent are still kept to be sent");
		}
		/* TWO WINDOWS: what one sends the other does not, and neither loses what the other has. */
		{
			fzn_conversation_view a(node, nullptr), b(node, nullptr);
			QImage img(40, 30, QImage::Format_RGB32);
			QMimeData pasted;

			img.fill(Qt::darkGreen);
			pasted.setImageData(img);
			CHECK(a.open("bob") && a.stage_files({ plan }) && b.open("bob") && b.staged() == QStringList({ plan }), "fixture: one file in two windows");
			sent_names.clear();
			CHECK(a.send() && pictures_until([&]() { return !a.working(); }) && sent_names.count("summer.txt") == 1, "fixture: sent from the first");
			b.set_text("and this");
			last_add[0] = '\0';
			CHECK(!b.send() && b.staged().isEmpty() && b.staged_said().isEmpty() && b.text() == "and this" && sent_names.count("summer.txt") == 1 && !last_add[0]
			              && b.status() == "the plan for the whole of next summer.txt was sent or taken out in another window. Nothing was sent now.",
			      "a file sent from one window was sent again from another");
			b.set_text("");
			CHECK(a.stage_files({ plan }) && b.stage_files({ beach }) && b.staged() == QStringList({ plan, beach }) && a.staged() == QStringList({ plan })
			              && files_of("bob").contains("summer.txt") && files_of("bob").contains("beach.png"),
			      "one window's file took the other's out of what is kept");
			/* WHAT IS SEEN GOES, and what came since stays. */
			sent_names.clear();
			CHECK(a.send() && a.staged() == QStringList({ beach }) && pictures_until([&]() { return !a.working(); }) && sent_names.count("summer.txt") == 1
			              && !files_of("bob").contains("summer.txt"),
			      "a file another window chose went unseen, or is lost");
			CHECK(b.stage_files({ plan }) && b.staged() == QStringList({ beach, plan }), "a file sent from another window cannot be chosen again");
			CHECK(a.refresh() && a.staged() == QStringList({ beach, plan }) && a.unstage(plan) && b.refresh() && b.staged() == QStringList({ beach }),
			      "a file another window let go of stands in the row still");
			b.unstage();
			CHECK(files_of("bob").isEmpty(), "what one window removed is kept");
			/* A PICTURE PASTED is its window's while that lives. */
			CHECK(a.open("dan") && a.offer_dropped(&pasted) && a.staged().size() == 1 && b.open("dan") && b.staged().isEmpty() && b.status().isEmpty(),
			      "a picture pasted in one window is offered in another");
			CHECK(b.stage_files({ plan }) && files_of("dan").contains("picture-") && a.refresh() && a.staged().size() == 2, "or was taken out by it");
			a.unstage();
			CHECK(b.refresh() && b.staged().isEmpty() && files_of("dan").isEmpty(), "what was removed in one window is in the other");
			b.set_text("");
		}
		/* A LIST NOT EMPTIED after a send is emptied later, and nothing goes twice. */
		for (const bool closed : { false, true }) {
			{
				fzn_conversation_view f(node, nullptr);
				QTimer *const again = f.findChild<QTimer *>("staged_again");

				CHECK(again && f.open("bob") && f.stage_files({ plan }), "fixture: one file");
				draft_silent_sets = 1;
				sent_names.clear();
				CHECK(f.send() && pictures_until([&]() { return !f.working(); }) && sent_names.count("summer.txt") == 1 && files_of("bob").contains("summer.txt")
				              && f.staged().isEmpty() && again->isActive(),
				      "fixture: sent, and the list not emptied");
				draft_silent_sets = 0;
				if (!closed) {
					again->start(1);
					CHECK(pictures_until([&]() { return files_of("bob").isEmpty(); }), "a list not emptied is not tried again");
				}
			}
			fzn_conversation_view f(node, nullptr);
			CHECK(f.open("bob") && f.staged().isEmpty(), "a file sent is offered again after the window was closed");
		}
		/* ONE COPY SHARED INTO TWO CONVERSATIONS is given back after the second. */
		{
			fzn_conversation_view f(node, nullptr);
			over.clear();
			CHECK(f.share_in("bob", { beach }, QString(), drop) && f.share_in("dan", { beach }, QString(), drop), "fixture: one copy in two");
			CHECK(f.send() && pictures_until([&]() { return !f.working(); }) && over.isEmpty() && QFile::exists(beach), "a copy was given back while another conversation has it");
			CHECK(f.open("bob") && f.staged() == QStringList({ beach }) && f.send() && pictures_until([&]() { return !f.working(); })
			              && over == QStringList({ "beach.png" }) && !QFile::exists(beach),
			      "a copy shared into two was not sent to both, or not given back once");
		}
		sends_to_look_at = 0;
		people.clear();
		draft_rows.clear();
	}

	/* SEVERAL LINES AND LONG ONES, sec 1775. */
	{
		fzn_conversation_view f(node, nullptr);
		QPlainTextEdit *line = nullptr;
		QString long_one;

		f.resize(320, 480);
		f.show();
		CHECK(f.open("bob"), "bob's conversation did not open");
		for (QPlainTextEdit *e : f.findChildren<QPlainTextEdit *>())
			line = e->accessibleName() == "A line to send" ? e : line;
		QCoreApplication::processEvents();
		const int one = line->height();
		QKeyEvent shifted(QEvent::KeyPress, Qt::Key_Return, Qt::ShiftModifier), enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
		f.set_text("Storgatan 5");
		sent_lines.clear();
		QApplication::sendEvent(line, &shifted);
		line->insertPlainText("111 22 Stockholm");
		QCoreApplication::processEvents();
		CHECK(f.text() == "Storgatan 5\n111 22 Stockholm" && sent_lines.isEmpty() && line->height() >= one,
		      "Shift and Return did not make a new line");
		f.set_text("1\n2\n3\n4\n5\n6\n7\n8");
		QCoreApplication::processEvents();
		CHECK(line->height() > one && line->height() < 8 * line->fontMetrics().lineSpacing(), "the box did not grow, or grew without end");
		fzn_test_shot(&f, "conversation_lines");
		f.set_text("Storgatan 5\n111 22 Stockholm");
		QApplication::sendEvent(line, &enter);
		CHECK(sent_lines == QStringList({ "Storgatan 5%0a111 22 Stockholm" }) && f.text().isEmpty(),
		      "Return did not send the two lines as one message");

		for (int i = 0; i < 40; i++)
			long_one += QStringLiteral("Sentence number %1 of a letter, with \u00e5\u00e4\u00f6 in it. ").arg(i);
		sent_lines.clear();
		f.set_text(long_one);
		CHECK(f.send() && sent_lines.size() >= 4 && sent_lines.size() <= 6 && f.text().isEmpty(), "a letter was not sent in several lines");
		bool whole = true;
		for (const QString &s : sent_lines)
			whole = whole && s.toUtf8().size() <= 512 && s.startsWith("Sentence") && s.endsWith('.');
		CHECK(whole && sent_lines.join(' ') == long_one.trimmed(), "a letter was cut inside a sentence, or lost something");

		/* WHAT DID NOT GO is what is left to send. */
		sent_lines.clear();
		lines_before_refused = 2;
		f.set_text(long_one);
		CHECK(!f.send() && sent_lines.size() == 2 && f.text().startsWith("Sentence") && f.text().size() < long_one.size()
		              && QString(sent_lines.join(' ') + ' ' + QString(f.text()).replace('\n', ' ')) == long_one.trimmed(),
		      "a letter refused half way is sent again whole, or lost");
		lines_before_refused = -1;
		f.set_text(QString(40 * 512, 'x'));
		CHECK(!fzn_line_pieces(QByteArray(1025, 'x')).isEmpty() && fzn_line_pieces(QByteArray(1025, 'x')).size() == 3
		              && fzn_line_pieces(QString(300, QChar(0x00e5)).toUtf8()).first().size() == 512
		              && fzn_line_pieces(QString(300, QChar(0x20ac)).toUtf8()).first().size() == 510
		              && fzn_line_pieces("  \n ").isEmpty(),
		      "words with no pause in them are cut inside a letter, or not at all");

		/* SHOWN AS WRITTEN, and no line of it as another's. */
		CHECK(f.open("uma") && f.lines().value(0).contains("Storgatan 5\n    111 22") && !f.lines().value(0).contains("^J")
		              && !f.lines().join("\n").contains("\n2023"),
		      "a message of two lines is not shown as two, or the second reads as another message");
	}

	/* TYPING, sec 1785: told as the box is written in, not again at the next
	 * key, stopped when it is emptied or another conversation opened, and
	 * nothing after a line sent; asked once in the time when this user's own
	 * is off; bob typing shown under the lines, and gone when he is not. */
	{
		fzn_conversation_view f(node, nullptr);
		QPlainTextEdit *line = nullptr;
		const QString to_bob = "add typing " BOB, stopped = "add typing " BOB " stopped";

		typing_contacts = 1;
		f.resize(320, 480);
		f.show();
		CHECK(f.open("bob"), "bob's conversation did not open");
		for (QPlainTextEdit *e : f.findChildren<QPlainTextEdit *>())
			line = e->accessibleName() == "A line to send" ? e : line;
		typing_said.clear();
		line->insertPlainText("h");
		line->insertPlainText("i");
		CHECK(typing_said == QStringList({ to_bob }) && f.typing_told(),
		      "typing was not told once as the words began, or told at every key");
		line->clear();
		CHECK(typing_said == QStringList({ to_bob, stopped }) && !f.typing_told(),
		      "the box emptied did not tell bob it stopped");
		line->insertPlainText("ok");
		typing_said.clear();
		CHECK(f.send() && typing_said.isEmpty() && !f.typing_told(), "a line sent was followed by a stop of its own");
		line->insertPlainText("x");
		CHECK(f.open("uma") && typing_said == QStringList({ to_bob, stopped }),
		      "opening another conversation did not tell bob it stopped");
		CHECK(f.open("bob"), "bob's conversation did not open again");
		f.set_text(QString());
		typing_said.clear();
		typing_off = 1;
		line->insertPlainText("a");
		line->insertPlainText("b");
		CHECK(typing_said == QStringList({ to_bob }) && !f.typing_told(),
		      "with this user's typing off, the node was asked at every key, or it was taken as told");
		typing_off = 0;
		bob_typing = 1;
		f.typing_event("x");
		CHECK(f.typing_shown() == "bob is typing...", "bob typing was not shown");
		CHECK(f.open("uma") && f.typing_shown().isEmpty() && !f.look_typing() && f.typing_shown().isEmpty(),
		      "bob typing was shown in uma's conversation");
		CHECK(f.open("bob") && f.typing_shown() == "bob is typing...",
		      "bob typing was not shown as his conversation opened");
		bob_typing = 0;
		f.typing_event("x");
		CHECK(f.typing_shown().isEmpty(), "bob was shown typing once he was not");
		/* IN A GROUP, sec 1796: told by the group's id, and its members typing
		 * shown by their names. */
		const QString to_family = "add typing @" GROUP_ID, family_stopped = "add typing @" GROUP_ID " stopped";
		CHECK(f.open("@family"), "family's conversation did not open");
		f.set_text(QString());
		typing_said.clear();
		line->insertPlainText("h");
		line->insertPlainText("i");
		CHECK(typing_said == QStringList({ to_family }) && f.typing_told(),
		      "the group was not told once as the words began");
		line->clear();
		CHECK(typing_said == QStringList({ to_family, family_stopped }), "the group was not told it stopped");
		group_bob_typing = 1;
		f.typing_event("x");
		CHECK(f.typing_shown() == "bob is typing...", "bob typing in the group was not shown by his name");
		CHECK(f.open("bob") && f.typing_shown().isEmpty(), "bob typing in the group was shown in his own conversation");
		group_bob_typing = 0;
		/* A READING TOLD, sec 2046: `event message ID` of the group shown reads its
		 * lines again, so "dinner?" reads as read; another group's event does not,
		 * the newest line's mark standing as it was -- over the text listing too,
		 * which says no reader's count (sec 2055). */
		const auto dinner = [&f]() { return f.lines().filter("You: dinner?").value(0); };
		CHECK(f.open("@family") && dinner().endsWith("dinner? (delivered)") && !f.watch_now(),
		      "family's conversation did not open with this user's line delivered, or its watch read it again for nothing");
		family_read = 1;
		f.message_event(QStringLiteral("e0e0000000000000000000000000000000000000000000000000000000000008"));
		const bool other_left = dinner().endsWith("dinner? (delivered)");
		f.message_event(QStringLiteral(GROUP_ID));
		CHECK(other_left && dinner().endsWith("dinner? (read)"),
		      "a reading told in the group shown was not read again at its event, or another group's event read it");
		family_read = 0;
		/* RENAMED BY AN ADMIN, sec 2142: the group's event, and the view goes on
		 * with its lines, what is typed and its title, under the new name; the
		 * host is told once. */
		{
			QStringList names, titles;

			f.on_renamed([&names](const QString &from, const QString &to) { names << from + " > " + to; });
			f.set_text("half a thought");
			family_renamed = 1;
			f.message_event(QStringLiteral(GROUP_ID));
			(void)f.refresh();
			for (QLabel *l : f.findChildren<QLabel *>())
				if (l->text().startsWith("With "))
					titles << l->text();
			CHECK(names == QStringList({ "@family > @Sunday walk" }) && f.current_conversation() == "@Sunday walk"
			              && titles == QStringList({ "With Sunday walk (group)" }) && f.lines().size() == 4
			              && f.text() == "half a thought",
			      "the open group renamed was lost to the view, or what was typed was");
			f.set_text(QString());
			family_renamed = 0;
			CHECK(f.open("bob") && f.open("@family"), "fixture: the family under its first name again");
		}
		/* WORDS FOUND IN WHAT IS OPEN, sec 2143: asked of this host alone and of
		 * this conversation alone, listed newest first in the lines' place; one
		 * chosen brings the lines back at it, and Older and Newer go on. */
		{
			fzn_find_lines *find = f.finding();
			QListWidget *lines = nullptr;
			QPushButton *open_it = nullptr, *older = nullptr, *newer = nullptr;

			for (QListWidget *l : f.findChildren<QListWidget *>())
				if (l->accessibleName() == "The conversation's lines")
					lines = l;
			for (QPushButton *b : f.findChildren<QPushButton *>()) {
				if (b->accessibleName() == "Find in this conversation")
					open_it = b;
				if (b->accessibleName() == "The one found before this")
					older = b;
				if (b->accessibleName() == "The one found after this")
					newer = b;
			}
			CHECK(f.open("bob") && find && lines && open_it && older && newer && find->isHidden(),
			      "the open conversation offered no way to find in it");
			if (find && lines && open_it && older && newer) {
				open_it->click();
				CHECK(!find->isHidden() && !find->listed() && !lines->isHidden(), "Find did not open its row over the lines");
				CHECK(!find->find("  ") && find->said() == "Type the words to find first." && looked_for.isEmpty(),
				      "nothing typed was looked for");
				CHECK(find->find(" way ") && looked_for.size() == 2 && !looked_for.join(" ").contains("with"),
				      "the words were not looked for in this conversation, on this host, to the last page");
				CHECK(find->found().size() == 4 && find->found().value(0).endsWith("see you")
				              && find->found().value(1).endsWith("on my way") && find->found().value(2).endsWith("a voice message, 0:12")
				              && find->found().value(3).endsWith("hello") && find->said() == "4 found, newest first."
				              && find->listed() && lines->isHidden(),
				      "what was found was not listed newest first in the lines' place");
				fzn_test_shot(&f, "conversation_view_found");
				CHECK(find->show_hit(1) && !find->listed() && !lines->isHidden() && lines->currentItem()
				              && lines->currentItem()->text().contains("on my way")
				              && find->said() == "2 of 4 found, newest first." && older->isEnabled() && newer->isEnabled(),
				      "a line found and chosen was not shown among the lines");
				/* THE WORD FOUND, in its line alone, ink and ground changed
				 * about (sec 2154): on white there is a block of the ink. */
				{
					const auto block = [lines](int row) {
						lines->scrollToItem(lines->item(row));
						const QImage img = lines->viewport()->grab(lines->visualItemRect(lines->item(row))).toImage();
						int rows = 0;

						/* ROWS OF PIXELS with a run of it: a day's rule is one. */
						for (int y = 0; y < img.height(); y++) {
							int most = 0;

							for (int x = 1, run = 0; x < img.width(); x++) {
								run = img.pixel(x, y) == img.pixel(x - 1, y) && qGray(img.pixel(x, y)) < 60 ? run + 1 : 0;
								most = qMax(most, run);
							}
							rows += most > 12;
						}
						return rows;
					};
					QPalette plain = f.palette();
					plain.setColor(QPalette::Text, Qt::black);
					plain.setColor(QPalette::Base, Qt::white);
					plain.setColor(QPalette::Highlight, QColor(220, 230, 255));
					plain.setColor(QPalette::HighlightedText, Qt::black);
					const QPalette before = lines->palette();
					lines->setPalette(plain);
					const int at_row = lines->currentRow();
					/* THE ONE BEFORE IT has the same word, and is not the one found. */
					QListWidgetItem *beside = lines->item(at_row - 1);
					const QString text_was = beside->text();
					const QVariant body_was = beside->data(Qt::UserRole + 3);
					beside->setText(lines->currentItem()->text());
					beside->setData(Qt::UserRole + 3, lines->currentItem()->data(Qt::UserRole + 3));
					const int shown_block = block(at_row), other_block = block(at_row - 1);
					/* AND THE KEYBOARD AT THE LINE FOUND, sec 2450: its field gone, it goes to what
					 * Tab has next, which was whatever had been made next. */
					f.activateWindow();
					find->findChild<QLineEdit *>()->setFocus();
					find->close_it();
					CHECK(f.window()->focusWidget() == lines, "the search closed, the keyboard is not at the line it found");
					const int closed_block = block(at_row);
					beside->setText(text_was);
					beside->setData(Qt::UserRole + 3, body_was);
					lines->setPalette(before);
					CHECK(shown_block > other_block + 2 && shown_block > closed_block + 2 && closed_block <= 2,
					      "the word found was not marked in its line, or was in another, or once the search was closed");
					open_it->click();
					CHECK(find->find(" way ") && find->show_hit(1), "fixture: found again");
				}
				fzn_test_shot(&f, "conversation_view_found_shown");
				CHECK(find->height() <= find->sizeHint().height() && open_it->isHidden(),
				      "the search kept the lines' room once they were back, or left two buttons called Find");
				newer->click();
				CHECK(lines->currentItem()->text().contains("see you") && !newer->isEnabled(),
				      "Newer did not go to the one after, or was offered past the newest");
				older->click();
				older->click();
				CHECK(find->said() == "3 of 4 found: that line is not here any more.", "a line found and gone was not said so");
				older->click();
				CHECK(lines->currentItem()->text().endsWith("hello") && !older->isEnabled(), "the oldest found was not reached, or not the last");
				CHECK(find->find("nowhere") && find->said() == "Nothing said here has \"nowhere\" in it." && !find->listed(),
				      "words found nowhere were not said so");
				/* WHAT WAS SENT, sec 2144: a kind is listed with nothing typed, narrowed
				 * by words, and none of it said so. */
				looked_for.clear();
				(void)find->find("");
				CHECK(find->find_kind(1) && looked_for.size() == 1 && find->listed() && find->found().size() == 2
				              && find->found().value(0).endsWith("waves.mp4") && find->found().value(1).endsWith("beach.jpg"),
				      "the pictures sent here were not listed with nothing typed");
				fzn_test_shot(&f, "conversation_view_found_sent");
				CHECK(find->find("beach") && find->found().size() == 1, "words did not narrow the pictures sent");
				CHECK(find->find("snow") && find->said() == "None sent here has \"snow\" in it.",
				      "no picture of that name was not said so");
				(void)find->find("");
				CHECK(find->find_kind(4) && find->said() == "None were sent here.", "no link sent here was not said so");
				looked_for.clear();
				CHECK(!find->find_kind(0) && looked_for.isEmpty(), "everything was looked for with nothing typed");
				/* ANOTHER CONVERSATION closes it, and is looked for by its own key. */
				CHECK(f.open("@family") && find->isHidden() && !lines->isHidden() && !open_it->isHidden(), "the search stayed open over another conversation");
				looked_for.clear();
				f.find_open();
				CHECK(find->find("dinner") && find->found().size() == 1 && looked_for.size() == 1, "a group's lines were not looked for by its id");
				QKeyEvent away(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
				QApplication::sendEvent(find, &away);
				CHECK(find->isHidden() && !lines->isHidden(), "Escape did not close the search and give the lines back");
			}
		}
		typing_contacts = 0;
	}

	/* AT A PHONE'S FONT SCALE 2.0 (fuzzypickles' Android walk, item 10): a
	 * bubble's time and delivery word grow with a font sized in pixels, as
	 * Android sizes them; and a notice's button is not cut beside its words. */
	{
		fzn_conversation_view b(node, nullptr);
		b.resize(320, 600);
		b.show();
		QFont f16 = b.font(), f32 = b.font();
		f16.setPixelSize(16);
		f32.setPixelSize(32);
		b.setFont(f16);
		/* BOB'S "ok", which no font here wraps. */
		CHECK(b.open("bob") && b.lines().size() >= 4, "bob's lines did not open");
		app.processEvents();
		const int ok = b.lines().size() - 1;
		const int small = b.bubble_rect(ok).height();
		b.setFont(f32);
		app.processEvents();
		const int large = b.bubble_rect(ok).height();
		const int body = QFontMetrics(f32).height() - QFontMetrics(f16).height();
		CHECK(b.bubbles() && small > 0 && large - small >= body,
		      "a bubble did not grow with its font");
		CHECK(fzn_bubble_small_font(f32).pixelSize() == 27 && fzn_bubble_small_font(f16).pixelSize() == 13,
		      "a bubble's time and delivery word kept their size at a larger font sized in pixels");

		/* IN A PAGE A PHONE'S WIDTH, which gives the line no more. */
		QWidget page;
		page.setFixedWidth(320);
		auto *col = new QVBoxLayout(&page);
		auto *notice = new fzn_notice_line(&page);
		fzn_notice_line &n = *notice;
		col->addWidget(notice);
		QFont big = n.font();
		big.setPointSizeF(big.pointSizeF() > 0 ? big.pointSizeF() * 2 : 20.0);
		n.setFont(big);
		page.show();
		n.offer(QStringLiteral("holiday.jpg, 2.4 MB, is here."), QStringLiteral("Save the file"), []() {});
		app.processEvents();
		QPushButton *save = nullptr;
		for (QPushButton *p : n.findChildren<QPushButton *>())
			if (p->text() == "Save the file")
				save = p;
		CHECK(save && save->width() >= save->sizeHint().width(), "a notice's button was cut at a large font");
	}

	/* TURNED AND TURNED BACK (fuzzypickles' Android walk, item 9), the host
	 * opening the conversation again at each turn: a reader at the newest
	 * line is at the newest again, not at the line chosen. */
	{
		fzn_conversation_view r(node, nullptr);
		QListWidget *list = r.findChild<QListWidget *>();
		r.resize(411, 914);
		r.show();
		CHECK(r.open("rot") && r.lines().size() == 30, "rot's thirty lines were not shown");
		app.processEvents();
		r.select_line(2);
		list->scrollToBottom();
		app.processEvents();
		QScrollBar *bar = list->verticalScrollBar();
		const bool at_end = bar->maximum() > 0 && bar->value() == bar->maximum();
		for (const QSize &sz : { QSize(914, 411), QSize(411, 914) }) {
			r.resize(sz);
			(void)r.open("rot");
			app.processEvents();
		}
		CHECK(at_end && bar->value() == bar->maximum() && list->currentRow() == 2,
		      "turned and back, the conversation left its newest line, or the line chosen");
	}

	/* THREE UNREAD THAT ALL FIT, sec 2282, in a window on the screen and in one that comes to
	 * it with them: in sight, so read, and nothing says there are more below. */
	for (int late = 0; late < 2; late++) {
		fzn_conversation_view u(node, nullptr);

		una_n = una_said = 3;
		una_unread = 3;
		last_set[0] = '\0';
		u.set_now(NOW);
		u.set_watch_ms(0);
		u.resize(400, 700);
		if (!late) {
			u.show();
			app.processEvents();
		}
		CHECK(u.open("una") && u.lines().size() == 3, "una's three lines were not shown");
		if (late)
			u.show();
		for (int i = 0; i < 5; i++)
			app.processEvents();
		CHECK(u.below().isEmpty(), qPrintable(QStringLiteral("with every line in sight it says: %1").arg(u.below())));
		CHECK(strstr(last_set, "set message una read "), "three unread lines in sight were not marked read");
		una_n = una_said = 40;
		una_unread = 0;
	}
	/* THE DAYS, AND WHERE THE UNREAD BEGIN, sec 2154. */
	{
		fzn_conversation_view u(node, nullptr);
		QListWidget *list = u.findChild<QListWidget *>();
		QScrollBar *bar = list->verticalScrollBar();
		const auto over = [&u, list]() {
			QStringList out;

			for (int i = 0; i < list->count(); i++)
				if (!u.over_line(i).isEmpty())
					out << QStringLiteral("%1: %2").arg(i + 1).arg(u.over_line(i).join(QStringLiteral(", ")));
			return out;
		};

		u.set_now(NOW);
		u.set_watch_ms(0);
		u.resize(320, 480);
		u.show();
		una_unread = 30;
		last_set[0] = '\0';
		CHECK(u.open("una") && u.lines().size() == 40, "una's forty lines were not shown");
		app.processEvents();
		/* 2023-11-14 IS A TUESDAY; the lines three hours apart back to the
		 * Friday before. */
		CHECK(over() == QStringList({ "1: Friday", "9: Saturday", "11: 30 new lines", "17: Sunday", "25: Yesterday", "33: Today" }),
		      qPrintable(over().join(" | ")));
		CHECK(over().filter("30 new lines") == QStringList({ "11: 30 new lines" }), "the unread did not begin at the thirtieth from the end");
		CHECK(list->item(10)->data(Qt::AccessibleDescriptionRole).toString() == "30 new lines"
		              && !list->item(11 + 1)->data(Qt::AccessibleDescriptionRole).isValid(),
		      "where the unread begin was not said to a screen reader, or was said of every line");
		/* MORE THAN THE END SHOWS: opened there, and not marked read yet. */
		CHECK(bar->value() > 0 && bar->value() < bar->maximum() && list->visualItemRect(list->item(10)).top() == 0
		              && !strstr(last_set, "una read") && u.below() == "30 new line(s) below",
		      "a conversation of thirty unread did not open where they begin, or was marked read unseen");
		fzn_test_shot(&u, "conversation_view_unread");
		u.resize(320, 480);
		app.processEvents();
		/* A TAP ON WHAT STANDS OVER A LINE is not one on the line. */
		{
			auto press_at = [list](QEvent::Type type, const QPoint &at, Qt::MouseButtons held) {
				QMouseEvent e(type, QPointF(at), QPointF(list->viewport()->mapToGlobal(at)), Qt::LeftButton, held,
				              Qt::NoModifier);
				QApplication::sendEvent(list->viewport(), &e);
			};
			u.select_line(-1);
			list->scrollToItem(list->item(16), QAbstractItemView::PositionAtTop);
			app.processEvents();
			const QRect row = list->visualItemRect(list->item(16));
			const QRect plain = list->visualItemRect(list->item(17));
			CHECK(row.height() > plain.height() && u.bubble_rect(16).top() - row.top() >= row.height() - plain.height(),
			      "a day had no room of its own over its line");
			press_at(QEvent::MouseButtonPress, QPoint(row.center().x(), row.top() + 3), Qt::LeftButton);
			press_at(QEvent::MouseButtonRelease, QPoint(row.center().x(), row.top() + 3), Qt::NoButton);
			CHECK(u.offered().isEmpty(), "a tap on the day offered what can be done with the line under it");
			press_at(QEvent::MouseButtonPress, u.bubble_rect(16).center(), Qt::LeftButton);
			press_at(QEvent::MouseButtonRelease, u.bubble_rect(16).center(), Qt::NoButton);
			CHECK(!u.offered().isEmpty(), "a tap on a line under a day offered nothing");
			u.select_line(-1);
		}
		/* AT THE END, READ; and the mark stays while it is read and as the
		 * phone is turned. */
		bar->setValue(bar->maximum());
		app.processEvents();
		app.processEvents();
		CHECK(strstr(last_set, "set message una read ") && u.below().isEmpty(), "at the end, the unread were not marked read");
		(void)u.refresh();
		u.resize(480, 320);
		(void)u.open("una");
		app.processEvents();
		CHECK(over().filter("new lines") == QStringList({ "11: 30 new lines" }),
		      "the mark went as soon as the lines were read, or as the phone was turned");
		/* ONE COME WITH NOBODY LOOKING is where the unread begin next. */
		u.mark_read_when([]() { return false; });
		una_n = 42;
		(void)u.refresh();
		CHECK(over().filter("new") == QStringList({ "41: 2 new lines" }), "lines that came unseen had no mark, or kept the old one");
		una_n = 43;
		(void)u.refresh();
		CHECK(over().filter("new").value(0).startsWith("41: "), "the mark moved past lines nobody has seen");
		u.mark_read_when(nullptr);
		(void)u.refresh();
		CHECK(over().filter("new").value(0).startsWith("41: "), "the mark went as they were seen");
		/* ANSWERED, it has served. */
		una_n = 44;
		una_out = 1;
		(void)u.refresh();
		CHECK(over().filter("new").isEmpty(), "the unread were still marked over what was answered");
		una_out = 0;
		una_n = 40;
		(void)u.open("rot");
		(void)u.open("una");
		CHECK(over().filter("new").isEmpty() && !over().isEmpty(), "a conversation opened with nothing unread said there was");
		/* FEW ENOUGH TO BE SEEN AT THE END: opened there, and read. */
		una_unread = 2;
		u.resize(320, 480);
		(void)u.open("rot");
		last_set[0] = '\0';
		(void)u.open("una");
		app.processEvents();
		CHECK(over().filter("39: 2 new lines").size() == 1 && bar->value() == bar->maximum() && strstr(last_set, "una read"),
		      "two unread at the end did not open at the end, or were not marked");
		/* THREE PAGES BACK, and older ones after: the days go on right. */
		una_n = una_said = 900;
		una_unread = 500;
		una_step_s = 3600;
		(void)u.open("rot");
		(void)u.open("una");
		CHECK(u.lines().size() == 600 && u.over_line(100).contains("500 new lines"), "the unread three pages back were not reached");
		CHECK(u.show_older() && u.lines().size() == 800, "older lines were not shown");
		{
			QDate last;
			int wrong = 0;

			for (int i = 0; i < 800; i++) {
				const QDate day = QDateTime::fromSecsSinceEpoch((qint64)NOW - (qint64)(800 - 1 - i) * 3600).date();
				wrong += (day != last) != !u.over_line(i).filter(QRegularExpression("day|Oct|Nov")).isEmpty();
				last = day;
			}
			CHECK(!wrong, "a day was said twice, or not at all, once older lines were there");
		}
		/* A LONG ONE paged to its start: its oldest day said, and the rest
		 * once each. */
		una_n = una_said = 3000;
		una_unread = 0;
		una_step_s = 6000;
		(void)u.open("rot");
		(void)u.open("una");
		while (u.lines().size() < 3000 && u.show_older())
			;
		CHECK(u.over_line(0) == QStringList({ "Thursday 20 April" }) && over().size() == 209,
		      qPrintable(QStringLiteral("%1 days, the first %2").arg(over().size()).arg(u.over_line(0).join("|"))));
		una_n = una_said = 40;
		una_step_s = 3 * 3600;
		/* LINES LET GO UNDER AN OPEN CONVERSATION, secs 2158 to 2160: where the
		 * unread begin and how many are of those left, none where none is. */
		una_unread = 30;
		u.resize(320, 480);
		(void)u.open("rot");
		(void)u.open("una");
		app.processEvents();
		CHECK(u.below() == "30 new line(s) below", qPrintable("fixture: thirty below: " + u.below()));
		una_gone = { 40, 39, 3 };
		(void)u.refresh();
		CHECK(u.below() == "28 new line(s) below" && over().filter("new").value(0).endsWith("28 new lines"),
		      qPrintable("lines let go were still said to wait below: " + u.below() + over().join(" | ")));
		una_gone.clear();
		una_unread = 5;
		u.resize(320, 480);
		(void)u.open("rot");
		(void)u.open("una");
		CHECK(over().filter("new") == QStringList({ "36: 5 new lines" }), qPrintable("fixture: " + over().join(" | ")));
		una_gone = { 36 };
		(void)u.refresh();
		CHECK(over().filter("new") == QStringList({ "36: 4 new lines" }), qPrintable("the first unread let go took the mark with it, or not itself: " + over().join(" | ")));
		una_gone += { 38, 40, 12 };
		(void)u.refresh();
		CHECK(over().filter("new") == QStringList({ "35: 2 new lines" }), qPrintable("a line let go was counted as unread: " + over().join(" | ")));
		/* A REPLY BEING WRITTEN to one, and the words typed stay. */
		u.reply_to(QByteArray::fromHex("00000000000000000000000000000027"));
		u.set_text("so it is");
		CHECK(!u.replying().isEmpty(), "fixture: a reply to the 39th");
		una_gone += 39;
		(void)u.refresh();
		CHECK(u.replying().isEmpty() && u.reply_bar().isEmpty() && u.text() == "so it is" && u.status().contains("is deleted"),
		      "a line that is gone was still answered, or the words went with it");
		u.set_text(QString());
		una_gone += 37;
		(void)u.refresh();
		CHECK(over().filter("new").isEmpty(), "with every unread line let go, something was still marked new");
		/* THE LINE READ LAST LET GO, and then one comes unseen: that alone is new. */
		u.mark_read_when([]() { return false; });
		una_gone += 35;
		(void)u.refresh();
		una_n = 41;
		(void)u.refresh();
		CHECK(over().filter("new").value(0).endsWith(": 1 new line"), qPrintable("lines read before were new again once the last of them was let go: " + over().join(" | ")));
		/* CLEARED, and one after it. */
		una_n = 42;
		for (unsigned k = 1; k < 42; k++)
			una_gone += k;
		(void)u.refresh();
		CHECK(u.lines().size() == 1 && over().filter("new").size() == 1 && over().filter("1 new line").size() == 1,
		      qPrintable("after a clear the one new line was not marked as one: " + over().join(" | ")));
		u.mark_read_when(nullptr);
		una_gone.clear();
		/* ONE FURTHER BACK THAN THE NEWEST PAGE, let go from its menu: gone from
		 * what is shown. And one let go by another device, told as an event of a
		 * contact whose newest line stands as it did. */
		una_n = una_said = 900;
		una_unread = 0;
		una_step_s = 60;
		people = { { "una", "c1" } };
		(void)u.open("rot");
		(void)u.open("una");
		CHECK(u.show_older() && u.lines().size() == 400 && u.lines().value(9).endsWith("una line 510"), "fixture: two pages of una's");
		CHECK(u.line_act(9, "Delete for me") && u.take_offer() && !u.lines().join('|').contains("una line 510"),
		      "a line of an older page was still shown once deleted");
		una_gone += 890;
		u.message_event(QString::fromLatin1(key_at("c1")));
		CHECK(!u.lines().join('|').contains("una line 890"), "a line another device let go stayed until a newer one came");
		/* A LINE THAT COMES is in the newest page, and asks for no older one, once
		 * the pages the last change asked for are read. */
		const auto quiet = []() {
			QElapsedTimer t;
			t.start();
			while (t.elapsed() < 2500)
				QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
		};
		quiet();
		una_n = 901;
		una_back = 0;
		u.message_event(QString::fromLatin1(key_at("c1")));
		quiet();
		CHECK(u.lines().last().endsWith("una line 901") && una_back < 200, qPrintable(QStringLiteral("one new line had the page from %1 asked again").arg(una_back)));
		una_gone += 520;
		u.message_event(QString::fromLatin1(key_at("c1")));
		CHECK(pictures_until([&u]() { return !u.lines().join('|').contains("una line 520"); }),
		      "a line of an older page that another device let go stayed");
		people.clear();
		una_gone.clear();
		una_n = una_said = 40;
		una_step_s = 3 * 3600;
	}

	/* THE WORDS FOUND, MARKED, sec 2154: as the search judges them. */
	{
		const auto found = [](const char *text, const char *words) {
			QStringList out;
			const QString t = QString::fromUtf8(text);

			for (const auto &r : fzn_found_in(t, QString::fromUtf8(words), Qt::black, Qt::white))
				out << t.mid(r.start, r.length);
			return out;
		};

		CHECK(found("On my way, the WAY home.", "way") == QStringList({ "way", "WAY" }), "a word was not marked each time it stands, whatever its case");
		CHECK(found("walked and walking", "walks") == QStringList({ "walked", "walking" }), "another ending of a word was not marked");
		CHECK(found("a holiday on the hill", "the hol") == QStringList({ "holiday" }), "the last word typed did not mark what it begins, or the common one was marked");
		CHECK(found("to be or not", "to") == QStringList({ "to" }), "a common word typed alone was not marked");
		CHECK(found("Vi ses p\xc3\xa5 \xc3\x85land \xf0\x9f\x91\x8b", "\xc3\xa5land") == QStringList({ "\xc3\x85land" }), "a word past ASCII was not marked");
		CHECK(found("don't stop", "don't") == QStringList({ "don't" }) && found("nothing here", "way").isEmpty() && found("way", "").isEmpty(),
		      "an apostrophe split a word, or what was not looked for was marked");
	}
	/* EMPHASIS, sec 2273: what is, and what only has such a mark in it. */
	{
		const auto said = [](const char *text, int from = 0) {
			QStringList out;
			const QString t = QString::fromUtf8(text);

			for (const auto &r : fzn_line_styles(t, from))
				out << (r.format.fontWeight() == QFont::Bold ? "b:"
				        : r.format.fontItalic()             ? "i:"
				        : r.format.fontStrikeOut()          ? "s:"
				        : r.format.fontFixedPitch()         ? "t:"
				                                            : "?:")
				                + t.mid(r.start, r.length);
			return out.join('|');
		};
		const struct {
			const char *text, *is;
		} each[] = {
			{ "*now* and _then_, ~not~ `x`", "t:`x`|b:*now*|i:_then_|s:~not~" },
			{ "(*now*) \"_then_\" *why*?", "b:*now*|b:*why*|i:_then_" },
			{ "_*both*_", "b:*both*|i:_*both*_" },
			{ "*two words* here", "b:*two words*" },
			{ "2*3*4 and a_b_c and ~/x and */5", "" },
			{ "* a * b *", "" },
			{ "** and __init__ and ```", "" },
			{ "*over\nlines*", "" },
			{ "`*as* _typed_` *b*", "t:`*as* _typed_`|b:*b*" },
			{ "```\na *b*\nc\n```", "t:```\na *b*\nc\n```" },
			{ "`one\ntwo`", "" },
			{ "https://x.se/a_b_ *.c *.h", "" },
			{ "*", "" },
			{ "", "" },
		};

		for (const auto &e : each)
			CHECK(said(e.text) == QString::fromUtf8(e.is), qPrintable(QString("the emphasis in %1 was read as %2").arg(e.text, said(e.text))));
		CHECK(said("*Ann*: *hey*", 7) == "b:*hey*", "emphasis was read in what stands before the words");
	}
	{
		fzn_conversation_view n(node, nullptr);
		auto *shown = n.findChild<QListWidget *>();
		const auto box = [&n]() {
			for (QPlainTextEdit *e : n.findChildren<QPlainTextEdit *>())
				if (e->accessibleName() == "A line to send")
					return e;
			return static_cast<QPlainTextEdit *>(nullptr);
		}();
		const auto plain = [shown](int row, const std::function<void()> &then) {
			const QVariant a = shown->item(row)->data(Qt::UserRole + 48), b = shown->item(row)->data(Qt::UserRole + 49);
			shown->item(row)->setData(Qt::UserRole + 48, QVariant());
			shown->item(row)->setData(Qt::UserRole + 49, QVariant());
			then();
			shown->item(row)->setData(Qt::UserRole + 48, a);
			shown->item(row)->setData(Qt::UserRole + 49, b);
		};

		n.set_now(NOW);
		n.show();
		crew_on = 9;
		CHECK(n.open("@crew") && n.lines().size() == 2 && n.lines().value(0).contains("*warm woollen mittens and many more*")
		              && n.line_words(0) == "Bring *warm woollen mittens and many more* tomorrow",
		      "a line with emphasis was shown or copied in other words than it was written in");
		for (const bool phone : { true, false }) {
			int taller = 0, shorter = 0;

			n.set_touch(phone);
			for (int across = 260; across <= 700; across += 5) {
				int is = 0;

				n.resize(across, 460);
				QApplication::processEvents();
				const int styled = shown->sizeHintForRow(0);
				plain(0, [&] { is = shown->sizeHintForRow(0); });
				taller += styled > is;
				shorter += styled < is;
			}
			CHECK(taller && !shorter, qPrintable(QStringLiteral("bold words that wrap sooner were given no more room: %1, %2, phone %3").arg(taller).arg(shorter).arg(phone)));
			n.resize(phone ? 320 : 700, 460);
			QApplication::processEvents();
			for (int row = 0; row < 2; row++) {
				shown->scrollToItem(shown->item(row));
				QApplication::processEvents();
				const QRect at = shown->visualItemRect(shown->item(row));
				const QImage with = shown->viewport()->grab(at).toImage();
				QImage without;

				plain(row, [&] { without = shown->viewport()->grab(at).toImage(); });
				CHECK(with != without, "emphasis was not drawn");
			}
			/* STRUCK OUT, which no word is wider for: nothing else of the row differs. */
			{
				QListWidgetItem *one = shown->item(0);
				const QVariant was = one->data(Qt::UserRole + 3), row_was = one->data(Qt::DisplayRole);

				one->setData(Qt::UserRole + 3, QStringLiteral("~struck~"));
				one->setData(Qt::DisplayRole, QStringLiteral("~struck~"));
				one->setData(Qt::UserRole + 48, 0);
				one->setData(Qt::UserRole + 49, 0);
				shown->scrollToItem(one);
				QApplication::processEvents();
				const QRect at = shown->visualItemRect(one);
				const QImage with = shown->viewport()->grab(at).toImage();

				plain(0, [&] {
					CHECK(shown->visualItemRect(one) == at && with != shown->viewport()->grab(at).toImage(),
					      qPrintable(QStringLiteral("words struck out were not drawn so, phone %1").arg(phone)));
				});
				one->setData(Qt::UserRole + 3, was);
				one->setData(Qt::DisplayRole, row_was);
				(void)n.refresh();
				QApplication::processEvents();
			}
			if (phone && qEnvironmentVariableIsSet("FZN_SHOT_DIR"))
				(void)n.grab().save(qEnvironmentVariable("FZN_SHOT_DIR") + "/conversation_view_styles-320.png");
			else if (!phone)
				fzn_test_shot(&n, "conversation_view_styles");
		}
		/* BY THE KEYS: put, and taken away again; nothing chosen, and several lines. */
		const auto press = [box](const char *keys) {
			for (QShortcut *s : box->findChildren<QShortcut *>())
				if (s->key() == QKeySequence(QString::fromLatin1(keys)))
					(void)QMetaObject::invokeMethod(s, "activated");
		};
		const auto choose = [box](int from, int to) {
			QTextCursor c = box->textCursor();
			c.setPosition(from);
			c.setPosition(to, QTextCursor::KeepAnchor);
			box->setTextCursor(c);
		};
		n.set_text("come now please");
		choose(5, 9);
		press("Ctrl+B");
		CHECK(box->toPlainText() == "come *now* please" && box->textCursor().selectedText() == "*now* ",
		      qPrintable("bold made it " + box->toPlainText()));
		press("Ctrl+B");
		CHECK(box->toPlainText() == "come now please", qPrintable("bold again made it " + box->toPlainText()));
		n.set_text("a\n\nb");
		choose(0, 4);
		press("Ctrl+I");
		CHECK(box->toPlainText() == "_a_\n\n_b_", qPrintable("italic over lines made it " + box->toPlainText()));
		n.set_text("a\nb");
		choose(0, 3);
		press("Ctrl+E");
		CHECK(box->toPlainText() == "```a\nb```", qPrintable("as typed over lines made it " + box->toPlainText()));
		n.set_text("");
		press("Ctrl+Shift+X");
		CHECK(box->toPlainText() == "~~" && box->textCursor().position() == 1, "nothing chosen was not given its marks with the cursor between");
		n.set_text("");
		n.hide();
		crew_on = crew_asked = 0;
	}
	/* A LINE PINNED FOR EVERYBODY, sec 2277: at the top as it reads, gone to, pinned and
	 * unpinned; and nothing of it with a node from before. */
	{
		fzn_conversation_view n(node, nullptr), old(node, nullptr);
		auto *shown = n.findChild<QListWidget *>();
		fzn_pin_bar *bar = n.pin_bar();
		QPushButton *go = bar ? bar->buttons().value(0) : nullptr, *off = bar ? bar->buttons().value(1) : nullptr;

		crew_on = 9;
		CHECK(old.open("@crew") && old.pinned().isEmpty() && !old.line_actions(0).contains("Pin for everybody"),
		      "pinning was offered with a node that knows nothing of it");
		n.answer_binary_here(pinning_node, nullptr);
		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		CHECK(go && off && n.open("@crew") && pinning.asked && pinning.asked_of.contains("@") && bar->isHidden() && n.pinned().isEmpty(),
		      qPrintable("with no line pinned the top said " + n.pinned()));
		CHECK(n.line_act(0, "Pin for everybody") && strstr(last_add, "fzn:pin/" ID1), qPrintable(QString("pinning sent ") + last_add));
		pinning.id = QByteArray::fromHex(ID1);
		pinning.text = "fzn:reply/" ID2 " Bring *warm woollen mittens and many more* tomorrow";
		QApplication::processEvents();
		CHECK(n.refresh() && !bar->isHidden() && n.pinned() == "Pinned: Bring *warm woollen mittens and many more* tomorrow"
		              && go->accessibleName() == n.pinned(),
		      qPrintable("the line pinned was said as " + n.pinned()));
		QApplication::processEvents();
		CHECK(n.width() == 320 && bar->width() <= 320 && off->geometry().right() < bar->width() && go->text().startsWith("Pinned: Bring")
		              && go->text().endsWith(QChar(0x2026)) && go->height() >= go->sizeHint().height(),
		      qPrintable(QString("the line at the top did not fit a phone: %1 px, \"%2\"").arg(bar->width()).arg(go->text())));
		if (!qEnvironmentVariableIsEmpty("FZN_SHOT_DIR")) {
			(void)n.grab().save(qEnvironmentVariable("FZN_SHOT_DIR") + "/conversation_view_pinned_phone-320.png");
			fzn_test_shot(&n, "conversation_view_pinned");
			n.resize(320, 460);
		}
		shown->setCurrentRow(-1);
		go->click();
		CHECK(shown->currentRow() == 0 && n.lines().value(0).contains("mittens"), "the line at the top, pressed, was not gone to");
		CHECK(n.line_actions(0).contains("Unpin") && !n.line_actions(0).contains("Pin for everybody")
		              && n.line_actions(1).contains("Pin for everybody"),
		      "a line pinned was offered to be pinned, or another was not");
		last_add[0] = '\0';
		off->click();
		CHECK(!last_add[0] && n.status() == "Unpin the line at the top, for everybody here?" && n.offered() == "Unpin",
		      qPrintable("a line was unpinned unasked, or asked about as " + n.status()));
		CHECK(n.take_offer() && strstr(last_add, "fzn:pin/none"), qPrintable(QString("unpinning sent ") + last_add));
		/* ANOTHER PINNED MEANWHILE is not the one asked about. */
		last_add[0] = '\0';
		off->click();
		pinning.id = QByteArray::fromHex(ID2);
		pinning.text.clear();
		CHECK(n.refresh() && n.pinned() == "Pinned: a line whose words have not come yet", qPrintable("with no words yet it was " + n.pinned()));
		CHECK(n.take_offer() && !last_add[0], "a line pinned since was unpinned unasked");
		/* NOR IS IT SAID TO BE COMING where somebody is blocked, sec 2297, whose words do not come. */
		{
			picture_node people;

			people.blocked.insert(QByteArray(32, 'z'), "Zed");
			n.answer_binary_here(pinning_node, &people);
			CHECK(n.refresh() && n.pinned() == "Pinned: a line not shown here", qPrintable("a line without words, somebody being blocked, was " + n.pinned()));
			n.answer_binary_here(pinning_node, nullptr);
		}
		pinning.id.clear();
		CHECK(n.refresh() && bar->isHidden() && n.pinned().isEmpty(), "a line unpinned stood at the top");
		pinning.id = QByteArray::fromHex(ID1);
		CHECK(n.refresh() && !bar->isHidden(), "fixture: pinned again");
		pinning.id.clear();
		CHECK(n.open("bob") && bar->isHidden(), "a line stood at the top of another conversation");
		QString said;
		CHECK(fzn_pin_said("fzn:pin/" ID1, 40, false, &said) && said == "Pinned a line." && fzn_pin_said("fzn:pin/none", 12, true, &said)
		              && said == "You unpinned the line at the top." && !fzn_pin_said("fzn:pin/", 8, true, &said),
		      "what was said of the line at the top is not in words");
		n.hide();
		crew_on = crew_asked = 0;
	}
	/* SEVERAL LINES CHOSEN, sec 2274: ticked, copied, sent on in their order, deleted. */
	{
		fzn_conversation_view n(node, nullptr);
		auto *shown = n.findChild<QListWidget *>();
		fzn_several_bar *bar = n.several();
		const auto box = [shown](int row) { return shown->item(row)->data(Qt::CheckStateRole); };
		const auto press = [bar](const char *words) {
			for (QPushButton *b : bar->buttons())
				if (b->text() == words)
					b->click();
		};

		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 9;
		CHECK(n.open("@crew") && !bar->choosing() && !box(0).isValid(), "lines had boxes with nobody choosing");
		CHECK(n.line_act(0, "Choose several") && bar->choosing() && n.ticked() == QList<int>({ 0 }) && box(0) == Qt::Checked
		              && box(1) == Qt::Unchecked && bar->said() == "1 line(s) chosen"
		              /* and read so, sec 2450: no row's box is told of but one it ticks itself */
		              && shown->item(0)->data(Qt::AccessibleTextRole).toString().endsWith(", chosen")
		              && !shown->item(1)->data(Qt::AccessibleTextRole).toString().endsWith(", chosen"),
		      qPrintable("choosing several began with " + bar->said()));
		QApplication::processEvents();
		/* ONE OPENED ALL THE SAME waits for a press, so it is closed. */
		QTimer::singleShot(0, [] {
			if (QWidget *menu = QApplication::activePopupWidget())
				menu->close();
		});
		CHECK(!n.open_line_menu(shown->visualItemRect(shown->item(0)).center()), "a line's menu opened while several were chosen");
		Q_EMIT shown->itemClicked(shown->item(1));
		CHECK(n.ticked() == QList<int>({ 0, 1 }) && bar->said() == "2 line(s) chosen" && n.reply_bar().isEmpty(), "a tap did not tick a line");
		for (const bool phone : { true, false }) {
			n.set_touch(phone);
			n.resize(phone ? 320 : 700, 460);
			QApplication::processEvents();
			for (int row = 0; row < 2; row++) {
				shown->scrollToItem(shown->item(row));
				QApplication::processEvents();
				const QRect at = shown->visualItemRect(shown->item(row));
				const QImage with = shown->viewport()->grab(at).toImage();

				CHECK(n.tick(row) && box(row) == Qt::Unchecked, "a tap did not untick a line");
				QApplication::processEvents();
				CHECK(with != shown->viewport()->grab(at).toImage(), "a ticked line is drawn as one that is not");
				CHECK(n.tick(row) && n.ticked().size() == 2, "fixture: ticked again");
			}
			if (phone && qEnvironmentVariableIsSet("FZN_SHOT_DIR"))
				(void)n.grab().save(qEnvironmentVariable("FZN_SHOT_DIR") + "/conversation_view_several_phone-320.png");
			else if (!phone)
				fzn_test_shot(&n, "conversation_view_several");
		}
		CHECK(n.refresh() && n.ticked().size() == 2 && box(1) == Qt::Checked, "what was chosen was forgotten as the lines were read again");
		/* AND THE LINE SOMEBODY IS AT, by the keys, sec 2450. */
		for (const int at : { 1, 0 }) {
			shown->setCurrentRow(at);
			CHECK(n.refresh() && shown->currentRow() == at, "who chooses several by the keys was put at another line by a look");
		}
		press("Copy");
		CHECK(QApplication::clipboard()->text() == "23:46 anna: Bring *warm woollen mittens and many more* tomorrow\n"
		                                           "23:51 You: so _just_ `make *all*` and ~no~ more"
		              && !bar->choosing() && !box(0).isValid() && n.ticked().isEmpty(),
		      qPrintable("several were copied as " + QApplication::clipboard()->text()));
		/* A LINE OF NO WORDS, a sticker or a picture, is copied as its row says it. */
		n.choose_several(1);
		shown->item(1)->setData(Qt::UserRole + 48, QVariant());
		CHECK(n.several_words() == "23:51 You: so _just_ `make *all*` and ~no~ more", qPrintable("one line was copied as " + n.several_words()));
		n.choose_no_more();
		(void)n.refresh();
		/* SENT ON, the oldest first. */
		n.choose_several(1);
		(void)n.tick(0);
		asked_of_lines.clear();
		ask_lines = true;
		press("Forward");
		CHECK(n.send_on_page()->opened() && n.send_on_page()->said() == "Send 2 line(s) on to:", "several ticked, Forward asked nobody where");
		fzn_test_shot(&n, "send_on_several");
		(void)n.send_on_page()->choose(n.send_on_page()->rows().value(0));
		CHECK(n.send_on_page()->send() && pictures_until([&n]() { return !n.sending_on(); }), "several lines were not sent on");
		CHECK(asked_of_lines.size() == 2 && asked_of_lines.value(0).contains("Bring%20*warm") && asked_of_lines.value(1).contains("so%20_just_")
		              && !bar->choosing() && n.status().startsWith("2 line(s) sent on to "),
		      qPrintable("several were sent on as " + asked_of_lines.join('|') + ": " + n.status()));
		/* ONE GONE MEANWHILE is no longer among them, and another conversation ends it. */
		n.choose_several(0);
		(void)n.tick(1);
		crew_on = 4;
		CHECK(n.refresh() && bar->choosing() && n.ticked().isEmpty() && bar->said() == "Choose the lines to copy, forward or delete.",
		      qPrintable("lines gone were still chosen: " + bar->said()));
		crew_on = 9;
		CHECK(n.refresh() && bar->choosing() && n.ticked().isEmpty(), "a line that went and came back was still chosen");
		CHECK(n.open("bob") && !bar->choosing() && n.ticked().isEmpty(), "choosing several went on in another conversation");
		crew_on = crew_asked = 0;
		/* DELETED, asked once about all of them, each by the way it went. */
		CHECK(n.open("hal") && shown->count() >= 2, "fixture: hal");
		n.choose_several(0);
		(void)n.tick(1);
		asked_of_lines.clear();
		press("Delete for me");
		CHECK(asked_of_lines.isEmpty() && n.offered() == "Delete" && n.status() == "Delete 2 line(s) on all your devices? hal keeps theirs.",
		      qPrintable("several were deleted unasked, or asked about as " + n.status()));
		(void)n.tick(1);
		(void)n.take_offer();
		CHECK(asked_of_lines.isEmpty() && n.ticked().size() == 1, "fewer lines were deleted than were asked about, unasked");
		(void)n.tick(1);
		press("Delete for me");
		CHECK(n.take_offer() && asked_of_lines.size() == 2 && asked_of_lines.value(0).startsWith("remove message hal here in ")
		              && asked_of_lines.value(1) == "remove message hal here out " ID2 && !bar->choosing()
		              && n.status().startsWith("2 line(s) deleted for you."),
		      qPrintable("several were deleted as " + asked_of_lines.join('|') + ": " + n.status()));
		/* ONE OF THEM REFUSED, sec 2420, as one gone since is: the other is deleted, and both said. */
		n.choose_several(0);
		(void)n.tick(1);
		asked_of_lines.clear();
		refuse_line = "remove message hal here in ";
		press("Delete for me");
		CHECK(n.take_offer() && asked_of_lines.size() == 2 && n.ticked().size() == 1
		              && n.status().startsWith("1 of 2 lines deleted for you. The rest were not: ") && n.status().contains("no line here"),
		      qPrintable("one line refused, and the others: " + asked_of_lines.join('|') + ": " + n.status()));
		refuse_line = nullptr;
		n.choose_no_more();
		ask_lines = false;
		n.hide();
	}
	{
		const QDate today(2023, 11, 14);

		CHECK(fzn_day_words(today, today) == "Today" && fzn_day_words(today.addDays(-1), today) == "Yesterday"
		              && fzn_day_words(today.addDays(-6), today) == "Wednesday"
		              && fzn_day_words(today.addDays(-7), today) == "Tuesday 7 November"
		              && fzn_day_words(QDate(2022, 12, 31), today) == "Saturday 31 December 2022"
		              && fzn_day_words(today.addDays(1), today) == "Wednesday 15 November",
		      "a day was not said as a person says it");
	}

	/* AN EDIT LEFT WITH ITS CONVERSATION (sec 2015, fuzzypickles'
	 * 20261224T2027Z): the edit's words were kept as ivy's draft, and the
	 * draft of the one opened next was cleared. */
	{
		people = EVERYBODY;
		draft_rows.clear();
		draft_rows[kept_at("dan")] = "for dan";
		fzn_conversation_view d(node, nullptr);

		d.set_now(1700005900u);
		CHECK(d.open("ivy") && d.line_act(2, "Edit") && d.text() == "at 9 then", "fixture: ivy's line edited");
		(void)d.open("dan");
		CHECK(d.editing().isEmpty() && d.text() == "for dan" && d.reply_bar().isEmpty(),
		      "an edit went on into the next conversation, or took its draft");
		(void)d.open("ivy");
		CHECK(d.text().isEmpty() && draft_rows.value(kept_at("ivy")).isEmpty(),
		      "the words of an edit left were kept as the conversation's draft");
		people.clear();
	}

	/* A PHONE'S CONVERSATION, sec 2015 (fuzzypickles' walk at a997cb61). */
	{
		fzn_conversation_view s(node, nullptr);
		QListWidget *list = s.findChild<QListWidget *>();
		QScrollBar *bar = list->verticalScrollBar();

		s.resize(320, 420);
		s.show();
		s.activateWindow();
		CHECK(s.open("rot"), "rot's lines were not shown");
		app.processEvents();
		list->scrollToBottom();
		app.processEvents();
		/* THE STICKER PICKER HIDDEN, THE END KEPT (item 7): the focus in
		 * it went to the lines, which chose their first row and scrolled
		 * to the top, the sticker just sent out of sight. */
		{
			s.show_stickers(true);
			app.processEvents();
			QWidget *in_picker = nullptr;
			for (QLineEdit *e : s.findChildren<QLineEdit *>())
				if (e->accessibleName() == "Find a sticker by its words" && e->isVisible())
					in_picker = e;
			if (in_picker)
				in_picker->setFocus(Qt::OtherFocusReason);
			app.processEvents();
			const bool focused = in_picker && in_picker->hasFocus();
			list->setCurrentRow(-1);
			list->scrollToBottom();
			app.processEvents();
			(void)s.send_sticker("fzn:sticker/1111/2222/1000/7 waving");
			for (int i = 0; i < 5; i++)
				app.processEvents();
			CHECK(focused && !s.stickers_shown() && bar->maximum() > 0 && bar->value() == bar->maximum()
			              && !list->hasFocus() && qobject_cast<qtkit_line_box *>(QApplication::focusWidget()),
			      "the sticker picker hidden took the lines away from their end");
		}
		/* A DRAG DOES NOT CHOOSE (item 9): a line tapped offers, the offer
		 * dismissed, and a drag of the finger begun on another line
		 * brings no offer back. */
		{
			auto press_at = [list](QEvent::Type type, const QPoint &at, Qt::MouseButtons held) {
				QMouseEvent e(type, QPointF(at), QPointF(list->viewport()->mapToGlobal(at)), Qt::LeftButton, held,
				              Qt::NoModifier);
				QApplication::sendEvent(list->viewport(), &e);
			};
			const int last = list->count() - 1;
			const QPoint a = list->visualItemRect(list->item(last)).center();
			press_at(QEvent::MouseButtonPress, a, Qt::LeftButton);
			press_at(QEvent::MouseButtonRelease, a, Qt::NoButton);
			const bool tapped = list->currentRow() == last && !s.offered().isEmpty();
			QPushButton *dismiss = nullptr;
			for (QPushButton *button : s.findChildren<QPushButton *>())
				if (button->text() == "Dismiss" && button->isVisible())
					dismiss = button;
			if (dismiss)
				dismiss->click();
			const bool dismissed = s.offered().isEmpty();
			/* WHERE THE LINE BEFORE IS NOW, the notice gone. */
			app.processEvents();
			const QPoint b = list->visualItemRect(list->item(last - 1)).center();
			const bool on_line = list->itemAt(b) == list->item(last - 1);
			press_at(QEvent::MouseButtonPress, b, Qt::LeftButton);
			/* UP, AWAY FROM THE LINE CHOSEN, so a drag taken for a tap
			 * lands on a line of its own. */
			press_at(QEvent::MouseMove, b - QPoint(0, 15), Qt::LeftButton);
			press_at(QEvent::MouseMove, b - QPoint(0, 60), Qt::LeftButton);
			press_at(QEvent::MouseButtonRelease, b - QPoint(0, 60), Qt::NoButton);
			app.processEvents();
			CHECK(tapped && dismissed && on_line && s.offered().isEmpty() && s.status().isEmpty() && list->currentRow() == last,
			      "a drag of the finger chose a line, and an offer dismissed came back");
			/* AND A TAP STILL CHOOSES. */
			press_at(QEvent::MouseButtonPress, b, Qt::LeftButton);
			press_at(QEvent::MouseButtonRelease, b, Qt::NoButton);
			CHECK(list->currentRow() == last - 1 && !s.offered().isEmpty(), "a tap after a drag chose nothing");
		}
		/* THE LINES OF THE ONE LEFT GO WITH IT (fuzzypickles'
		 * 20261224T1953Z): a refused read, a silent node and an open of
		 * nobody left bob's lines under the next title. */
		{
			CHECK(s.open("bob") && list->count() > 0, "bob's lines were not shown");
			const bool refused = (s.open("ned"), list->count() == 0) && s.status().contains("not a contact");
			(void)s.open("bob");
			silent = 1;
			const bool unanswered = (s.open("@family"), list->count() == 0) && s.status() == "The node did not answer.";
			silent = 0;
			(void)s.open("bob");
			(void)s.open(QString());
			bool titled = false;
			for (QLabel *l : s.findChildren<QLabel *>())
				titled = titled || l->text() == "No conversation is open.";
			CHECK(refused && unanswered && list->count() == 0 && titled && s.offered().isEmpty(),
			      "the lines of the conversation left stood under the next one's title");
		}
		/* A WORD WIDER THAN THE BUBBLE IS BROKEN (item 12): a pasted card
		 * ran past this user's bubble, its start cut off at the left. */
		{
			CHECK(s.open("oli") && list->count() == 2, "oli's lines were not shown");
			app.processEvents();
			const int tall = list->visualItemRect(list->item(0)).height(),
			          one = list->visualItemRect(list->item(1)).height();
			CHECK(one > 0 && tall >= one + 2 * list->fontMetrics().height(),
			      "a word wider than the bubble was not broken onto lines of its own");
		}
	}

	{
		QStringList left = QDir::current().entryList(QDir::Files | QDir::Hidden | QDir::System);
		for (const QString &was : here_before)
			left.removeAll(was);
		CHECK(left.isEmpty(), qPrintable("the test left files in its working directory: " + left.join(' ')));
	}
	/* WHOM A GROUP'S LINES NAME, sec 2156: each by this user's own name for
	 * them, whatever the writer called them; nobody's key shown; and what an
	 * `@` offers as it is typed. */
	{
		fzn_conversation_view n(node, nullptr);
		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 1;
		CHECK(n.open("@crew"), "the crew did not open");
		const QString all = n.lines().join('|');
		CHECK(all.contains("hi @you") && all.contains("@bob can you") && all.contains("@you?") && all.contains("ask @mum (0f0f0000)")
		              && !all.contains("nabs") && !all.contains("bobby") && !all.contains("names/"),
		      qPrintable("those named were not said by this user's names for them: " + all));
		auto *words = n.findChild<QPlainTextEdit *>();
		fzn_name_list *offered = nullptr;
		for (QListWidget *l : n.findChildren<QListWidget *>())
			if (l->accessibleName() == "Members to name")
				offered = static_cast<fzn_name_list *>(l);
		CHECK(words && offered && offered->isHidden(), "members were offered before an @ was typed");
		const auto rows = [offered]() {
			QStringList r;
			for (int i = 0; i < offered->count(); i++)
				r << offered->item(i)->text();
			return offered->isHidden() ? QStringList() : r;
		};
		const auto press = [words](int key) {
			QKeyEvent down(QEvent::KeyPress, key, Qt::NoModifier);
			QApplication::sendEvent(words, &down);
		};
		words->insertPlainText("ask @");
		CHECK(rows() == QStringList({ "bob", "anna", "Anna Berg" }), qPrintable("an @ did not offer the group's members, but " + rows().join(',')));
		app.processEvents();
		CHECK(offered->width() <= 320 && offered->geometry().bottom() < words->geometry().top() && n.width() == 320,
		      "the members offered did not stand over the line at 320 px");
		fzn_test_shot(&n, "conversation_view_naming");
		n.resize(320, 460);
		words->insertPlainText("be");
		CHECK(rows() == QStringList({ "Anna Berg" }), "a member was not found by a later word of the name");
		press(Qt::Key_Return);
		CHECK(n.text() == "ask @Anna Berg " && rows().isEmpty(), "Return did not take the member offered, or sent the line");
		words->insertPlainText("and @an");
		press(Qt::Key_Down);
		press(Qt::Key_Up);
		press(Qt::Key_Escape);
		CHECK(rows().isEmpty() && n.text() == "ask @Anna Berg and @an", "Escape did not put the members away");
		words->insertPlainText("n");
		CHECK(rows().isEmpty(), "members put away came back for the same @");
		words->insertPlainText("a");
		last_add[0] = '\0';
		CHECK(n.send() && strstr(last_add, "@Anna%20Berg%20and%20@anna%20fzn:names/010200040aa2a2") && strstr(last_add, "001305a1a1"),
		      qPrintable(QString("the line did not carry the two it names by their keys: ") + last_add));
		words->insertPlainText("mail me@bob.example");
		last_add[0] = '\0';
		CHECK(rows().isEmpty() && n.send() && !strstr(last_add, "names/"), "an address named a member");
		/* TO WHERE THIS USER IS NAMED, each by a tap: only this group's. */
		n.resize(320, 460);
		CHECK(n.named().isEmpty() || n.named() == "You were named in 1 line" || n.named().startsWith("You were named in"),
		      "the way to where this user is named was said wrongly");
		n.hide();
		crew_read = 0;
		CHECK(n.open("@crew") && crew_read && n.named().startsWith("You were named in 2 line"), qPrintable("the crew's lines that name this user were not counted: " + n.named()));
		/* THOSE THAT NAME THIS USER LET GO: no way to what is not there. */
		const int asked_before = crew_asked;
		crew_on = 4;
		CHECK(n.refresh() && n.named().isEmpty(), qPrintable("a line let go was still said to name this user: " + n.named()));
		crew_on = 1;
		crew_read = 0;
		(void)n.open("bob");
		(void)n.open("@crew");
		crew_asked = asked_before;
		QListWidget *shown = nullptr;
		for (QListWidget *l : n.findChildren<QListWidget *>())
			if (l->count() == n.lines().size() && l != offered)
				shown = l;
		const auto at = [shown]() { return shown && shown->currentItem() ? shown->currentItem()->text() : QString(); };
		CHECK(n.show_named() && at().contains("hi @you") && n.named().startsWith("You were named in 1 line")
		              && n.show_named() && at().contains("@you?") && n.named().isEmpty() && !n.show_named(),
		      "the way did not lead to each line that names this user, oldest first, and then end");
		/* THE ROSTER, asked as it is opened and for each line sent, whose the name
		 * is (sec 2162): not at every key, of which there were some forty. */
		CHECK(crew_asked <= 5, qPrintable(QStringLiteral("the group's roster was asked %1 times").arg(crew_asked)));
		/* WHO HAS READ A LINE AND WHO REACTED, sec 2157, from its menu. */
		crew_on = 2;
		(void)n.open("bob");
		CHECK(n.open("@crew") && n.lines().size() == 3, qPrintable("the crew's later lines were not three: " + n.lines().join('|')));
		fzn_line_people *who = n.people_of_line();
		CHECK(n.line_actions(1).contains("Who has read it") && !n.line_actions(1).contains("Who reacted")
		              && n.line_actions(0).contains("Who reacted") && !n.line_actions(0).contains("Who has read it"),
		      "a line of this user's did not offer who has read it, or another's line who reacted");
		CHECK(n.line_act(1, "Who has read it") && who->opened() && shown->isHidden()
		              && who->rows().value(0) == "bob has read it" && who->rows().value(1) == "anna has read it, by 23:48"
		              && who->rows().value(2).startsWith("1 other(s): not known") && who->rows().value(3) == "wow from bob, 23:51"
		              && who->rows().size() == 4,
		      qPrintable("who has read the line, and who reacted, was said as " + who->rows().join('|')));
		n.show();
		n.resize(320, 460);
		app.processEvents();
		CHECK(n.width() == 320 && who->width() <= 320, "who has read a line did not fit 320 px");
		fzn_test_shot(&n, "conversation_view_people");
		{
			QKeyEvent back(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
			QApplication::sendEvent(who, &back);
		}
		CHECK(!who->opened() && !shown->isHidden(), "Escape did not bring the lines back");
		CHECK(n.line_act(2, "Who has read it") && who->rows().value(0) == "bob has read it, by 23:52" && who->rows().size() == 2
		              && who->rows().value(1).startsWith("2 other(s): not known"),
		      qPrintable("the newer line was said as " + who->rows().join('|')));
		CHECK(n.line_act(0, "Who reacted") && who->rows() == QStringList({ "+1 from you, 23:51" }),
		      qPrintable("who reacted to anna's line was said as " + who->rows().join('|')));
		/* ITS MENU ON A PHONE, sec 2158: the reactions under one entry, and all
		 * of it in 320 by 460. */
		{
			static QStringList top, under;
			static QSize size;

			fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
				QAction *pick = nullptr;
				for (QAction *a : menu->actions()) {
					top << a->text();
					for (QAction *r : a->menu() ? a->menu()->actions() : QList<QAction *>()) {
						under << r->text();
						pick = pick ? pick : r;
					}
				}
				size = menu->sizeHint();
				if (qEnvironmentVariableIsSet("FZN_SHOT_DIR")) {
					menu->resize(size);
					fzn_test_shot(menu, "conversation_line_menu");
				}
				return pick;
			});
			last_add[0] = '\0';
			const QRect row = shown->visualItemRect(shown->item(1));
			CHECK(n.open_line_menu(row.center()) && top.contains("Reply") && top.contains("React") && top.contains("Delete for me")
			              && top.contains("Who has read it") && under == fzn_conversation_view::reactions()
			              && top.filter("React").size() == 1 && top.size() <= 10 && size.width() <= 320 && size.height() <= 460,
			      qPrintable(QStringLiteral("a line's menu is %1 by %2: ").arg(size.width()).arg(size.height()) + top.join('|') + " / " + under.join('|')));
			CHECK(strstr(last_add, "fzn:react/" ID2), "a reaction chosen from the submenu was not sent for that line");
			fzn_menu_set_exec(nullptr);
		}
		CHECK(n.line_act(1, "Who has read it") && who->opened(), "fixture: who has read the line");
		crew_on = 3;
		CHECK(n.refresh() && !who->opened() && !shown->isHidden() && n.lines().size() == 2, "who has read a line stood once it was deleted");
		CHECK(n.open("bob") && !who->opened() && !shown->isHidden(), "who has read a line stood over another conversation");
		n.hide();
		crew_on = 0;
	}

	/* A POLL, sec 2272: on its line, answered, ended and asked. */
	{
		fzn_conversation_view n(node, nullptr);
		fzn_poll_votes *page = n.poll_page();
		fzn_poll_ask *ask = n.poll_ask_page();

		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 5;
		CHECK(n.open("@crew") && n.lines().size() == 2, qPrintable("votes stood as lines of their own: " + n.lines().join('|')));
		CHECK(n.lines().value(0).contains("Poll: Lunch?") && n.lines().value(0).contains("Pizza %2: 1\n")
		              && n.lines().value(0).contains("by the station: 1\n") && n.lines().value(0).contains("2 person(s) voted."),
		      qPrintable("a poll's line was said as " + n.lines().value(0)));
		CHECK(n.lines().value(1).contains("Poll, several answers each: When?") && n.lines().value(1).contains("Nobody has voted yet."),
		      qPrintable("a poll nobody has voted in was said as " + n.lines().value(1)));
		CHECK(!n.lines().join('|').contains("pay") && !n.lines().join('|').contains("edited"), "a poll was said in other words than it was asked in");
		CHECK(n.line_words(0) == "Lunch?\nPizza %2\nThe sushi place by the station", qPrintable("a poll is copied as " + n.line_words(0)));
		CHECK(!n.line_actions(1).contains("Edit") && n.line_actions(1).contains("Vote, or see the votes"),
		      "a poll could be changed under its votes, or not be answered");
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_poll_line");
		n.select_line(0);
		{
			QPushButton *open = nullptr;

			for (QPushButton *b : n.findChildren<QPushButton *>())
				open = b->text() == "Open the poll" && b->isVisible() ? b : open;
			CHECK(open, "a poll chosen did not offer to be opened");
			if (open)
				open->click();
		}
		CHECK(page->opened() && page->said() == "Lunch?|Choose one. 2 person(s) voted." && page->vote_words() == "Vote" && !page->may_vote()
		              && !page->may_end() && page->rows() == QStringList({ "Pizza %2\n1: bob", "The sushi place by the station\n1: anna" }),
		      qPrintable("the poll's page says " + page->said() + "|" + page->rows().join('|')));
		page->tick(0, true);
		CHECK(page->may_vote(), "an answer chosen could not be voted for");
		page->tick(1, true);
		QApplication::processEvents();
		CHECK(n.width() == 320 && page->width() <= 320, "the poll's page did not fit 320 px");
		fzn_test_shot(&n, "conversation_view_poll");
		/* READ AGAIN MEANWHILE, what was ticked stays. */
		last_add[0] = '\0';
		CHECK(n.refresh() && page->opened() && page->may_vote() && !last_add[0], "a reading undid what was ticked, or voted");
		crew_on = 6;
		CHECK(page->vote() && strstr(last_add, "fzn:vote/" ID1 "%202") && !strstr(last_add, "%201,"),
		      qPrintable(QString("one answer of two ticked was sent as ") + last_add));
		CHECK(page->opened() && !page->may_vote() && page->rows().value(1).endsWith("2: you, anna")
		              && n.lines().value(0).contains("station: 2, with yours"),
		      qPrintable("a vote sent was not counted: " + page->rows().join('|')));
		page->tick(1, false);
		CHECK(page->may_vote() && page->vote_words() == "Take back your vote", "a vote could not be taken back");
		page->tick(1, true);
		page->close_it();
		/* ONE'S OWN, of several answers, ended by a second press. */
		CHECK(n.line_act(1, "Vote, or see the votes") && page->may_end() && page->said().startsWith("When?|Choose as many"), "one's own poll did not open");
		page->tick(0, true);
		page->tick(1, true);
		last_add[0] = '\0';
		CHECK(!page->end() && !last_add[0] && page->said().contains("Press again"), "a poll was ended by one press");
		CHECK(page->end() && strstr(last_add, "fzn:poll-end/" ID2), "a poll was not ended by the second press");
		CHECK(page->vote() && strstr(last_add, "fzn:vote/" ID2 "%201%2c2"), qPrintable(QString("several answers were sent as ") + last_add));
		page->close_it();
		/* ENDED, BY WHO ASKED IT ALONE. */
		crew_on = 7;
		CHECK(n.refresh() && !n.lines().value(0).contains("ended"), "a poll was ended by somebody who did not ask it");
		crew_on = 8;
		CHECK(n.refresh() && n.lines().value(0).contains("It has ended.") && n.lines().value(0).contains("Pizza %2: 1\n"),
		      qPrintable("a poll that ended was said as " + n.lines().value(0)));
		CHECK(n.open_poll(QByteArray::fromHex(ID1)) && page->vote_words().isEmpty() && !page->vote() && page->said() == "Lunch?|3 person(s) voted. It has ended.",
		      qPrintable("a poll that ended could be voted in: " + page->said()));
		/* ITS LINE GONE, its page goes. */
		crew_on = 3;
		CHECK(n.refresh() && !page->opened(), "a poll's page stood once its line was deleted");
		/* ASKED, from the button a file is sent by. */
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions())
				if (a->text() == "Ask in a poll")
					return a;
			return nullptr;
		});
		for (QPushButton *b : n.findChildren<QPushButton *>())
			if (b->text() == "Attach")
				b->click();
		fzn_menu_set_exec(nullptr);
		CHECK(ask->opened() && ask->options() == 2, "a poll could not be asked");
		last_add[0] = '\0';
		CHECK(!ask->ask() && ask->said() == "Write a question first.", "a poll of nothing was sent");
		ask->set_question("  Where  to? ");
		ask->set_option(0, "Here");
		CHECK(!ask->ask() && ask->said().contains("two answers") && ask->options() == 2, "a poll of one answer was sent");
		ask->set_option(1, "Here ");
		CHECK(!ask->ask() && ask->said().contains("there twice") && ask->options() == 3, "a poll with an answer twice was sent");
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_poll_ask");
		/* ANOTHER CONVERSATION MEANWHILE: put away, and what was written is kept. */
		CHECK(n.open("bob") && !ask->opened() && n.open("@crew"), "fixture: another conversation");
		n.write_poll();
		ask->set_option(1, "There");
		ask->set_any(true);
		CHECK(!last_add[0] && ask->ask() && strstr(last_add, "message @crew ") && strstr(last_add, "fzn:poll/any%20Where%20to?%0aHere%0aThere"),
		      qPrintable(QString("a poll was asked as ") + last_add));
		CHECK(!ask->opened() && ask->options() == 2, "a poll sent was still being written");
		n.hide();
		crew_on = 0;
	}

	/* A LINE OF SOMEBODY BLOCKED, sec 2293: that there is one, and its words where asked for. */
	{
		fzn_conversation_view n(node, nullptr);
		picture_node people;

		n.answer_binary(picture_node::answer, &people);
		n.answer_binary_here(picture_node::answer, &people);
		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 41;
		CHECK(n.open("@crew") && n.lines().size() == 2 && n.lines().value(0).contains("a foul word"),
		      qPrintable("fixture: a stranger's line: " + n.lines().join('|')));
		people.blocked.insert(QByteArray::fromHex(ZED), "Zed");
		CHECK(n.refresh() && n.lines().value(0).endsWith("A line of somebody you blocked") && !n.lines().value(0).contains("0570")
		              && n.lines().value(1).contains("and more"),
		      qPrintable("lines of one blocked and one not: " + n.lines().join('|')));
		CHECK(n.line_actions(0) == QStringList({ "Show the line", "Unblock Zed" }) && n.line_actions(1).contains("Reply"),
		      qPrintable("a line of one blocked offers " + n.line_actions(0).join('|')));
		n.select_line(0);
		CHECK(n.status() == "Somebody you blocked wrote this." && n.offered() == "Show the line", qPrintable(n.status() + "|" + n.offered()));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_blocked");
		n.resize(320, 460);
		CHECK(n.take_offer() && n.lines().value(0).contains("a foul word") && n.refresh() && n.lines().value(0).contains("a foul word"),
		      qPrintable("a line asked for is not shown: " + n.lines().join('|')));
		n.hide();
		crew_on = 0;
	}

	/* WHOEVER WROTE A GROUP'S LINE, sec 2336: blocked from it, asked first, or asked to be a contact. */
	{
		fzn_conversation_view n(node, nullptr);
		picture_node people;
		const QByteArray zed = QByteArray::fromHex(ZED), bob = QByteArray::fromHex(BOB);

		people.call(zed, "Zed");
		n.answer_binary(picture_node::answer, &people);
		n.answer_binary_here(picture_node::answer, &people);
		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 41;
		CHECK(n.open("@crew") && picture_until([&]() { return n.lines().value(0).contains("~Zed"); }) && n.lines().value(1).contains("bob"),
		      qPrintable("fixture: a stranger's line: " + n.lines().join('|')));
		CHECK(n.line_actions(0).contains("Ask ~Zed to be a contact") && n.line_actions(0).last() == "Block ~Zed",
		      qPrintable("the line of one who is no contact offers " + n.line_actions(0).join('|')));
		CHECK(n.line_actions(1).last() == "Block bob" && !n.line_actions(1).join('|').contains("to be a contact"),
		      qPrintable("a contact's line offers " + n.line_actions(1).join('|')));
		/* ONE WHO IS NO CONTACT: asked first, and hidden once said. */
		CHECK(n.line_act(0, "Block ~Zed") && people.blocked.isEmpty() && n.offered() == "Block"
		              && n.status() == "Block ~Zed? Nothing they ask will reach you, their lines here are not shown, and they are not told.",
		      qPrintable("blocking somebody is asked as " + n.status() + "|" + n.offered()));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_block");
		n.resize(320, 460);
		CHECK(n.take_offer() && people.blocked.contains(zed) && n.status() == "~Zed is blocked, on all your devices. They are not told."
		              && n.lines().value(0).endsWith("A line of somebody you blocked"),
		      qPrintable("one blocked from their line: " + n.status() + "|" + n.lines().join('|')));
		/* AND LET BE, from the line that says so. */
		people.refuses = true;
		CHECK(!n.line_act(0, "Unblock Zed") && n.status().startsWith("Zed is blocked still: "), qPrintable("a refusal was said as " + n.status()));
		people.refuses = false;
		CHECK(n.line_act(0, "Unblock Zed") && people.blocked.isEmpty() && n.status() == "Zed is blocked no more, and may ask to be a contact."
		              && n.lines().value(0).contains("a foul word"),
		      qPrintable("one blocked no more: " + n.status() + "|" + n.lines().join('|')));
		/* A CONTACT: that they are one no longer is said, and it is them by their key. */
		CHECK(n.line_act(1, "Block bob") && people.blocked.isEmpty() && n.status().startsWith("Block bob? They are no longer a contact, "),
		      qPrintable("blocking a contact is asked as " + n.status()));
		CHECK(n.take_offer() && people.blocked.keys() == QList<QByteArray>({ bob }), "a contact was not blocked by their key");
		people.blocked.clear();
		/* TWO CONTACTS OF THAT NAME: nobody is blocked for the other. */
		crew_two_bobs = 1;
		CHECK(!n.line_act(1, "Block bob") && people.blocked.isEmpty() && n.status().startsWith("You have 2 contacts called bob, "),
		      qPrintable("one of two of a name is blocked with " + n.status()));
		crew_two_bobs = 0;
		/* ASKED TO BE A CONTACT, as from the group's own page. */
		fzn_meet_ask *ask = n.meet_page();
		/* WHAT WAS OFFERED of a line goes with the lines the page is over. */
		n.select_line(0);
		CHECK(n.offered() == "Reply", "fixture: a line chosen offers an answer");
		CHECK(n.refresh() && n.line_act(0, "Ask ~Zed to be a contact") && ask->opened() && ask->name() == "Zed"
		              && ask->who().startsWith("~Zed is in crew with you. ") && n.offered().isEmpty(),
		      qPrintable("the page to ask a member says " + ask->who() + "|" + ask->name()));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_member_ask");
		n.resize(320, 460);
		ask->set_self("Ada");
		CHECK(ask->ask() && !ask->opened() && people.member_asked == QByteArray::fromHex(CREW_ID) + zed + QByteArray("\3Zed\3Ada")
		              && people.meet_asked.isEmpty() && n.status().startsWith("Asked Zed to be a contact"),
		      qPrintable("a member was asked as " + QString::fromLatin1(people.member_asked.toHex()) + "|" + n.status()));
		/* OUT OF THE GROUP: nobody knows who a stranger is, and a contact is known still. */
		crew_on = 42;
		CHECK(!n.line_act(0, "Block ~Zed") && n.status().startsWith("~Zed is not in this group any more") && n.offered().isEmpty(),
		      qPrintable("one who left is blocked with " + n.status()));
		CHECK(n.line_act(1, "Block bob") && n.status().startsWith("Block bob? They are no longer a contact"),
		      qPrintable("a contact who left the group could not be blocked: " + n.status()));
		/* A NODE OF BEFORE can block nobody, and offers it nowhere. */
		crew_on = 41;
		people.old = true;
		CHECK(n.refresh() && !n.line_actions(1).contains("Block bob") && n.line_actions(1).contains("Reply"),
		      qPrintable("a node that cannot block offers " + n.line_actions(1).join('|')));
		n.hide();
		crew_on = 0;
	}

	/* WHOM THEY ARE WITH IS CHECKED, sec 2410: in the heading, with what it means under the mouse. */
	{
		fzn_conversation_view n(node, nullptr);
		const auto head = [&n]() {
			for (QLabel *l : n.findChildren<QLabel *>())
				if (l->text().startsWith("With "))
					return l;
			return (QLabel *)nullptr;
		};

		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		crew_on = 1;
		CHECK(n.open("bob") && head() && head()->text() == "With bob" && head()->toolTip().isEmpty() && !n.checked_s(),
		      "one who was not checked is said to be");
		bob_checked = true;
		CHECK(n.refresh() && head()->text() == "With bob (checked)" && n.checked_s() == 1797000000u
		              && head()->toolTip().contains("You compared numbers with bob on 2026-12-1"),
		      qPrintable("one who was checked meanwhile is " + head()->text() + "|" + head()->toolTip()));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_checked");
		CHECK(n.open("@crew") && head()->text() == "With crew (group)" && !n.checked_s(), "a group is said to be checked");
		crew_on = 0;
		bob_checked = false;
		n.hide();
	}

	/* TWO OF ONE NAME IN A GROUP, sec 2411, told apart by their keys: as written, edited, reacted,
	 * voted and blocked. */
	{
		fzn_conversation_view n(node, nullptr);
		picture_node people;
		const QByteArray other = QByteArray::fromHex(ANNA2);

		n.answer_binary(annas_node, &people);
		n.answer_binary_here(annas_node, &people);
		n.set_now(NOW + 400);
		n.resize(320, 460);
		n.show();
		crew_on = 43;
		CHECK(n.open("@crew") && n.lines().size() == 3 && n.lines().value(0).contains("anna (a1a1): from the one")
		              && n.lines().value(1).contains("anna (a2a2): from the other"),
		      qPrintable("two called anna are not told apart: " + n.lines().join('|')));
		/* ONE WHO MADE A KEY that begins as hers does is told from her by more of it. */
		annas_alike = true;
		CHECK(n.refresh() && n.lines().value(0).contains("anna (a1a100): from the one") && n.lines().value(1).contains("anna (a1a1b2): from the other"),
		      qPrintable("one whose key begins as another's reads as her: " + n.lines().join('|')));
		annas_alike = false;
		CHECK(n.refresh(), "fixture: as they were");
		CHECK(!n.lines().join('|').contains("never said") && n.lines().value(0).endsWith("[ha 1, wow 1]"),
		      qPrintable("one of two annas edited the other's line, or reacted for her: " + n.lines().value(0)));
		CHECK(n.lines().value(2).count("anna (") == 1 && n.lines().value(2).contains("yes: 1") && n.lines().value(2).contains("no: 1") && n.open_poll(QByteArray::fromHex(ID3)),
		      qPrintable("a poll two annas voted in is " + n.lines().value(2)));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_two_annas_poll");
		n.resize(320, 460);
		CHECK(n.refresh() && n.line_actions(1).last() == "Block anna (a2a2)" && n.line_act(1, "Block anna (a2a2)")
		              && n.status().startsWith("Block anna (a2a2)? They are no longer a contact, ") && n.offered() == "Block",
		      qPrintable("one of two annas is blocked with " + n.status() + "|" + n.line_actions(1).join('|')));
		CHECK(n.take_offer() && people.blocked.keys() == QList<QByteArray>({ other }),
		      qPrintable("whoever wrote the line was not blocked: " + n.status()));
		CHECK(n.lines().value(0).contains("from the one") && n.lines().value(1).endsWith("A line of somebody you blocked"),
		      qPrintable("with one of two annas blocked: " + n.lines().join('|')));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_two_annas");
		n.resize(320, 460);
		CHECK(n.line_actions(1).contains("Unblock a2a2000000000000") && n.line_act(1, "Unblock a2a2000000000000") && people.blocked.isEmpty(),
		      qPrintable("she could not be let be: " + n.line_actions(1).join('|') + "|" + n.status()));
		n.hide();
		crew_on = 0;
	}

	/* ONE CONTACT INTRODUCED TO ANOTHER, sec 2284: on its line, asked from there, and told. */
	{
		fzn_conversation_view n(node, nullptr);
		picture_node met;
		fzn_meet_pick *pick = n.introduce_page();
		fzn_meet_ask *ask = n.meet_page();

		n.answer_binary(picture_node::answer, &met);
		n.answer_binary_here(picture_node::answer, &met);
		n.set_now(NOW);
		n.resize(320, 460);
		n.show();
		meeting = 1;
		CHECK(n.open("bob") && n.lines().size() == 4 && n.lines().value(1).contains("Introduces Gil H.")
		              && n.lines().value(2).contains("You introduced dan."),
		      qPrintable("who is introduced was said as " + n.lines().join('|')));
		CHECK(n.line_words(1) == "Gil H", qPrintable("somebody introduced is copied as " + n.line_words(1)));
		CHECK(n.line_actions(1).contains("Ask to be a contact") && !n.line_actions(2).contains("Ask to be a contact")
		              && !n.line_actions(2).contains("Edit"),
		      "who was introduced could not be asked, or one's own line could, or be changed");
		n.select_line(1);
		CHECK(n.status() == "Gil H is a contact of theirs, whom you can ask to be yours." && n.offered() == "Ask to be a contact",
		      qPrintable("somebody introduced was offered as " + n.status() + "|" + n.offered()));
		QApplication::processEvents();
		fzn_test_shot(&n, "conversation_view_introduced");
		n.resize(320, 460);
		CHECK(n.take_offer() && ask->opened() && ask->name() == "Gil H" && ask->who().startsWith("bob introduces Gil H."),
		      qPrintable("the page to ask says " + ask->who()));
		QApplication::processEvents();
		CHECK(n.width() == 320 && ask->width() <= 320, "the page to ask did not fit 320 px");
		fzn_test_shot(&n, "conversation_view_introduced_ask");
		n.resize(320, 460);
		ask->set_self("");
		CHECK(!ask->ask() && ask->said().contains("your own name") && met.meet_asked.isEmpty(), "somebody was asked by nobody named");
		ask->set_self(" Ada ");
		ask->set_name(" ");
		CHECK(!ask->ask() && ask->said().contains("what you call them") && met.meet_asked.isEmpty(), "somebody was asked with no name for them");
		ask->set_name("Gil");
		met.refuses = true;
		CHECK(!ask->ask() && ask->opened() && ask->said().startsWith("Gil was not asked: "), qPrintable("a refusal was said as " + ask->said()));
		met.refuses = false;
		met.meet_asked.clear();
		CHECK(ask->ask() && !ask->opened() && met.meet_asked.startsWith(QByteArray::fromHex(BOB ID1)) && met.meet_asked.contains("Gil")
		              && met.meet_asked.contains("Ada") && n.status().startsWith("Asked Gil"),
		      qPrintable("they were asked as " + QString::fromLatin1(met.meet_asked.toHex()) + "|" + n.status()));
		/* ASKED ALREADY, run out, and a contact by now. */
		n.select_line(-1);
		meeting = 2;
		n.select_line(1);
		CHECK(n.status().contains("have not answered yet") && n.offered().isEmpty(), qPrintable("one asked already was offered as " + n.status()));
		n.select_line(-1);
		meeting = 3;
		n.select_line(1);
		CHECK(n.offered() == "Ask to be a contact", "one whose asking ran out could not be asked again");
		/* SENT ON by one who cannot carry the asking: refused; by a contact of theirs, sent. */
		last_add[0] = '\0';
		CHECK(!n.forward(1, "mia") && !last_add[0] && n.status().contains("nobody could ask them through you"),
		      qPrintable("an introduction nobody could ask by was sent on: " + n.status()));
		meeting = 4;
		CHECK(n.forward(1, "mia") && strstr(last_add, "fzn:person/" GIL), qPrintable(QString("a contact of one's own was sent on as ") + last_add));
		n.select_line(-1);
		meeting = 4;
		n.select_line(1);
		CHECK(n.status() == "Gil H is a contact of yours already." && n.offered().isEmpty(), qPrintable("a contact was offered as " + n.status()));
		/* ONE'S OWN INTRODUCING: nobody to themselves, no group. */
		fzn_menu_set_exec([](QMenu *menu, QWidget *, const QPoint &) -> QAction * {
			for (QAction *a : menu->actions())
				if (a->text() == "Introduce a contact...")
					return a;
			return nullptr;
		});
		for (QPushButton *b : n.findChildren<QPushButton *>())
			if (b->text() == "Attach")
				b->click();
		fzn_menu_set_exec(nullptr);
		CHECK(pick->opened() && pick->rows() == QStringList({ "dan", "Gil", "mia" }) && !pick->introduce() && !pick->may_introduce() && pick->said().contains("bob be told of"),
		      qPrintable("to be introduced there were " + pick->rows().join('|') + "|" + pick->said()));
		pick->choose(2);
		QApplication::processEvents();
		CHECK(n.width() == 320 && pick->width() <= 320, "the page to introduce somebody did not fit 320 px");
		fzn_test_shot(&n, "conversation_view_introduce");
		n.resize(320, 460);
		last_add[0] = '\0';
		CHECK(pick->introduce() && !pick->opened() && strstr(last_add, "fzn:person/" MIA "%20mia"),
		      qPrintable(QString("somebody was introduced as ") + last_add));
		/* NOT ONE WHO HAS NOT ANSWERED, sec 2297, whose devices would drop who asks through this user. */
		meeting = 2;
		n.write_introduction();
		CHECK(pick->opened() && pick->rows() == QStringList({ "dan", "mia" }), qPrintable("one who has not answered is introduced: " + pick->rows().join('|')));
		meeting = 4;
		n.write_introduction();
		CHECK(pick->opened() && n.open("@crew") && !pick->opened(), "the page to introduce somebody stood over another conversation");
		n.write_introduction();
		CHECK(!pick->opened(), "somebody could be introduced to a group");
		n.hide();
		meeting = 0;
	}

	/* THEIR PICTURE AT THE HEAD, sec 2225: bob's once it came, none of a group with none, and given to a
	 * host whose own page names the conversation in place of the title. */
	{
		fzn_conversation_view w(node, nullptr);
		picture_node pictures;
		auto *face = w.findChild<QLabel *>("conversation_face");
		int told = 0;
		const auto shown = [&](const QPixmap &pm) {
			const QImage i = pm.toImage();

			return i.isNull() ? QColor() : i.pixelColor(i.width() * 3 / 4, i.height() / 2);
		};

		typing_contacts = 1;
		pictures.add(QByteArray::fromHex(BOB), picture_bytes(QColor(0, 90, 0)));
		w.answer_binary(picture_node::answer, &pictures);
		w.on_face([&told]() { told++; });
		w.resize(320, 480);
		w.show();
		CHECK(w.open("bob") && face && face->isVisible() && face->accessibleName() == "The picture of bob"
		              && shown(face->pixmap(Qt::ReturnByValue)) != QColor(0, 90, 0),
		      "no initial at the head of a conversation");
		CHECK(picture_until([&]() { return shown(face->pixmap(Qt::ReturnByValue)) == QColor(0, 90, 0); }) && told == 1,
		      "bob's picture did not come to the head of his conversation");
		fzn_test_shot(&w, "conversation_view_face");
		{
			const fzn_test_dark dark(true);

			app.processEvents();
			fzn_test_shot(&w, "conversation_view_face_dark");
		}
		app.processEvents();
		w.set_title_shown(false);
		CHECK(!face->isVisible() && shown(w.face(40)) == QColor(0, 90, 0), "with the title hidden a face stood alone, or the host got none");
		w.set_title_shown(true);
		CHECK(face->isVisible() && w.open("uma") && shown(face->pixmap(Qt::ReturnByValue)) != QColor(0, 90, 0), "uma's conversation shows bob");
		CHECK(w.open("@crew") && !face->isVisible() && w.face(40).isNull(), "a group's conversation shows a person");
		/* THE PICTURE AN ADMIN GAVE THE GROUP, sec 2265. */
		crew_on = 1;
		pictures.add(QByteArray::fromHex(CREW_ID), picture_bytes(QColor(120, 0, 0)));
		w.picture_event(QString());
		CHECK(w.open("bob") && w.open("@crew")
		              && picture_until([&]() { return shown(face->pixmap(Qt::ReturnByValue)) == QColor(120, 0, 0); }) && face->isVisible()
		              && shown(w.face(40)) == QColor(120, 0, 0),
		      "a group's picture is not at the head of its conversation");
		/* A CALL OF THE GROUP THAT GOES ON without this user, sec 2350, over its conversation alone,
		 * as it is opened and while it stands open. */
		call_goes_on = 1;
		CHECK(w.open("@crew") && w.call_going()->said() == "A call is under way: 4 in it, 2:05.",
		      qPrintable("a group's call under way was not said over its conversation: " + w.call_going()->said()));
		CHECK(w.open("bob") && w.call_going()->said().isEmpty(), "a group's call was said over another conversation");
		call_goes_on = 0;
		CHECK(w.open("@crew") && w.call_going()->said().isEmpty(), "fixture: no call under way");
		/* NOTHING ELSE NEW in it, which would draw it again. */
		(void)w.watch_now();
		CHECK(!w.watch_now(), "fixture: a conversation where nothing is new");
		call_goes_on = 1;
		CHECK(picture_until([&]() { return !w.call_going()->said().isEmpty(); }), "a call that began while its conversation stood open was not said");
		call_goes_on = 0;
		crew_on = 0;
		typing_contacts = 0;
	}
	/* HEBREW AND ARABIC, sec 2370, in a program that runs to the right and in one that runs to the left. */
	{
		const QString noa = QString::fromUtf8(HEB_NOA), apart = QChar(0x2068) + noa + QChar(0x2069);
		int at = 3;

		CHECK(fzn_own_way("Ann 2?") == "Ann 2?" && fzn_own_way(noa) == apart && fzn_own_way("a: " + noa + "\n  " + noa, &at) == QChar(0x2068) + ("a: " + noa) + QChar(0x2069) + "\n  " + apart && at == 4,
		      "words that run against the program were not set apart, or others were, or a place in them was lost");
		CHECK(fzn_way_of("5: " + noa) == Qt::RightToLeft && fzn_way_of(apart + ": ok?") == Qt::LeftToRight && fzn_way_of("5?") == Qt::LeftToRight,
		      "a paragraph does not run as its own first letter does");
		/* WHAT SOMEBODY TYPED TO TURN THE WORDS AFTER IT turns none, and the letters keep their places:
		 * an override, an isolate begun or ended alone. A pair of isolates stays as it is. */
		{
			const QString rlo(QChar(0x202e)), fsi(QChar(0x2068)), pdi(QChar(0x2069)), none(QChar(0x200b));

			CHECK(fzn_own_way("ok" + rlo + "fdp.exe") == "ok" + none + "fdp.exe" && fzn_own_way("ok" + pdi) == "ok" + none
			              && fzn_own_way("ok" + fsi) == "ok" + none && fzn_own_way(fsi + "ok" + pdi) == fsi + "ok" + pdi
			              && fzn_own_way(fsi + "a\nb" + pdi) == none + "a\nb" + none && fzn_own_way(noa + pdi) == fsi + noa + none + pdi,
			      "a line that turns the words beside it was put among them as it was");
			CHECK(fzn_not_apart(apart + ": ok") == noa + ": ok", "what a name was set apart by stayed");
		}
		/* DRAWN AS A LINE THAT RUNS TO THE LEFT IS, its mark at the left end of it, and beginning at the
		 * right of what stands over it; English as ever. */
		const QFont font = v.font();
		const auto drawn = [&font](const QString &text, Qt::LayoutDirection way, bool by_hand) {
			QImage seen(400, 80, QImage::Format_RGB32);

			seen.fill(Qt::white);
			QPainter p(&seen);
			if (by_hand) {
				fzn_paragraphs laid;

				(void)laid.lay(text, font, 400, {});
				laid.draw(&p, QPointF(0, 0), {});
			} else {
				QTextLayout one(text, font);
				QTextOption how;

				how.setTextDirection(way);
				one.setTextOption(how);
				one.beginLayout();
				QTextLine l = one.createLine();
				l.setLineWidth(400);
				one.endLayout();
				one.draw(&p, QPointF(0, 0));
			}
			p.end();
			/* FROM ITS FIRST INK, wherever it stands. */
			QRect ink;
			for (int y = 0; y < seen.height(); y++)
				for (int x = 0; x < seen.width(); x++)
					if (seen.pixelColor(x, y).lightness() < 128)
						ink |= QRect(x, y, 1, 1);
			return qMakePair(seen.copy(ink), ink);
		};
		const QString asks = QString::fromUtf8("מה שלומך היום?");
		CHECK(drawn(asks, Qt::RightToLeft, false).first != drawn(asks, Qt::LeftToRight, false).first, "fixture: the mark tells the two apart");
		/* AS IT IS OR BY A PART OF A PIXEL ASIDE, which is how it falls where letters are as wide as they
		 * are and not whole pixels: far nearer the one than the other. */
		const auto apart_by = [](const QImage &one, const QImage &other) {
			qint64 by = 0;

			for (int y = 0; y < qMax(one.height(), other.height()); y++)
				for (int x = 0; x < qMax(one.width(), other.width()); x++)
					by += qAbs((one.valid(x, y) ? one.pixelColor(x, y).lightness() : 255) - (other.valid(x, y) ? other.pixelColor(x, y).lightness() : 255));
			return by;
		};
		const QImage laid = drawn(asks, Qt::RightToLeft, true).first;
		CHECK(3 * apart_by(laid, drawn(asks, Qt::RightToLeft, false).first) < apart_by(laid, drawn(asks, Qt::LeftToRight, false).first)
		              && drawn("Hello?", Qt::LeftToRight, true).first == drawn("Hello?", Qt::LeftToRight, false).first,
		      "a line of Hebrew in an English program has its mark at the wrong end");
		{
			fzn_paragraphs laid;
			QImage seen(400, 200, QImage::Format_RGB32);
			const QSizeF size = laid.lay(QString::fromUtf8("אב\nAnd a line of English under it"), font, 400, {});
			int left = 400;

			seen.fill(Qt::white);
			QPainter p(&seen);
			laid.draw(&p, QPointF(0, 0), {});
			p.end();
			for (int y = 0; y < (int)size.height() / 2 - 1; y++)
				for (int x = 0; x < 400; x++)
					if (seen.pixelColor(x, y).lightness() < 128)
						left = qMin(left, x);
			CHECK(left > size.width() / 2 && left < 400, "a line of Hebrew over an English one begins at the left");
		}
		/* A ROW WHOSE WORDS ARE MARKED, drawn by these views and not the style, stays where the rows
		 * beside it are. */
		for (const Qt::LayoutDirection way : { Qt::LeftToRight, Qt::RightToLeft }) {
			QStyleOptionViewItem opt;
			QTextLayout row(QStringLiteral("on my way"), font);

			opt.direction = way;
			(void)fzn_lay_row(row, opt, 400, {});
			CHECK((row.lineAt(0).naturalTextRect().left() > 200) == (way == Qt::RightToLeft), "a row turned round as a word in it was marked");
		}
		for (const bool mirrored : { false, true }) {
			QApplication::setLayoutDirection(mirrored ? Qt::RightToLeft : Qt::LeftToRight);
			fzn_conversation_view w(hebrew_or_none, nullptr);

			w.resize(320, 640);
			w.show();
			CHECK(w.open(noa) && w.bubbles(), "fixture: her conversation is open");
			app.processEvents();
			const QRect his = w.bubble_rect(0), mine = w.bubble_rect(1);
			CHECK(mirrored ? his.right() > 260 && mine.left() < 60 : his.left() < 60 && mine.right() > 240,
			      mirrored ? "in a program that runs to the left the bubbles stand as in one that does not" : "the bubbles changed sides");
			QLabel *title = nullptr;
			for (QLabel *l : w.findChildren<QLabel *>())
				title = l->isVisible() && l->text().contains(noa) ? l : title;
			CHECK(title && title->text() == "With " + apart, "her name was not set apart where the program names her");
			CHECK(title && (title->alignment() & Qt::AlignAbsolute) && !(title->alignment() & Qt::AlignRight) == !mirrored,
			      "the program's own words do not begin where the program does");
			w.set_touch(0);
			CHECK(w.lines().value(0).contains(apart + ": ") && w.lines().value(0).endsWith(QChar(0x2068) + QString::fromUtf8("שלום! מה שלומך?") + QChar(0x2069)),
			      qPrintable("her name and her words are not apart in a row: " + w.lines().value(0)));
			/* COPIED WITHOUT WHAT IT IS SHOWN BY. */
			w.choose_several(0);
			CHECK(w.several_words() == "2023-11-14 23:01 " + noa + ": " + QString::fromUtf8("שלום! מה שלומך?"),
			      qPrintable("a line chosen with others was copied with the marks of its row: " + w.several_words()));
			w.choose_no_more();
			fzn_voice_place place(&w);
			CHECK(!place.isRightToLeft(), "how far a voice message has played runs to the left");
		}
		QApplication::setLayoutDirection(Qt::LeftToRight);
	}
	CHECK(0, "deliberate");
	failures--;
	fzn_test_shot(&v, "conversation_view");
	if (failures) {
		fprintf(stderr, "gui conversation_view_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("gui conversation_view_test: all %d checks passed\n", checks);
	return 0;
}
