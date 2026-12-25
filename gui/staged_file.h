#ifndef FZN_GUI_STAGED_FILE_H
#define FZN_GUI_STAGED_FILE_H

/*
 * A PHONE'S content:// FILES, sec 1532: an Android picker hands back a
 * content:// URI, which this app can open and the node cannot. A path going
 * to the node is staged first -- copied to a private file in this app's
 * cache, which goes with the QTemporaryFile holding it -- and a file the node
 * writes for one is written to a fresh name there and copied out. A plain
 * path passes through untouched. One copy of what the conversation view
 * wrote first (sec 1524) and the library had inline (sec 1493).
 */

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QIODevice>
#include <QStandardPaths>
#include <QString>
#include <QTemporaryFile>

#include <qtkit/qtkit_picked.h>

#include "../wire/drawable.h"

#include <functional>


/* EVERY PATH STAGED AS A PICKED ONE, sec 1537: a test's seam, so a
 * desktop suite walks the phone's path with plain files. Off by default,
 * and nothing but a test sets it. */
inline bool &fzn_stage_forced()
{
	static bool forced = false;
	return forced;
}

inline void fzn_stage_force(bool on) { fzn_stage_forced() = on; }

inline bool fzn_picked_uri(const QString &path)
{
	return fzn_stage_forced() || path.startsWith(QLatin1String("content:"));
}

/* HOW A PICKED NAME IS OPENED WHERE QFile CANNOT, sec 2015: a test's seam,
 * so a desktop suite opens a content:// name QFile refuses as a phone's
 * resolver would. Empty by default, and nothing but a test sets it. */
inline std::function<bool(QFile &, QIODevice::OpenMode)> &fzn_picked_opener()
{
	static std::function<bool(QFile &, QIODevice::OpenMode)> opener;
	return opener;
}

/* A NAME THE PERSON PICKED, OPENED, sec 2015: qtkit_open_picked, which on
 * Android goes by the phone's own resolver where QFile cannot and empties a
 * longer file it writes over (sec 2045) -- and, where that fails for a
 * content:// name, the test's resolver above, which is all this adds. Every
 * picked name is opened through this, read or written: staging a send, a save
 * copied out, a backup, a restore, a sticker pack, a note imported, a file for
 * the library. */
inline bool fzn_open_picked(QFile &file, QIODevice::OpenMode mode)
{
	if (qtkit_open_picked(file, mode))
		return true;
	return file.fileName().startsWith(QLatin1String("content:")) && fzn_picked_opener()
	       && fzn_picked_opener()(file, mode);
}

/* A template for a staged file in this app's cache, the directory made. */
inline QString fzn_staged_template(const char *what)
{
	const QString dir = QStandardPaths::writableLocation(QStandardPaths::CacheLocation);

	QDir().mkpath(dir);
	return dir + QLatin1Char('/') + QLatin1String(what) + QStringLiteral("-XXXXXX");
}

/* Every byte of `from` into `to`, read until the read says the end (0) or
 * fails (-1). Not by atEnd(), which is true of a sequential device, or one
 * whose size nobody says, before its first byte: the copy of a pipe or a
 * cloud provider's file was then empty and said to be whole
 * (fuzzypickles 20261224T2216Z). */
inline bool fzn_copy_whole(QIODevice &from, QIODevice &to)
{
	char chunk[1 << 16];

	for (;;) {
		const qint64 got = from.read(chunk, sizeof chunk);
		if (got == 0)
			return true;
		if (got < 0 || to.write(chunk, got) != got)
			return false;
	}
}

/* THE PATH THE NODE READS for `picked`: itself, or a copy staged in
 * `staged` (made from fzn_staged_template). Empty when it could not be
 * read. */
inline QString fzn_stage_in(const QString &picked, QTemporaryFile &staged)
{
	if (!fzn_picked_uri(picked))
		return picked;
	QFile in(picked);
	if (!fzn_open_picked(in, QIODevice::ReadOnly) || !staged.open() || !fzn_copy_whole(in, staged) || !staged.flush())
		return QString();
	return staged.fileName();
}

/* THE PATH THE NODE WRITES for `where`: itself, or a fresh name in the
 * cache, made and let go so the node finds none there. Empty when none
 * could be made. */
inline QString fzn_stage_out(const QString &where, QTemporaryFile &staged)
{
	/* A FILE THAT IS THERE ALREADY IS STAGED TOO (sec 1569): the node writes
	 * only a new file (O_EXCL), so a save over one a dialog has just offered
	 * to replace was refused -- the ordinary second save. */
	if (!fzn_picked_uri(where) && !QFileInfo::exists(where))
		return where;
	if (!staged.open())
		return QString();
	staged.close();
	/* A FRESH NAME, NOT A FILE (sec 1569): the node refuses to write over
	 * one, and the QTemporaryFile made it to reserve the name -- so every
	 * staged save failed against a real node, and only the suites' nodes,
	 * which write over anything, took it. The name is freed and the
	 * QTemporaryFile still removes what the node writes there. */
	QFile::remove(staged.fileName());
	return staged.fileName();
}

/* THE STAGED COPY COPIED OUT to where it was asked for, when one was made;
 * a path written by the node itself needs nothing. */
inline bool fzn_stage_out_done(const QString &where, const QTemporaryFile &staged)
{
	if (staged.fileName().isEmpty())
		return true;
	QFile in(staged.fileName()), to(where);
	return in.open(QIODevice::ReadOnly) && fzn_open_picked(to, QIODevice::WriteOnly | QIODevice::Truncate)
	       && fzn_copy_whole(in, to) && to.flush();
}

/* WHERE A FILE IS, SAID TO THE PERSON: a path as it is, and a picked
 * content:// address by its name (sec 2015) -- "Saved 2.4 MB to
 * content://com.android.externalstorage.documents/document/primary%3A..."
 * told a phone's person nothing, and ran off the screen. */
inline QString fzn_picked_shown(const QString &path)
{
	return path.startsWith(QLatin1String("content:")) ? qtkit_picked_name(path) : path;
}

/* WHAT DRAWS NOTHING OR TURNS THE WRITING LEFT OUT, sec 2071: a reference
 * refuses a name holding one, and a sender's own file named so -- by
 * whatever made it -- is sent under its name without them, said as the
 * shortened one is. The joiner inside an emoji stays where it joins. */
inline QString fzn_attachment_name_shown(const QString &name)
{
	const QByteArray utf8 = name.toUtf8();
	if (!fzn_text_hides((const unsigned char *)utf8.constData(), (size_t)utf8.size()))
		return name;
	for (int pass = 0; pass < 2; pass++) {
		QString kept;
		for (const char32_t c : name.toUcs4()) {
			const bool emoji = c == 0x200du || (c >= 0xe0020u && c <= 0xe007fu);
			if (!fzn_cp_unseen((uint32_t)c) || (emoji && pass == 0))
				kept += QString::fromUcs4(&c, 1);
		}
		const QByteArray k = kept.toUtf8();
		if (!fzn_text_hides((const unsigned char *)k.constData(), (size_t)k.size()))
			return kept;
	}
	return QString();
}

/* THE NAME A FILE IS SENT UNDER, within the 64 bytes a reference carries
 * (messages/attachment.h): a phone names a photograph past that, and the
 * send was refused as "a name too long?" (fuzzypickles' walk). Shortened
 * here, by the sender's own client and said in what it reports as sent --
 * not cleaned unseen on the way: the end of the stem goes, whole
 * characters at a time, and the extension stays, so the receiver still
 * sees what kind of file it is. A name that fits is as it was. */
inline QString fzn_attachment_name(const QString &given, int max_bytes = 64)
{
	const QString name = fzn_attachment_name_shown(given);
	if (name.toUtf8().size() <= max_bytes)
		return name;
	const int dot = name.lastIndexOf(QLatin1Char('.'));
	/* AN EXTENSION is a short last part after a dot, not the whole name. */
	const QString ext = dot > 0 && name.mid(dot).toUtf8().size() <= 16 ? name.mid(dot) : QString();
	QString stem = ext.isEmpty() ? name : name.left(dot);
	const int room = max_bytes - ext.toUtf8().size();

	while (!stem.isEmpty() && stem.toUtf8().size() > room) {
		stem.chop(1);
		/* NOT HALF A PAIR: a character past the basic plane is two. */
		if (!stem.isEmpty() && stem.back().isHighSurrogate())
			stem.chop(1);
	}
	/* A NAME ENDS IN NO SPACE, and its stem in no dot or space. */
	while (!stem.isEmpty() && (stem.back() == QLatin1Char(' ') || stem.back() == QLatin1Char('.')))
		stem.chop(1);
	return stem.isEmpty() ? name.left(1) + ext : stem + ext;
}

#endif
