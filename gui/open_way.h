/*
 * gui/open_way.h -- a file opened, or shared, by another program: sec 1991.
 *
 * A file somebody sent could be saved and nothing else (fuzzypickles,
 * 20261223T2011Z): to read a PDF a person saved it, left the conversation
 * and found it again in a file manager. A view cannot start the program a
 * phone opens a PDF with, nor its share sheet; the host can -- an Android
 * app hands a file to ACTION_VIEW or ACTION_SEND -- so the host gives one
 * way, `fzn_on_open_file`, and each view offering a file (the conversation,
 * the library) offers Open and Share beside Save. The view gets the file
 * whole, writes a copy of it, private, in a folder of its own, and hands
 * the host that copy and the file's name: the host opens the copy, never
 * the store's own bytes.
 *
 * WITHOUT A HOST'S WAY, Open goes to the desktop's opener (QDesktopServices)
 * and Share is not offered: a desktop has no share sheet to hand a file to.
 *
 * Header-only, as allow_way.h is: the one way is kept in an inline
 * function's static, shared by every view.
 */
#ifndef FZN_GUI_OPEN_WAY_H
#define FZN_GUI_OPEN_WAY_H

#include <QByteArray>
#include <QDesktopServices>
#include <QDir>
#include <QObject>
#include <QString>
#include <QTemporaryDir>
#include <QUrl>

#include <functional>
#include <utility>

/* WHAT IS DONE WITH THE COPY. */
enum fzn_open_how { FZN_OPEN_VIEW = 1, FZN_OPEN_SHARE = 2 };

typedef std::function<bool(int how, const QString &path, const QString &name)> fzn_open_file_fn;

inline fzn_open_file_fn &fzn_open_file_way()
{
	static fzn_open_file_fn way;
	return way;
}

/* THE HOST'S WAY to open or share a copy at `path`, named `name` as its
 * sender named it: whether it was taken. Empty, the default, opens through
 * the desktop and shares nothing. */
inline void fzn_on_open_file(fzn_open_file_fn way) { fzn_open_file_way() = std::move(way); }

/* Whether `how` is offered: Open always, Share where the host gave a way. */
inline bool fzn_can_open_file(int how) { return how == FZN_OPEN_VIEW || static_cast<bool>(fzn_open_file_way()); }

/* The copy at `path` handed on: to the host's way, or to the desktop's
 * opener for Open. Whether it was taken. */
inline bool fzn_open_file(int how, const QString &path, const QString &name)
{
	if (fzn_open_file_way())
		return fzn_open_file_way()(how, path, name);
	return how == FZN_OPEN_VIEW && QDesktopServices::openUrl(QUrl::fromLocalFile(path));
}

/* The words on the entry that offers it. */
inline QString fzn_open_words(int how)
{
	return how == FZN_OPEN_SHARE ? QObject::tr("Share with an app...") : QObject::tr("Open");
}

/* WHERE A COPY OF A FILE GOES, in `dir` (the view's own folder): a folder
 * for the file's root, so two files of one name are two copies, and the
 * name its sender gave it -- a reference's name has no `/` and no leading
 * dot (messages/attachment.h), and anything else is taken to its last part.
 * Empty when `dir` could not be made. */
inline QString fzn_open_copy_path(const QTemporaryDir &dir, const QByteArray &root, const QString &name)
{
	if (!dir.isValid())
		return QString();
	QString leaf = name.section(QLatin1Char('/'), -1).section(QLatin1Char('\\'), -1);
	while (leaf.startsWith(QLatin1Char('.')))
		leaf.remove(0, 1);
	if (leaf.isEmpty())
		leaf = QStringLiteral("file");
	const QString folder = dir.filePath(QString::fromLatin1(root.left(8).toHex()));
	if (!QDir().mkpath(folder))
		return QString();
	return folder + QLatin1Char('/') + leaf;
}

#endif /* FZN_GUI_OPEN_WAY_H */
