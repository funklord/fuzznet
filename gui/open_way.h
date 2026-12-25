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
 * NOTHING THAT WOULD RUN IS OPENED, sec 2038: a desktop's opener runs a
 * launcher (Trinity's and older KDE's run a .desktop file), and elsewhere a
 * script, an AppImage or an .exe under wine. Every Open of a file received
 * or fetched -- the host's way or the desktop's -- asks `fzn_open_runs`
 * first, by the sender's name, the copy's name and the copy's bytes, and a
 * file it names is refused, said, and offered to be saved instead. Share
 * is not refused: it hands the file to an app the person chooses, which
 * does not run it.
 *
 * Header-only, as allow_way.h is: the one way is kept in an inline
 * function's static, shared by every view.
 */
#ifndef FZN_GUI_OPEN_WAY_H
#define FZN_GUI_OPEN_WAY_H

#include <QByteArray>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMimeDatabase>
#include <QMimeType>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QUrl>

#include <functional>
#include <utility>

#include "../wire/drawable.h"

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

/* WHAT OPENING A FILE WOULD RUN, sec 2038, said as a kind ("a launcher",
 * "a program", "a script", "an installer"); empty where it would not.
 * Asked of the name its sender gave (`name`) and of the file at `path`:
 * its own name, its executable bit, the shared MIME database by name and by
 * content -- a type or any type it is a kind of -- and its first bytes,
 * read here as well, since a machine's MIME database may know fewer types.
 * A file that is there and cannot be read is refused, as "a file that
 * could not be looked at"; one that is not there (asked for, not yet
 * written; a phone's content:// target this build cannot read) is judged
 * by its names. And by the desktop's own program for its type (sec 2071):
 * one that runs what it is handed is refused whatever the type. */
inline QString fzn_open_runs_by_name(const QString &name)
{
	/* WINDOWS DROPS A TRAILING DOT OR SPACE, so "setup.exe." runs as an .exe. */
	QString leaf = name.section(QLatin1Char('/'), -1).section(QLatin1Char('\\'), -1).toLower();
	while (leaf.endsWith(QLatin1Char('.')) || leaf.endsWith(QLatin1Char(' ')))
		leaf.chop(1);
	if (leaf.isEmpty())
		return QString();
	/* A NAME THAT HIDES ITS ENDING, sec 2071: "report<U+202E>fdp.xbap" is
	 * drawn as about "reportpabx.pdf", so what it seems to be is not what
	 * opens it. Whatever it ends in, it is not opened. */
	const QByteArray utf8 = leaf.toUtf8();
	if (fzn_text_hides((const unsigned char *)utf8.constData(), (size_t)utf8.size()))
		return QObject::tr("a file whose name hides how it ends");
	const QString ext = leaf.contains(QLatin1Char('.')) ? leaf.section(QLatin1Char('.'), -1) : QString();
	static const QStringList launchers = { QStringLiteral("desktop"), QStringLiteral("kdelnk"),
		                               QStringLiteral("lnk"), QStringLiteral("pif"), QStringLiteral("url") };
	static const QStringList scripts = {
		QStringLiteral("sh"),  QStringLiteral("bash"), QStringLiteral("zsh"), QStringLiteral("csh"),
		QStringLiteral("ksh"), QStringLiteral("bat"),  QStringLiteral("cmd"), QStringLiteral("ps1"),
		QStringLiteral("psm1"), QStringLiteral("vbs"), QStringLiteral("vbe"), QStringLiteral("js"),
		QStringLiteral("jse"), QStringLiteral("wsf"),  QStringLiteral("wsh"), QStringLiteral("hta"),
		QStringLiteral("command"), QStringLiteral("reg")
	};
	/* WHAT WINE STARTS, sec 2071: a desktop with Wine opens an XAML browser
	 * application, a ClickOnce manifest or its reference, and loose XAML by
	 * "wine start" (its wine-extension-*.desktop; fuzzypickles,
	 * 20261225T1436Z); and Java Web Start's launcher, .jnlp, which
	 * fetches a program and runs it (20261225T1506Z). */
	static const QStringList programs = { QStringLiteral("exe"), QStringLiteral("com"), QStringLiteral("scr"),
		                              QStringLiteral("cpl"), QStringLiteral("jar"), QStringLiteral("appimage"),
		                              QStringLiteral("run"), QStringLiteral("bin"), QStringLiteral("app"),
		                              QStringLiteral("xbap"), QStringLiteral("application"),
		                              QStringLiteral("appref-ms"), QStringLiteral("xaml"),
		                              QStringLiteral("jnlp") };
	static const QStringList installers = { QStringLiteral("msi"), QStringLiteral("msp"), QStringLiteral("apk"),
		                                QStringLiteral("deb"), QStringLiteral("rpm"), QStringLiteral("pkg") };
	if (launchers.contains(ext))
		return QObject::tr("a launcher");
	if (scripts.contains(ext))
		return QObject::tr("a script");
	if (programs.contains(ext))
		return QObject::tr("a program");
	if (installers.contains(ext))
		return QObject::tr("an installer");
	return QString();
}

/* A MIME TYPE THAT RUNS, or is a kind of one. */
inline QString fzn_open_runs_by_type(const QMimeType &type)
{
	static const QStringList launchers = { QStringLiteral("application/x-desktop"),
		                               QStringLiteral("application/x-ms-shortcut") };
	static const QStringList installers = {
		QStringLiteral("application/x-msi"),          QStringLiteral("application/x-ole-storage-msi"),
		QStringLiteral("application/vnd.android.package-archive"),
		QStringLiteral("application/vnd.debian.binary-package"), QStringLiteral("application/x-deb"),
		QStringLiteral("application/x-rpm"),          QStringLiteral("application/x-redhat-package-manager")
	};
	static const QStringList programs = {
		QStringLiteral("application/x-executable"),   QStringLiteral("application/x-pie-executable"),
		QStringLiteral("application/x-sharedlib"),    QStringLiteral("application/x-ms-dos-executable"),
		QStringLiteral("application/x-msdownload"),   QStringLiteral("application/x-dosexec"),
		QStringLiteral("application/x-ms-ne-executable"), QStringLiteral("application/x-msdos-program"),
		QStringLiteral("application/java-archive"),   QStringLiteral("application/x-java-archive"),
		QStringLiteral("application/x-appimage"),     QStringLiteral("application/vnd.appimage"),
		QStringLiteral("application/x-iso9660-appimage"), QStringLiteral("application/x-ms-xbap"),
		QStringLiteral("application/x-ms-application"), QStringLiteral("application/xaml+xml"),
		QStringLiteral("application/x-java-jnlp-file")
	};
	static const QStringList scripts = { QStringLiteral("application/x-shellscript"),
		                             QStringLiteral("application/x-bat"), QStringLiteral("application/x-csh") };
	if (!type.isValid())
		return QString();
	QStringList names = type.allAncestors();
	names.prepend(type.name());
	names += type.aliases();
	for (const QString &n : names) {
		/* A TYPE WINE MADE for an ending it opens, sec 2071. */
		if (n.startsWith(QLatin1String("application/x-wine-extension-")))
			return QObject::tr("a program");
		if (launchers.contains(n))
			return QObject::tr("a launcher");
		if (installers.contains(n))
			return QObject::tr("an installer");
		if (scripts.contains(n))
			return QObject::tr("a script");
		/* A TEXT THAT IS A KIND OF PROGRAM is a script: .py, .pl, .rb, .js. */
		if (programs.contains(n))
			return type.inherits(QStringLiteral("text/plain")) ? QObject::tr("a script") : QObject::tr("a program");
	}
	return QString();
}

/* THE DESKTOP'S OWN PROGRAM FOR A TYPE, sec 2071, as xdg-open finds it:
 * the [Default Applications] of each mimeapps.list -- the configuration
 * folders, then the applications folders -- and else the first of each
 * folder's mimeinfo.cache. Its desktop entry's id, and the entry's Exec;
 * empty where the desktop names none. */
struct fzn_open_handler {
	QString id, exec;
};

inline QStringList fzn_open_xdg_dirs(const char *home_var, const char *home_rel, const char *dirs_var,
                                     const char *dirs_default)
{
	QStringList out;
	QString home = qEnvironmentVariable(home_var);
	if (home.isEmpty() && !qEnvironmentVariable("HOME").isEmpty())
		home = qEnvironmentVariable("HOME") + QLatin1Char('/') + QLatin1String(home_rel);
	if (!home.isEmpty())
		out << home;
	QString dirs = qEnvironmentVariable(dirs_var);
	if (dirs.isEmpty())
		dirs = QLatin1String(dirs_default);
	for (const QString &d : dirs.split(QLatin1Char(':'), Qt::SkipEmptyParts))
		out << d;
	return out;
}

/* THE ENTRIES OF ONE KEY of one group of an XDG file, read by hand: a
 * desktop entry's values are not QSettings' (a `;` list, escapes). */
inline QString fzn_open_xdg_value(const QString &file, const QString &group, const QString &key)
{
	QFile f(file);
	if (!f.open(QIODevice::ReadOnly))
		return QString();
	bool in = false;
	while (!f.atEnd()) {
		const QString line = QString::fromUtf8(f.readLine()).trimmed();
		if (line.startsWith(QLatin1Char('['))) {
			in = line == QLatin1Char('[') + group + QLatin1Char(']');
			continue;
		}
		if (!in || line.startsWith(QLatin1Char('#')))
			continue;
		const int eq = line.indexOf(QLatin1Char('='));
		if (eq > 0 && line.left(eq).trimmed() == key)
			return line.mid(eq + 1).trimmed();
	}
	return QString();
}

inline fzn_open_handler fzn_open_default_handler(const QString &type)
{
	fzn_open_handler out;
#if defined(Q_OS_UNIX) && !defined(Q_OS_ANDROID) && !defined(Q_OS_DARWIN)
	const QStringList config = fzn_open_xdg_dirs("XDG_CONFIG_HOME", ".config", "XDG_CONFIG_DIRS", "/etc/xdg");
	QStringList apps;
	for (const QString &d : fzn_open_xdg_dirs("XDG_DATA_HOME", ".local/share", "XDG_DATA_DIRS",
	                                          "/usr/local/share:/usr/share"))
		apps << d + QLatin1String("/applications");
	QStringList lists;
	for (const QString &d : config)
		lists << d + QLatin1String("/mimeapps.list");
	for (const QString &d : apps)
		lists << d + QLatin1String("/mimeapps.list");
	for (const QString &l : lists) {
		const QString ids = fzn_open_xdg_value(l, QStringLiteral("Default Applications"), type);
		out.id = ids.section(QLatin1Char(';'), 0, 0).trimmed();
		if (!out.id.isEmpty())
			break;
	}
	for (int i = 0; out.id.isEmpty() && i < apps.size(); i++)
		out.id = fzn_open_xdg_value(apps[i] + QLatin1String("/mimeinfo.cache"), QStringLiteral("MIME Cache"), type)
		                 .section(QLatin1Char(';'), 0, 0)
		                 .trimmed();
	if (out.id.isEmpty())
		return out;
	/* AN ID WITH A `-` MAY NAME A SUBFOLDER: "wine-extension-x.desktop"
	 * is wine/extension-x.desktop as well as itself. */
	for (const QString &d : apps) {
		QString path = d + QLatin1Char('/') + out.id;
		if (!QFile::exists(path)) {
			QString sub = out.id;
			int at = sub.indexOf(QLatin1Char('-'));
			while (at > 0 && !QFile::exists(path)) {
				sub[at] = QLatin1Char('/');
				path = d + QLatin1Char('/') + sub;
				at = sub.indexOf(QLatin1Char('-'), at + 1);
			}
		}
		if (QFile::exists(path)) {
			out.exec = fzn_open_xdg_value(path, QStringLiteral("Desktop Entry"), QStringLiteral("Exec"));
			break;
		}
	}
#else
	Q_UNUSED(type);
#endif
	return out;
}

/* WHETHER THAT PROGRAM RUNS WHAT IT IS GIVEN, sec 2071: an entry Wine made
 * (wine-extension-*, "wine start"), or one whose command -- past `env` and
 * its settings -- is Wine, Mono, .NET or Java's launcher. A viewer for a
 * type is none of those. */
inline bool fzn_open_handler_runs(const fzn_open_handler &h)
{
	if (h.id.startsWith(QLatin1String("wine-")) || h.id.startsWith(QLatin1String("wine/")))
		return true;
	QStringList words = h.exec.split(QLatin1Char(' '), Qt::SkipEmptyParts);
	while (!words.isEmpty()
	       && (words.first() == QLatin1String("env") || words.first().contains(QLatin1Char('='))))
		words.removeFirst();
	if (words.isEmpty())
		return false;
	QString program = words.first();
	program.remove(QLatin1Char('"'));
	program = program.section(QLatin1Char('/'), -1);
	static const QStringList runners = { QStringLiteral("wine"),      QStringLiteral("wine64"),
		                             QStringLiteral("wine-stable"), QStringLiteral("wine64-stable"),
		                             QStringLiteral("wine-development"), QStringLiteral("wine-staging"),
		                             QStringLiteral("mono"),      QStringLiteral("dotnet"),
		                             QStringLiteral("java"),      QStringLiteral("javaws"),
		                             QStringLiteral("proton") };
	return runners.contains(program) || program.startsWith(QLatin1String("wine"));
}

/* A TYPE THE DESKTOP OPENS WITH SUCH A PROGRAM, said as one; the type and
 * its aliases asked, as xdg-open asks. */
inline QString fzn_open_runs_by_handler(const QMimeType &type)
{
	if (!type.isValid())
		return QString();
	QStringList names = type.aliases();
	names.prepend(type.name());
	for (const QString &n : names)
		if (fzn_open_handler_runs(fzn_open_default_handler(n)))
			return QObject::tr("a program");
	return QString();
}

/* A TYPE A VIEWER READS, by content: a picture, a sound, a film, or a
 * document (PDF, PostScript, the office formats, an e-book, RTF). Plain
 * text is none: with the executable bit a shell runs it. */
inline bool fzn_open_viewed_kind(const QMimeType &type)
{
	if (!type.isValid())
		return false;
	const QString n = type.name();
	if (n.startsWith(QLatin1String("image/")) || n.startsWith(QLatin1String("audio/"))
	    || n.startsWith(QLatin1String("video/")))
		return n != QLatin1String("image/svg+xml");
	static const QStringList documents = {
		QStringLiteral("application/pdf"), QStringLiteral("application/postscript"),
		QStringLiteral("application/msword"), QStringLiteral("application/rtf"),
		QStringLiteral("application/epub+zip"), QStringLiteral("application/vnd.ms-excel"),
		QStringLiteral("application/vnd.ms-powerpoint")
	};
	return documents.contains(n) || n.startsWith(QLatin1String("application/vnd.oasis.opendocument."))
	       || n.startsWith(QLatin1String("application/vnd.openxmlformats-officedocument."));
}

/* THE FIRST BYTES: an ELF or PE program, a #! script, a desktop entry
 * (after a byte-order mark, blank lines and comments), a Windows shortcut,
 * a Debian or RPM package, a zip that is a Java or Android program. */
inline QString fzn_open_runs_by_bytes(const QByteArray &head)
{
	if (head.startsWith("\x7f" "ELF") || head.startsWith("MZ"))
		return QObject::tr("a program");
	if (head.startsWith("#!"))
		return QObject::tr("a script");
	if (head.startsWith(QByteArray("L\0\0\0\x01\x14\x02\0", 8)))
		return QObject::tr("a launcher");
	if (head.startsWith("!<arch>\ndebian-binary") || head.startsWith("\xed\xab\xee\xdb"))
		return QObject::tr("an installer");
	if (head.startsWith("PK\x03\x04") && head.size() >= 30) {
		const QByteArray first = head.mid(30, 20);
		if (first.startsWith("META-INF/") || first.startsWith("AndroidManifest.xml")
		    || first.startsWith("classes.dex"))
			return QObject::tr("a program");
	}
	QByteArray text = head;
	if (text.startsWith("\xef\xbb\xbf"))
		text.remove(0, 3);
	for (const QByteArray &raw : text.split('\n')) {
		const QByteArray line = raw.trimmed();
		if (line.isEmpty() || line.startsWith('#'))
			continue;
		if (line.startsWith("[Desktop Entry]") || line.startsWith("[KDE Desktop Entry]"))
			return QObject::tr("a launcher");
		break;
	}
	return QString();
}

inline QString fzn_open_runs(const QString &path, const QString &name)
{
	QString kind = fzn_open_runs_by_name(name);
	if (!kind.isEmpty())
		return kind;
	const QMimeDatabase mime;
	for (const QMimeType &type : mime.mimeTypesForFileName(name)) {
		kind = fzn_open_runs_by_type(type);
		if (kind.isEmpty())
			kind = fzn_open_runs_by_handler(type);
		if (!kind.isEmpty())
			return kind;
	}
	if (path.isEmpty())
		return QString();
	const QFileInfo info(path);
	if (!path.startsWith(QLatin1String("content:"))) {
		kind = fzn_open_runs_by_name(info.fileName());
		if (!kind.isEmpty())
			return kind;
		for (const QMimeType &type : mime.mimeTypesForFileName(info.fileName())) {
			kind = fzn_open_runs_by_type(type);
			if (kind.isEmpty())
				kind = fzn_open_runs_by_handler(type);
			if (!kind.isEmpty())
				return kind;
		}
		if (!info.exists())
			return QString();
	}
	/* THE EXECUTABLE BIT, judged with what the file is (sec 2071): on a
	 * vfat or NTFS mount every file has it, so taken alone no picture
	 * opened there (fuzzypickles, 20261225T1506Z). */
	const bool exec_bit = !path.startsWith(QLatin1String("content:")) && info.isExecutable() && !info.isDir();
	QFile file(path);
	if (!file.open(QIODevice::ReadOnly))
		return path.startsWith(QLatin1String("content:")) ? QString()
		                                                   : QObject::tr("a file that could not be looked at");
	const QByteArray head = file.read(4096);
	kind = fzn_open_runs_by_bytes(head);
	if (!kind.isEmpty())
		return kind;
	/* WHAT THE DESKTOP'S OPENER WILL TAKE IT FOR: by its name and bytes
	 * both, as xdg-open asks, so its own program is judged too (sec 2071). */
	const QMimeType by_data = mime.mimeTypeForData(head);
	kind = fzn_open_runs_by_type(by_data);
	if (kind.isEmpty())
		kind = fzn_open_runs_by_handler(by_data);
	if (kind.isEmpty() && !path.startsWith(QLatin1String("content:"))) {
		const QMimeType opened = mime.mimeTypeForFile(info);
		kind = fzn_open_runs_by_type(opened);
		if (kind.isEmpty())
			kind = fzn_open_runs_by_handler(opened);
	}
	/* A FILE MARKED TO RUN whose bytes are no picture, sound, film or
	 * document a viewer reads -- plain text included, which a shell runs
	 * as a script -- is a program. */
	if (kind.isEmpty() && exec_bit && !fzn_open_viewed_kind(by_data))
		kind = QObject::tr("a program");
	return kind;
}

/* WHY IT WAS NOT OPENED, in words a person can act on. */
inline QString fzn_open_refused_words(const QString &name, const QString &kind)
{
	return QObject::tr("%1 was not opened: it is %2, and opening it would run it. Save it, and run it yourself "
	                   "only if you trust whoever sent it.")
	        .arg(name, kind);
}

/* The copy at `path` handed on: to the host's way, or to the desktop's
 * opener for Open -- never, for Open, a file `fzn_open_runs` names, which
 * the caller has said before it got here. Whether it was taken. */
inline bool fzn_open_file(int how, const QString &path, const QString &name)
{
	if (how == FZN_OPEN_VIEW && !fzn_open_runs(path, name).isEmpty())
		return false;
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
