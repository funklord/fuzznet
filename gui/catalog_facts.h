/*
 * ALL A VERSION SAYS OF ONE PATH, in words, fuzznet sec 2134: what `fuzznet
 * catalog-list PATH` prints for whoever knows the terms, put for whoever
 * does not. Each fact is a name and its value; the permissions say who may
 * do what, with an access list's mask already applied -- where a path has
 * one the mode's group bits are its mask and not the group's own, so the
 * mode alone would say wrong -- and the kernel's own encodings of access
 * lists and capabilities are read out rather than shown as bytes.
 *
 * Two readings of one path, the version before and after, are set beside
 * each other: a fact that moved says what it was.
 *
 * Header-only, for `catalog_view.cpp` alone: no link rule here or in a
 * consumer's build.
 */
#ifndef FZN_GUI_CATALOG_FACTS_H
#define FZN_GUI_CATALOG_FACTS_H

#include "size_words.h"

extern "C" {
#include "../file_catalog/file_catalog.h"
}

#include <QDateTime>
#include <QList>
#include <QLocale>
#include <QObject>
#include <QString>
#include <QStringList>

#include <stdint.h>
#include <string.h>

struct fzn_catalog_fact {
	QString name, value;
};

/* AN EXTENT OR A PIECE EACH ON A LINE, this many at the most: a file of
 * thousands of holes is said by its first and how many more. */
#define FZN_CATALOG_FACT_LINES 100

/* THE RIGHTS OF ONE of a mode's or an access list's holders, whole phrases,
 * as a sentence built of parts reads wrong in most languages. */
static inline QString fzn_catalog_rights(unsigned rwx, bool folder)
{
	switch (rwx & 7u) {
	case 0: return QObject::tr("no access");
	case 1: return folder ? QObject::tr("may enter it, not list it") : QObject::tr("may run it");
	case 2: return folder ? QObject::tr("may not enter it") : QObject::tr("may write it, not read it");
	case 3: return folder ? QObject::tr("may add to it and remove from it, not list it") : QObject::tr("may write and run it, not read it");
	case 4: return folder ? QObject::tr("may list its names only") : QObject::tr("may read it");
	case 5: return folder ? QObject::tr("may open it") : QObject::tr("may read and run it");
	case 6: return folder ? QObject::tr("may list its names only") : QObject::tr("may read and write it");
	}
	return folder ? QObject::tr("may open it, add to it and remove from it") : QObject::tr("may read, write and run it");
}

static inline QString fzn_catalog_mode(uint32_t mode)
{
	QString s;

	for (int i = 8; i >= 0; i--)
		s += (mode >> i) & 1u ? QLatin1Char("xwr"[i % 3]) : QLatin1Char('-');
	if (mode & 04000u)
		s[2] = QLatin1Char(mode & 0100u ? 's' : 'S');
	if (mode & 02000u)
		s[5] = QLatin1Char(mode & 0010u ? 's' : 'S');
	if (mode & 01000u)
		s[8] = QLatin1Char(mode & 0001u ? 't' : 'T');
	return QStringLiteral("%1 (%2)").arg(s).arg(mode, 4, 8, QLatin1Char('0'));
}

/* A POSIX ACCESS LIST as the kernel gives it: a version, then eight bytes an
 * entry -- what it is for, its rights, and whose. */
struct fzn_catalog_acl {
	struct entry {
		unsigned tag, perm;
		uint32_t id;
	};
	QList<entry> all;
	unsigned mask = 7u;
	bool read = false;

	enum { USER_OWNER = 1, USER = 2, GROUP_OWNER = 4, GROUP = 8, MASK = 16, OTHER = 32 };
};

static inline uint32_t fzn_catalog_le(const uint8_t *p, int n)
{
	uint32_t v = 0;

	for (int i = 0; i < n; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

static inline fzn_catalog_acl fzn_catalog_acl_of(const uint8_t *p, size_t len)
{
	fzn_catalog_acl a;

	if (len < 4u || (len - 4u) % 8u || fzn_catalog_le(p, 4) != 2u)
		return a;
	a.read = true;
	for (size_t at = 4; at < len; at += 8u) {
		const fzn_catalog_acl::entry e = { fzn_catalog_le(p + at, 2), fzn_catalog_le(p + at + 2, 2),
			                           fzn_catalog_le(p + at + 4, 4) };

		if (e.tag == fzn_catalog_acl::MASK)
			a.mask = e.perm;
		a.all.append(e);
	}
	return a;
}

/* ONE ENTRY'S HOLDER AND RIGHTS, the mask applied where it applies. The
 * named holders are numbers: the version keeps no names for them, and this
 * machine's may be another's. */
static inline QString fzn_catalog_acl_words(const fzn_catalog_acl &a, const fzn_catalog_acl::entry &e, bool folder)
{
	const bool masked = e.tag == fzn_catalog_acl::USER || e.tag == fzn_catalog_acl::GROUP || e.tag == fzn_catalog_acl::GROUP_OWNER;
	const QString may = fzn_catalog_rights(masked ? e.perm & a.mask : e.perm, folder);

	switch (e.tag) {
	case fzn_catalog_acl::USER_OWNER: return QObject::tr("the owner: %1").arg(may);
	case fzn_catalog_acl::USER: return QObject::tr("user %1: %2").arg(e.id).arg(may);
	case fzn_catalog_acl::GROUP_OWNER: return QObject::tr("its group: %1").arg(may);
	case fzn_catalog_acl::GROUP: return QObject::tr("group %1: %2").arg(e.id).arg(may);
	case fzn_catalog_acl::OTHER: return QObject::tr("everyone else: %1").arg(may);
	}
	return QString();
}

/* THE CAPABILITIES A PROGRAM IS GIVEN, by the names capabilities(7) uses. */
static inline QString fzn_catalog_capabilities(const uint8_t *p, size_t len)
{
	static const char *const NAMES[] = { "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
		                             "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
		                             "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
		                             "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
		                             "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
		                             "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore" };
	uint64_t permitted;
	QStringList out;

	if (len < 12u)
		return QString();
	permitted = fzn_catalog_le(p + 4, 4);
	if (len >= 20u)
		permitted |= (uint64_t)fzn_catalog_le(p + 12, 4) << 32;
	for (unsigned i = 0; i < 64u; i++)
		if ((permitted >> i) & 1u)
			out << (i < sizeof(NAMES) / sizeof(NAMES[0]) ? QStringLiteral("cap_") + QLatin1String(NAMES[i]) : QString::number(i));
	return out.join(QStringLiteral(", "));
}

/* AN ATTRIBUTE'S VALUE: text where it is text, a NUL ending it left out,
 * else its bytes. */
static inline QString fzn_catalog_value(const uint8_t *p, size_t len)
{
	const size_t text_len = len && !p[len - 1u] ? len - 1u : len;
	const QString text = QString::fromUtf8((const char *)p, (qsizetype)text_len);
	bool plain = text.toUtf8() == QByteArray((const char *)p, (qsizetype)text_len);

	if (!len)
		return QObject::tr("(empty)");
	for (const QChar c : text)
		plain = plain && (c.isPrint() || c == QLatin1Char('\n') || c == QLatin1Char('\t'));
	if (plain)
		return text;
	const QByteArray hex = QByteArray((const char *)p, (qsizetype)(len < 256u ? len : 256u)).toHex(' ');
	return len > 256u ? QObject::tr("%1 ... (%2 bytes)").arg(QString::fromLatin1(hex)).arg((qulonglong)len) : QString::fromLatin1(hex);
}

static inline QString fzn_catalog_flags(uint32_t flags)
{
	static const struct {
		uint32_t bit;
		const char *word;
	} WORDS[] = {
		{ 0x10u, QT_TRANSLATE_NOOP("QObject", "nobody may change it (i)") },
		{ 0x20u, QT_TRANSLATE_NOOP("QObject", "only to be added to (a)") },
		{ 0x01u, QT_TRANSLATE_NOOP("QObject", "wiped when removed (s)") },
		{ 0x02u, QT_TRANSLATE_NOOP("QObject", "may be brought back when removed (u)") },
		{ 0x04u, QT_TRANSLATE_NOOP("QObject", "compressed (c)") },
		{ 0x08u, QT_TRANSLATE_NOOP("QObject", "written at once (S)") },
		{ 0x40u, QT_TRANSLATE_NOOP("QObject", "left out by dump (d)") },
		{ 0x80u, QT_TRANSLATE_NOOP("QObject", "its reading leaves no time (A)") },
		{ 0x400u, QT_TRANSLATE_NOOP("QObject", "not compressed (m)") },
		{ 0x800u, QT_TRANSLATE_NOOP("QObject", "encrypted by the filesystem (E)") },
		{ 0x1000u, QT_TRANSLATE_NOOP("QObject", "a folder kept by an index (I)") },
		{ 0x4000u, QT_TRANSLATE_NOOP("QObject", "its bytes journalled (j)") },
		{ 0x8000u, QT_TRANSLATE_NOOP("QObject", "its tail not merged (t)") },
		{ 0x10000u, QT_TRANSLATE_NOOP("QObject", "a folder's changes written at once (D)") },
		{ 0x20000u, QT_TRANSLATE_NOOP("QObject", "a top of folders (T)") },
		{ 0x80000u, QT_TRANSLATE_NOOP("QObject", "kept in extents (e)") },
		{ 0x100000u, QT_TRANSLATE_NOOP("QObject", "checked by the filesystem (V)") },
		{ 0x800000u, QT_TRANSLATE_NOOP("QObject", "written in place (C)") },
		{ 0x2000000u, QT_TRANSLATE_NOOP("QObject", "read past the cache (x)") },
		{ 0x20000000u, QT_TRANSLATE_NOOP("QObject", "its project given on (P)") },
		{ 0x40000000u, QT_TRANSLATE_NOOP("QObject", "names in either case (F)") },
	};
	QStringList out;

	for (const auto &w : WORDS)
		if (flags & w.bit) {
			out << QObject::tr(w.word);
			flags &= ~w.bit;
		}
	if (flags)
		out << QStringLiteral("0x%1").arg(flags, 0, 16);
	return out.isEmpty() ? QObject::tr("none") : out.join(QLatin1Char('\n'));
}

static inline QString fzn_catalog_time(const fzn_file_catalog_time_t &t)
{
	const QDateTime when = QDateTime::fromSecsSinceEpoch(t.s);

	return QStringLiteral("%1 %2.%3")
	        .arg(QLocale().toString(when.date(), QLocale::ShortFormat), when.toString(QStringLiteral("HH:mm:ss")))
	        .arg(t.ns, 9, 10, QLatin1Char('0'));
}

static inline QString fzn_catalog_exact(uint64_t n)
{
	return n < 1024u ? fzn_size_words(n) : QObject::tr("%1 (%2 bytes)").arg(fzn_size_words(n), QLocale().toString((qulonglong)n));
}

/* LINES, the first FZN_CATALOG_FACT_LINES and how many more. */
static inline QString fzn_catalog_lines(QStringList lines, size_t of)
{
	if (of > (size_t)lines.size())
		lines << QObject::tr("and %n more", nullptr, (int)(of - (size_t)lines.size()));
	return lines.join(QLatin1Char('\n'));
}

/* A PATH'S EVERY FACT but its name; `type` is the word the view's rows use. */
static inline QList<fzn_catalog_fact> fzn_catalog_facts(const fzn_file_catalog_entry_t *e, const QString &type)
{
	const bool folder = e->type == FZN_FILE_CATALOG_DIRECTORY, link = e->type == FZN_FILE_CATALOG_SYMLINK;
	QList<fzn_catalog_fact> out;
	fzn_catalog_acl access, given;
	unsigned group = e->mode >> 3;
	QStringList also, attributes;

	out.append({ QObject::tr("Type"), e->mount ? QObject::tr("%1, where another filesystem is mounted; what is in it is not kept").arg(type) : type });
	if (link)
		out.append({ QObject::tr("Points to"), QString::fromUtf8(e->target, (qsizetype)e->target_len) });
	if (e->type == FZN_FILE_CATALOG_CHAR_DEVICE || e->type == FZN_FILE_CATALOG_BLOCK_DEVICE)
		out.append({ QObject::tr("Device"), QStringLiteral("%1:%2").arg(e->rdev_major).arg(e->rdev_minor) });
	if (e->type == FZN_FILE_CATALOG_REGULAR)
		out.append({ QObject::tr("Size"), fzn_catalog_exact(e->size) });
	for (size_t i = 0; i < e->n_xattrs; i++) {
		const fzn_file_catalog_xattr_t &x = e->xattrs[i];
		const QString name = QString::fromUtf8(x.name);

		if (name == QLatin1String("system.posix_acl_access") && (access = fzn_catalog_acl_of(x.value, x.value_len)).read)
			continue;
		if (name == QLatin1String("system.posix_acl_default") && (given = fzn_catalog_acl_of(x.value, x.value_len)).read)
			continue;
		if (name == QLatin1String("security.capability") && !fzn_catalog_capabilities(x.value, x.value_len).isEmpty()) {
			out.append({ QObject::tr("Allowed when run"), fzn_catalog_capabilities(x.value, x.value_len) });
			continue;
		}
		attributes << QStringLiteral("%1 = %2").arg(name, fzn_catalog_value(x.value, x.value_len));
	}
	for (const auto &a : std::as_const(access.all)) {
		if (a.tag == fzn_catalog_acl::GROUP_OWNER)
			group = a.perm & access.mask;
		if (a.tag == fzn_catalog_acl::USER || a.tag == fzn_catalog_acl::GROUP)
			also << fzn_catalog_acl_words(access, a, folder);
	}
	{
		const QString user = e->user[0] ? QStringLiteral("%1 (%2)").arg(QString::fromUtf8(e->user)).arg(e->uid) : QString::number(e->uid),
		              of = e->group[0] ? QStringLiteral("%1 (%2)").arg(QString::fromUtf8(e->group)).arg(e->gid) : QString::number(e->gid);

		/* A SYMLINK'S OWN MODE means nothing: what it points to decides. */
		out.append({ QObject::tr("Owner"), link ? user : QStringLiteral("%1: %2").arg(user, fzn_catalog_rights(e->mode >> 6, folder)) });
		out.append({ QObject::tr("Group"), link ? of : QStringLiteral("%1: %2").arg(of, fzn_catalog_rights(group, folder)) });
	}
	if (!also.isEmpty())
		out.append({ QObject::tr("Also"), also.join(QLatin1Char('\n')) });
	if (!link) {
		QStringList mode(fzn_catalog_mode(e->mode));

		out.append({ QObject::tr("Everyone else"), fzn_catalog_rights(e->mode, folder) });
		if (e->mode & 04000u)
			mode << (folder ? QObject::tr("the owner's mark is set, which means nothing here") : QObject::tr("runs as its owner, whoever starts it"));
		if (e->mode & 02000u)
			mode << (folder ? QObject::tr("what is made in it takes its group") : QObject::tr("runs as its group, whoever starts it"));
		if (e->mode & 01000u)
			mode << (folder ? QObject::tr("only its owner and a file's own may remove that file") : QObject::tr("the sticky mark is set"));
		out.append({ QObject::tr("Mode"), mode.join(QLatin1Char('\n')) });
	}
	if (given.read) {
		QStringList lines;

		for (const auto &a : std::as_const(given.all))
			if (a.tag != fzn_catalog_acl::MASK)
				lines << fzn_catalog_acl_words(given, a, false);
		out.append({ QObject::tr("What is made in it"), lines.join(QLatin1Char('\n')) });
	}
	out.append({ QObject::tr("Modified"), fzn_catalog_time(e->mtime) });
	out.append({ QObject::tr("Last read"), fzn_catalog_time(e->atime) });
	out.append({ QObject::tr("Attributes changed"), fzn_catalog_time(e->ctime) });
	if (e->birth_known)
		out.append({ QObject::tr("Made"), fzn_catalog_time(e->birth) });
	if (!attributes.isEmpty())
		out.append({ QObject::tr("Extended attributes"), attributes.join(QLatin1Char('\n')) });
	if (e->flags_known)
		out.append({ QObject::tr("Flags"), fzn_catalog_flags(e->flags) });
	if (e->nlink > 1u && !folder)
		out.append({ QObject::tr("Names"), QObject::tr("%n name(s) of one file (hard links)", nullptr, (int)e->nlink) });
	out.append({ QObject::tr("Inode"), QString::number(e->inode) });
	if (e->type == FZN_FILE_CATALOG_REGULAR && e->size) {
		QStringList lines;

		switch (e->content) {
		case FZN_FILE_CATALOG_CONTENT_PRESENT: lines << QObject::tr("kept with the version"); break;
		case FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY: lines << QObject::tr("only their digest kept: they cannot be restored"); break;
		case FZN_FILE_CATALOG_CONTENT_UNREAD: lines << QObject::tr("could not be read, so they are not kept"); break;
		case FZN_FILE_CATALOG_CONTENT_NONE: lines << QObject::tr("none: the file is all one hole"); break;
		}
		out.append({ QObject::tr("Its bytes"), lines.join(QLatin1Char('\n')) });
		lines.clear();
		if (e->sparse) {
			for (size_t i = 0; i < e->n_extents && i < FZN_CATALOG_FACT_LINES; i++)
				lines << QObject::tr("%1 from byte %2")
				                 .arg(fzn_size_words(e->extents[i].length), QLocale().toString((qulonglong)e->extents[i].offset));
			out.append({ QObject::tr("Data between holes"), e->n_extents ? fzn_catalog_lines(lines, e->n_extents) : QObject::tr("none") });
		}
		lines.clear();
		for (size_t i = 0; i < e->n_pieces && i < FZN_CATALOG_FACT_LINES; i++) {
			const QString hex = QString::fromLatin1(QByteArray((const char *)e->pieces[i].digest, 32).toHex());

			lines << (e->n_pieces == 1u ? hex : QObject::tr("%1 of %2").arg(hex, fzn_size_words(e->pieces[i].length)));
		}
		if (e->n_pieces)
			out.append({ QObject::tr("Digest"), fzn_catalog_lines(lines, e->n_pieces) });
	}
	return out;
}

/* THE PATH AS IT IS, each fact that moved saying what it was before. */
static inline QList<fzn_catalog_fact> fzn_catalog_moved(const QList<fzn_catalog_fact> &was, QList<fzn_catalog_fact> now)
{
	for (auto &f : now) {
		bool had = false;

		for (const auto &w : was)
			if (w.name == f.name) {
				had = true;
				if (w.value != f.value)
					f.value = QObject::tr("%1\nbefore: %2").arg(f.value, w.value);
			}
		if (!had)
			f.value = QObject::tr("%1\nbefore: none").arg(f.value);
	}
	for (int i = 0; i < was.size(); i++) {
		bool has = false;

		for (const auto &f : std::as_const(now))
			has = has || f.name == was[i].name;
		if (!has)
			now.insert(qMin<qsizetype>(i, now.size()), { was[i].name, QObject::tr("none\nbefore: %1").arg(was[i].value) });
	}
	return now;
}

#endif /* FZN_GUI_CATALOG_FACTS_H */
