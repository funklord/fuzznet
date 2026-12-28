/* What a person is told of clocks that disagree: clock_notice.h, sec 1507. */
#include "clock_notice.h"
#include "count_words.h"
#include "rpc_ask.h"

#include "../wire/level.h"

#include <QDateTime>
#include <QCoreApplication>
#include <QSet>
#include <QStringList>

#include <stdlib.h>
#include <string.h>

static QString tr_(const char *s) { return QCoreApplication::translate("clock_notice", s); }

/* A span in the unit a person reads it in: seconds under two minutes,
 * minutes under two hours, then hours. */
static QString span(quint64 seconds)
{
	if (seconds < 120)
		return tr_("%1 seconds").arg(seconds);
	if (seconds < 2 * 3600)
		return tr_("%1 minutes").arg(seconds / 60);
	return tr_("%1 hours").arg(seconds / 3600);
}

QString fzn_clock_notice_text(const fzn_rpc_clock_estate_t &estate, const fzn_rpc_clock_list_t &rows,
                              const QHash<QByteArray, QString> &names)
{
	if (estate.state == FZN_RPC_CLOCK_WRONG) {
		/* To the nearest second: 899994 ms is fifteen minutes, not fourteen. */
		const quint64 off = (quint64(estate.offset_ms < 0 ? -estate.offset_ms : estate.offset_ms) + 500) / 1000;
		QString text = (estate.offset_ms > 0
		                        ? tr_("This device's clock is %1 behind your other devices' (%2 measured), "
		                              "so nothing it sends them gets through. Set this device's date and time.")
		                        : tr_("This device's clock is %1 ahead of your other devices' (%2 measured), "
		                              "so nothing it sends them gets through. Set this device's date and time."))
		                       .arg(span(off))
		                       .arg(estate.devices);
		if (rows.count > 0)
			text += QLatin1Char(' ') + tr_("Clocks disagree with %1 because of it.").arg(fzn_count_words(rows.count, "device", "devices"));
		return text;
	}
	if (rows.count == 0)
		return QString();
	size_t newest = 0;
	for (size_t i = 1; i < rows.count; i++)
		if (rows.rows[i].at > rows.rows[newest].at)
			newest = i;
	const fzn_rpc_clock_row_t &r = rows.rows[newest];
	const QByteArray key(reinterpret_cast<const char *>(r.key), 32);
	QString who = names.value(key);
	if (who.isEmpty())
		who = tr_("a device (%1)").arg(QString::fromLatin1(key.left(4).toHex()));
	const QString which = r.ahead ? tr_("%1's clock runs ahead of this device's, or this one's behind")
	                              : tr_("%1's clock runs behind this device's, or this one's ahead");
	const QString check = estate.state == FZN_RPC_CLOCK_RIGHT
	                              ? tr_("This device's clock agrees with your other devices', so it is %1's "
	                                    "date and time to set.")
	                                        .arg(who)
	                              : tr_("Check that this device's date and time are right.");
	QString text = tr_("This device's clock and %1's are more than %2 apart, so nothing gets "
	                   "through between them (%3). %4")
	                       .arg(who, span(r.seconds), which.arg(who), check);
	if (rows.count > 1)
		text += QLatin1Char(' ') + tr_("Clocks disagree with %1 too.").arg(fzn_count_words(rows.count - 1, "other device", "other devices"));
	return text;
}

QString fzn_version_notice_text(unsigned speaks, const fzn_rpc_version_row_t *rows, size_t count,
                                const QHash<QByteArray, QString> &names)
{
	size_t which = 0;

	if (!count)
		return QString();
	/* THE NEWEST, then the one heard last. */
	for (size_t i = 1; i < count; i++)
		if (rows[i].speaks > rows[which].speaks
		    || (rows[i].speaks == rows[which].speaks && rows[i].at > rows[which].at))
			which = i;
	const QByteArray key(reinterpret_cast<const char *>(rows[which].key), 32);
	QString who = names.value(key);
	if (who.isEmpty())
		who = tr_("a device (%1)").arg(QString::fromLatin1(key.left(4).toHex()));
	QString text = rows[which].speaks > speaks
	                       ? tr_("%1 runs a newer version than this device, so nothing gets through between "
	                             "them. Update this device.")
	                                 .arg(who)
	                       : tr_("%1 runs an older version than this device, so nothing gets through between "
	                             "them until it is updated there.")
	                                 .arg(who);
	text[0] = text[0].toUpper();
	if (count > 1)
		text += QLatin1Char(' ') + tr_("The same goes for %1 more.").arg(count - 1);
	return text;
}

QString fzn_level_broke_text(unsigned level)
{
	/* THE LEVELS' OWN WORDS (`../wire/level.h`), each marked for translation here, C having no
	 * place that lupdate reads. */
	static const struct {
		const char *said, *shown;
	} WORDS[] = {
		{ "groups", QT_TRANSLATE_NOOP("clock_notice", "groups") },
		{ "shared notes", QT_TRANSLATE_NOOP("clock_notice", "shared notes") },
		{ "what comes after something lost", QT_TRANSLATE_NOOP("clock_notice", "what comes after something lost") },
	};
	const char *broke = fzn_wire_level_broke(level);

	for (const auto &w : WORDS)
		if (broke && !strcmp(w.said, broke))
			return tr_(w.shown);
	return QString();
}

/* WHOSE A ROW IS: its contact, or the device itself where it is this user's own. */
static QByteArray level_whose(const fzn_rpc_level_row_t &r)
{
	const QByteArray whose(reinterpret_cast<const char *>(r.whose), 32);

	return whose == QByteArray(32, '\0') ? QByteArray(reinterpret_cast<const char *>(r.key), 32) : whose;
}

QString fzn_level_notice_text(unsigned mine, const fzn_rpc_level_row_t *rows, size_t count,
                              const QHash<QByteArray, QString> &names)
{
	const auto apart = [mine](const fzn_rpc_level_row_t &r) { return r.level > mine ? r.level - mine : mine - r.level; };
	QSet<QByteArray> people;
	QStringList broke;
	size_t which = 0;

	if (!count)
		return QString();
	/* THE ONE THAT MISSES MOST, then the one heard last. */
	for (size_t i = 0; i < count; i++) {
		people.insert(level_whose(rows[i]));
		if (apart(rows[i]) > apart(rows[which]) || (apart(rows[i]) == apart(rows[which]) && rows[i].at > rows[which].at))
			which = i;
	}
	const fzn_rpc_level_row_t &r = rows[which];
	const QByteArray whose = level_whose(r);
	const bool own = whose == QByteArray(reinterpret_cast<const char *>(r.key), 32);
	QString who = names.value(whose);
	if (who.isEmpty())
		who = tr_("a device (%1)").arg(QString::fromLatin1(whose.left(4).toHex()));
	for (unsigned l = 1; l <= FZN_WIRE_LEVEL; l++)
		/* WHAT IS LOST is said where it is all there is: the node lists no host for it until
		 * something is. */
		if (fzn_wire_level_between(mine, r.level, l) && (l != FZN_WIRE_LEVEL_LOST || broke.isEmpty()))
			broke << fzn_level_broke_text(l);
	/* ONE NEWER THAN THIS BUILD'S WORDS broke what it cannot name. */
	if (!fzn_wire_level_known(mine, r.level))
		broke << (broke.isEmpty() ? tr_("some things") : tr_("other things"));
	QString things = broke.takeFirst();
	while (broke.size() > 1)
		things = tr_("%1, %2").arg(things, broke.takeFirst());
	if (!broke.isEmpty())
		things = tr_("%1 and %2").arg(things, broke.takeFirst());
	QString text = r.level > mine
	                       ? tr_("%1 runs a newer version than this device: %2 may not get through until this device is "
	                             "updated.")
	                                 .arg(who, things)
	               : own ? tr_("%1 runs an older version than this device: %2 may not get through until it is updated.")
	                               .arg(who, things)
	                     : tr_("%1 runs an older version than this device: %2 may not get through until they update it.")
	                               .arg(who, things);
	text[0] = text[0].toUpper();
	if (people.size() > 1)
		text += QLatin1Char(' ') + tr_("Some things may not get through to %1 more.").arg(people.size() - 1);
	return text;
}

QString fzn_backup_notice_text(bool before, const QString &page, const QString &where)
{
	if (!where.isEmpty())
		return before ? tr_("This is your only device, and its last backup is more than three months old. Back it up "
		                    "into a file again, %1.")
		                        .arg(where)
		              : tr_("This is your only device: lose it, and everybody you know here and all you have written "
		                    "is gone. Back it up into a file, %1.")
		                        .arg(where);
	if (!page.isEmpty())
		return before ? tr_("This is your only device, and its last backup is more than three months old. Back it up "
		                    "into a file again, under More choices on the %1 page.")
		                        .arg(page)
		              : tr_("This is your only device: lose it, and everybody you know here and all you have written "
		                    "is gone. Back it up into a file, under More choices on the %1 page.")
		                        .arg(page);
	/* NO PLACE SAID, sec 2016: "under More choices where your devices are
	 * listed" sent a person to a button the host may not have. */
	return before ? tr_("This is your only device, and its last backup is more than three months old. Back it up "
	                    "into a file again.")
	              : tr_("This is your only device: lose it, and everybody you know here and all you have written "
	                    "is gone. Back it up into a file.");
}

QString fzn_spare_notice_text(const QString &page, const QString &where)
{
	if (!where.isEmpty())
		return tr_("Two of your devices are in charge. Were one stolen and made to put the other out, nobody could "
		           "tell which is yours: a spare on paper settles that. Make one %1.")
		        .arg(where);
	if (!page.isEmpty())
		return tr_("Two of your devices are in charge. Were one stolen and made to put the other out, nobody could "
		           "tell which is yours: a spare on paper settles that. Make one under More choices on the %1 page.")
		        .arg(page);
	return tr_("Two of your devices are in charge. Were one stolen and made to put the other out, nobody could tell which "
	           "is yours: a spare on paper settles that. Make one.");
}

QString fzn_clock_notice_signature(const fzn_rpc_clock_estate_t &estate, const fzn_rpc_clock_list_t &rows)
{
	QStringList parts;
	for (size_t i = 0; i < rows.count; i++)
		parts << QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(rows.rows[i].key), 32).toHex())
		                 + (rows.rows[i].ahead ? QStringLiteral("+") : QStringLiteral("-"));
	parts.sort();
	parts.prepend(QString::number(int(estate.state)));
	return parts.join(QLatin1Char(','));
}

bool fzn_clock_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text, QString *signature,
                           unsigned *about, const QString &devices_page, const fzn_notice_where_t &where)
{
	fzn_gui_rpc rpc;
	fzn_rpc_clock_estate_t estate;
	fzn_rpc_clock_list_t rows;
	fzn_rpc_peer_list_resp_t peers;
	QHash<QByteArray, QString> names;
	size_t i;

	unsigned unasked = 0, *const which = about ? about : &unasked;

	*which = 0;
	text->clear();
	signature->clear();
	fzn_gui_rpc_init(&rpc, ask, ask_ctx);
	memset(&estate, 0, sizeof(estate));
	memset(&rows, 0, sizeof(rows));
	memset(&peers, 0, sizeof(peers));
	if (fzn_rpc_clock_get(&rpc.c, &estate) != FZN_RPC_OK || fzn_rpc_clock_list(&rpc.c, &rows) != FZN_RPC_OK) {
		fzn_rpc_clock_list_release(&rows);
		return rpc.c.answered;
	}
	/* WHO EACH KEY IS: a contact by its host's key, a sibling by its own. */
	if (fzn_rpc_peer_list(&rpc.c, &peers) == FZN_RPC_OK)
		for (i = 0; i < peers.count; i++) {
			const QString name = QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len);
			names.insert(QByteArray((const char *)peers.entries[i].host_pubkey, 32), name);
			names.insert(QByteArray((const char *)peers.entries[i].root_pubkey, 32), name);
		}
	const bool somebody = peers.count != 0;
	bool alone = false;
	free(peers.entries);
	{
		auto *siblings = new fzn_gui_siblings;
		if (fzn_gui_sibling_list(&rpc.c, siblings) == FZN_RPC_OK) {
			alone = siblings->count == 0;
			for (i = 0; i < siblings->count; i++)
				names.insert(QByteArray((const char *)siblings->entries[i].host_pubkey, 32),
				             QString::fromUtf8(siblings->entries[i].name, (int)siblings->entries[i].name_len));
		}
		delete siblings;
	}
	*text = fzn_clock_notice_text(estate, rows, names);
	*which |= text->isEmpty() ? 0u : (unsigned)FZN_NOTICE_CLOCK;
	*signature = text->isEmpty() ? QString() : fzn_clock_notice_signature(estate, rows);
	/* SOME THINGS DO NOT GET THROUGH, sec 2167: after what stops everything. */
	{
		fzn_rpc_level_row_t levels[64];
		unsigned mine = 0;
		size_t n = 0;
		if (fzn_rpc_level_list(&rpc.c, &mine, levels, 64u, &n) == FZN_RPC_OK && n) {
			if (n > 64u)
				n = 64u;
			const QString said = fzn_level_notice_text(mine, levels, n, names);
			*which |= (unsigned)FZN_NOTICE_PARTIAL;
			*text = text->isEmpty() ? said : *text + QLatin1Char('\n') + said;
			QStringList parts;
			for (i = 0; i < n; i++)
				parts << QString::fromLatin1(level_whose(levels[i]).toHex()) + QLatin1Char('l')
				                 + QString::number(levels[i].level);
			parts.sort();
			parts.removeDuplicates();
			*signature += QStringLiteral("|l%1,").arg(mine) + parts.join(QLatin1Char(','));
		}
	}
	/* NO OTHER DEVICE HOLDS WHAT THIS ONE DOES, sec 1761, and no file either:
	 * said once there is somebody known here to lose, and last, as nothing
	 * is wrong yet. */
	{
		uint64_t when = 0;
		const qint64 now = QDateTime::currentSecsSinceEpoch();
		if (alone && somebody && fzn_rpc_backup_when(&rpc.c, &when) == FZN_RPC_OK
		    && (!when || now - (qint64)when > 90 * 86400)) {
			const QString said = fzn_backup_notice_text(when != 0, devices_page,
			                                            where ? where(FZN_NOTICE_BACKUP) : QString());
			*which |= (unsigned)FZN_NOTICE_BACKUP;
			*text = text->isEmpty() ? said : *text + QLatin1Char('\n') + said;
			*signature += when ? QStringLiteral("|b90") : QStringLiteral("|b0");
		}
	}
	/* TWO IN CHARGE AND NO SPARE, said once and dismissed for good: the main case meets it as
	 * one line, and never again once it is put away (sec 1862). */
	{
		auto *roots = new fzn_rpc_roots_t;
		fzn_rpc_spare_t spares[8];
		size_t n_spares = 0;
		if (fzn_rpc_roots(&rpc.c, roots) == FZN_RPC_OK && roots->count == 2 && !roots->more
		    && fzn_rpc_spare_list(&rpc.c, spares, sizeof spares / sizeof spares[0], &n_spares) == FZN_RPC_OK && !n_spares) {
			const QString said = fzn_spare_notice_text(devices_page, where ? where(FZN_NOTICE_SPARE) : QString());
			*which |= (unsigned)FZN_NOTICE_SPARE;
			*text = text->isEmpty() ? said : *text + QLatin1Char('\n') + said;
			*signature += QStringLiteral("|s2");
		}
		delete roots;
	}
	{
		/* EVERY ONE, sec 2163: the notice says how many more there are. */
		std::vector<fzn_rpc_version_row_t> ages;
		unsigned speaks = 0;
		(void)fzn_gui_every(ages, [&rpc, &speaks](fzn_rpc_version_row_t *rows, size_t room, size_t *count) {
			return fzn_rpc_version_list(&rpc.c, &speaks, rows, room, count);
		});
		const size_t n = ages.size();
		if (n) {
			const QString said = fzn_version_notice_text(speaks, ages.data(), n, names);
			*which |= (unsigned)FZN_NOTICE_VERSION;
			*text = text->isEmpty() ? said : said + QLatin1Char('\n') + *text;
			QStringList parts;
			for (i = 0; i < n; i++)
				parts << QString::fromLatin1(QByteArray((const char *)ages[i].key, 32).toHex())
				                 + QLatin1Char('v') + QString::number(ages[i].speaks);
			parts.sort();
			*signature += QLatin1Char('|') + parts.join(QLatin1Char(','));
		}
	}
	fzn_rpc_clock_list_release(&rows);
	return true;
}
