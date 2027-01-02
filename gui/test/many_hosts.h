/*
 * AN ESTATE OF HUNDREDS, answered by a test (sec 2355): `many_hosts_n` hosts of this user's beside
 * this one, each a machine of its own, in what a views' node says in words. Every seventh is silent
 * for a day, every fiftieth never answered, every third shares one alarm ("the disk is nearly
 * full"), and every tenth runs an older fuzznet.
 *
 * `many_hosts_asked` counts what was asked, as each line is a connection to a real node.
 */
#ifndef FZN_GUI_TEST_MANY_HOSTS_H
#define FZN_GUI_TEST_MANY_HOSTS_H

#include <QByteArray>
#include <QHash>
#include <QThread>
#include <atomic>

#include <atomic>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int many_hosts_n = 300;
static std::atomic<long> many_hosts_asked{ 0 };
/* ANOTHER ROUND: every host heard so many seconds later. */
static int many_hosts_later;
/* WHAT WAS SET: `HOST KEY` and its value, over what the host said to begin with. */
static QHash<QByteArray, QByteArray> many_hosts_set;
/* A SET REFUSED for the host of this number, -1 for none. */
static int many_hosts_refuses = -1;
/* HOW LONG A MACHINE HELD UP takes to be so, so that there is a while to stop it in. */
static std::atomic<int> many_hosts_slow_ms;
/* THIS HOST SAYS every alarm, each of another machine named at its subject's end, as one that
 * finds others silent does. */
static bool many_hosts_told_of;
/* Whether each has its alarm seen. */
static QHash<QByteArray, bool> many_hosts_seen;
static int many_hosts_alarm_gone = -1; /* whose alarm went since it was listed */

static inline QByteArray many_key(int i)
{
	char k[65];

	snprintf(k, sizeof k, "%016llx%048d", 0x1000000000000000ull + (unsigned long long)i * 0x0123456789abull, i);
	return QByteArray(k, 64);
}

static inline QByteArray many_name(int i)
{
	static const char *const where[] = { "till", "office", "store", "nas", "sign" };
	char n[32];

	snprintf(n, sizeof n, "%s-%03d", where[i % 5], i);
	return QByteArray(n);
}

static inline int many_heard(int i)
{
	return i % 50 == 49 ? -1 : i % 7 == 6 ? 86400 + many_hosts_later : i % 60 + many_hosts_later;
}

static inline int many_index(const QByteArray &key)
{
	const int i = (int)((key.left(16).toULongLong(nullptr, 16) - 0x1000000000000000ull) / 0x0123456789abull);

	return i >= 0 && i <= many_hosts_n && many_key(i).startsWith(key) ? i : -1;
}

static inline size_t many_hosts(void *ctx, const char *line, char *reply, size_t cap)
{
	const QByteArray l(line);
	size_t at = 0;
	int from = 0, i;

	(void)ctx;
	many_hosts_asked++;
	if (l == "get identity")
		return (size_t)snprintf(reply, cap, "ok %s %s\n", many_key(0).constData(), many_key(0).constData());
	if (sscanf(line, "list sibling %d", &from) == 1) {
		at = (size_t)snprintf(reply, cap, "ok %d %d", many_hosts_n, from);
		for (i = from + 1; i <= many_hosts_n && at + 160 < cap && i <= from + 64; i++) {
			const int h = many_heard(i);

			at += (size_t)snprintf(reply + at, cap - at, " %s,10.1.%d.%d:4000,paired,%s,%s", many_key(i).constData(), i / 250, i % 250 + 1,
			                       h < 0 ? "-" : QByteArray::number(h).constData(), many_name(i).constData());
		}
		return at + (size_t)snprintf(reply + at, cap - at, "\n");
	}
	if (l == "list machine") {
		at = (size_t)snprintf(reply, cap, "ok %d", many_hosts_n + 1);
		for (i = 0; i <= many_hosts_n && at + 90 < cap; i++)
			at += (size_t)snprintf(reply + at, cap - at, " %016x,%s", 0x70000000 + i, many_key(i).constData());
		return at + (size_t)snprintf(reply + at, cap - at, "\n");
	}
	if (sscanf(line, "list alarm %d", &from) == 1) {
		int shown = 0, all = 0, n = 0;
		QByteArray rows;

		for (i = 3; i <= many_hosts_n; i += 3, n++) {
			char row[256];

			all++;
			if (n < from || shown >= 6)
				continue;
			shown++;
			if (many_hosts_told_of) {
				snprintf(row, sizeof row, " %.16s,fzn.version.%.16s,warning,%d,0,it%%20cannot%%20be%%20reached%%20by%%20this%%20version", many_key(0).constData(),
				         many_key(i).constData(), 1700000000 + i);
				rows += row;
				continue;
			}
			snprintf(row, sizeof row, " %.16s,diskcfgd.space.root,%s,%d,%d,the%%20disk%%20is%%20%d%%25%%20full", many_key(i).constData(),
			         i == 42 ? "error" : "warning", 1700000000 + i, many_hosts_seen.value(many_key(i).left(16)) ? 1 : 0, 90 + i % 9);
			rows += row;
		}
		return (size_t)snprintf(reply, cap, "ok %d %d %d%s\n", from, shown, from + shown < all ? 1 : 0, rows.constData());
	}
	if (l.startsWith("set alarm ")) {
		if (many_hosts_alarm_gone >= 0 && l.mid(10, 16) == many_key(many_hosts_alarm_gone).left(16))
			return (size_t)snprintf(reply, cap, "error no such alarm\n");
		many_hosts_seen[l.mid(10, 16)] = true;
		return (size_t)snprintf(reply, cap, "ok\n");
	}
	if (l.startsWith("get setting host=") || l.startsWith("set setting host=") || l.startsWith("remove setting host=")) {
		const QList<QByteArray> w = l.mid(l.indexOf("host=") + 5).split(' ');
		const QByteArray host = w.value(0), key = w.value(1);
		QByteArray value;

		i = many_index(host);
		if (!l.startsWith("get")) {
			if (i == many_hosts_refuses)
				return (size_t)snprintf(reply, cap, "error this host may not set it\n");
			many_hosts_set[host + ' ' + key] = l.startsWith("set") ? w.mid(2).join(' ') : QByteArray();
			return (size_t)snprintf(reply, cap, "ok\n");
		}
		if (many_hosts_set.contains(host + ' ' + key))
			value = many_hosts_set.value(host + ' ' + key);
		else if (i >= 0 && key == "host/name")
			value = many_name(i);
		else if (i >= 0 && key == "host/version")
			value = i % 10 == 9 ? "0.58" : "0.60";
		else if (i >= 0 && key == "host/idle-off" && i % 5 == 2)
			value = "1800";
		if (value.isEmpty())
			return (size_t)snprintf(reply, cap, "ok absent\n");
		return (size_t)snprintf(reply, cap, "ok host %s\n", value.replace(' ', "%20").constData());
	}
	if (l.startsWith("get hostup ")) {
		i = many_index(l.mid(11));
		const int h = i <= 0 ? 0 : many_heard(i);

		return h < 0 ? (size_t)snprintf(reply, cap, "ok idle - -\n") : (size_t)snprintf(reply, cap, "ok idle - %d\n", h);
	}
	if (l.startsWith("list hostup"))
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (l.startsWith("add hostup "))
		QThread::msleep((unsigned long)many_hosts_slow_ms);
	if (l.startsWith("set hostup ") || l.startsWith("add hostup ") || l.startsWith("remove hostup "))
		return (size_t)snprintf(reply, cap, "ok\n");
	if (l == "list root")
		return (size_t)snprintf(reply, cap, "ok 1 1 %s,acting\n", many_key(0).constData());
	if (l == "get trusted-k")
		return (size_t)snprintf(reply, cap, "ok 1 1 1 1\n");
	if (l == "list lost 0" || l == "list ring 0")
		return (size_t)snprintf(reply, cap, "ok 0 0 0\n");
	if (l == "list location 0")
		return (size_t)snprintf(reply, cap, "ok 0 0\n");
	return (size_t)snprintf(reply, cap, "unsupported\n");
}

#endif
