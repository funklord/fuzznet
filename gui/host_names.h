/*
 * gui/host_names.h -- what a view calls a host it is given by its key,
 * sec 1803.
 *
 * Reports name hosts by the first 16 hex digits of their keys -- who saw
 * this host where, which host forked a setting -- and a view printed those
 * digits where the person knows the host as a device of theirs or a
 * contact. fzn_host_names reads this device, this estate's others by their
 * names and each contact's hosts by the contact's name, once a refresh: a
 * host it cannot name keeps its digits.
 *
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_HOST_NAMES_H
#define FZN_GUI_HOST_NAMES_H

#include "own_way.h"
#include "../local/rpc.h"
#include "../local/rpc_err.h"
#include "rpc_ask.h" /* fzn_gui_sibling_list */

#include <QByteArray>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QString>
#include <QStringList>

#include <array>
#include <vector>

#include <stdlib.h>
#include <string.h>

/* 16 lower-case hex digits to a person's name for the host, for the keys in
 * `wanted` (16 hex digits or more each): this device and its siblings at
 * one ask each, then each contact's hosts at one ask a contact, stopping
 * once every key wanted is named -- a view refreshing every two seconds
 * asks nothing more of a node with nothing to name. */
inline QHash<QString, QString> fzn_host_names(fzn_rpc_t *c, const QStringList &wanted)
{
	QSet<QString> left;

	for (const QString &k : wanted)
		left.insert(k.left(16).toLower());
	if (left.isEmpty())
		return {};
	QHash<QString, QString> out;
	char self[1][17];
	size_t n_self = 0;

	if (fzn_rpc_contact_hosts(c, "", 0, self, 1, &n_self) == FZN_RPC_OK && n_self)
		out.insert(QString::fromLatin1(self[0]).toLower(), QObject::tr("this device"));
	auto named_all = [&out, &left]() {
		for (const QString &k : left)
			if (!out.contains(k))
				return false;
		return true;
	};
	auto *siblings = new fzn_gui_siblings;

	if (fzn_gui_sibling_list(c, siblings) == FZN_RPC_OK)
		for (size_t i = 0; i < siblings->count; i++)
			if (siblings->entries[i].name_len)
				out.insert(QString::fromLatin1(QByteArray((const char *)siblings->entries[i].host_pubkey, 8).toHex()),
				           QString::fromUtf8(siblings->entries[i].name, (int)siblings->entries[i].name_len));
	delete siblings;
	if (named_all())
		return out;
	fzn_rpc_peer_list_resp_t peers;

	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count && !named_all(); i++) {
			std::vector<std::array<char, 17>> hosts(16);
			size_t n = 0;
			int rc = FZN_RPC_ERR_NO_PEER;
			const QString name = QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len);

			/* AS MANY AS THE CONTACT HAS, told and asked again with room (sec 1825). */
			while (peers.entries[i].name_len
			       && (rc = fzn_rpc_contact_hosts(c, peers.entries[i].name, peers.entries[i].name_len,
			                                      reinterpret_cast<char(*)[17]>(hosts.data()), hosts.size(), &n))
			                  == FZN_RPC_ERR_BUFFER_TOO_SMALL)
				hosts.resize(n);
			if (rc != FZN_RPC_OK)
				continue;
			for (size_t k = 0; k < n; k++)
				out.insert(QString::fromLatin1(hosts[k].data()).toLower(), QObject::tr("%1's device").arg(fzn_own_way(name)));
		}
	fzn_rpc_peer_list_release(&peers);
	return out;
}

/* `key`, 16 hex digits or more, as `names` call it: the name, with its first
 * digits after it where another host has the same, so two hosts of one contact
 * stay apart (sec 2198: "NAS (6bf9e076)" in a house with one NAS was a number to
 * wonder at); the digits alone where it has no name. */
inline QString fzn_host_named(const QHash<QString, QString> &names, const QString &key)
{
	const QString name = names.value(key.left(16).toLower());

	if (name.isEmpty())
		return key;
	return names.keys(name).size() > 1 ? QStringLiteral("%1 (%2)").arg(name, key.left(8)) : name;
}

#endif
