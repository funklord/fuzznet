/*
 * gui/own_address_row.h -- where this device is reached, offered where an act was refused
 * for want of it, sec 2208.
 *
 * A card, a code for another device and a device that lets itself be found all carry the
 * address others reach this one at, and a new device has none set. The contacts view offered
 * one where a card was asked for (secs 1539, 1561) and nowhere else: on a person's first day
 * "this host has no net/address to invite to" stood under Make a code, and adding a friend by
 * their card was refused with nothing to press.
 *
 * The addresses its peers see it at, then this machine's own on the node's port, best first
 * (net/own_address.h), and one typed. The view says what for, and does the refused act again
 * once one is written. Header-only, so a view's test links net/own_address.o and nothing more.
 */
#ifndef FZN_GUI_OWN_ADDRESS_ROW_H
#define FZN_GUI_OWN_ADDRESS_ROW_H

#include "combo.h"
#include "compact.h"
#include "rpc_ask.h"

#include <QHBoxLayout>
#include <QPushButton>
#include <QStringList>
#include <QWidget>

#include <functional>

#include <string.h>

extern "C" {
#include "../net/own_address.h"
}

class fzn_own_address_row : public QWidget {
public:
	/* `taken` is handed the text chosen or typed, as the button is pressed. */
	fzn_own_address_row(fzn_gui_rpc *rpc, std::function<void(const QString &typed)> taken, QWidget *parent)
	    : QWidget(parent), m_rpc(rpc), m_address(new fzn_combo_box(this))
	{
		auto *use = new QPushButton(QObject::tr("Use it"), this);
		auto *row = new QHBoxLayout(this);

		m_address->setAccessibleName(QObject::tr("Where this device is reached"));
		m_address->setEditable(true);
		use->setAccessibleName(QObject::tr("Use this address"));
		fzn_no_margins(row);
		row->addWidget(m_address, 1);
		row->addWidget(use);
		connect(use, &QPushButton::clicked, [this, taken]() { taken(m_address->currentText()); });
		hide();
	}

	/* WHETHER A REFUSAL IS FOR WANT OF AN ADDRESS, as the node words it: "this host has no
	 * address" of a card, "no net/address to invite to" of a code. */
	static bool wanted(const QString &refusal)
	{
		return refusal.contains(QStringLiteral("no address")) || refusal.contains(QStringLiteral("no net/address"));
	}

	/* THE ADDRESSES OFFERED, read now, and what to say under `lead`, the view's own words
	 * for what needs one. */
	QString offer(const QString &lead)
	{
		fill(QString());
		show();
		return lead + QLatin1Char(' ')
		       + (m_address->count()
		                  ? QObject::tr("The address shown is likely this device's: press Use it, or type another as HOST:PORT.")
		                  : QObject::tr("None was found, as this device is on no network: join one and try again, or type it as HOST:PORT."));
	}

	/* AN ADDRESS THIS DEVICE HAS LEFT, in what was just made: set at home and carried to
	 * another network, or restored from a backup on a new phone. The ones it has now are
	 * offered, and that is said; otherwise the row is put away, and nothing is. */
	QString left()
	{
		fzn_rpc_config_get_resp_t set;
		fzn_iface_addr_t locals[16];
		const size_t n = fzn_local_ipv4_addresses(locals, 16u);

		hide();
		memset(&set, 0, sizeof set);
		if (fzn_rpc_config_get(&m_rpc->c, "net.address", 11u, &set) != FZN_RPC_OK
		    || !fzn_own_address_left(set.value, locals, n))
			return QString();
		const QString was = QString::fromUtf8(set.value).replace(QLatin1Char(' '), QLatin1Char(':'));
		fill(was);
		if (!m_address->count())
			return QString();
		show();
		return QObject::tr("It says this device is reached at %1, which is no address of it now. If it has moved to "
		                   "another network, press Use it for the one shown, and it is made again.")
		        .arg(was);
	}

	/* WHAT IS OFFERED NOW, nothing while the row is hidden. */
	QStringList offered() const
	{
		QStringList out;

		for (int i = 0; !isHidden() && i < m_address->count(); i++)
			out << m_address->itemText(i);
		return out;
	}
	/* The one at `row`, or nothing. */
	QString at(int row) const { return row >= 0 && row < m_address->count() ? m_address->itemText(row) : QString(); }

	/* `typed`, HOST:PORT, WRITTEN as where this device is reached, the setting's own `HOST
	 * PORT` (sec 1196), and the row put away. Empty, or why it was not. */
	QString write(const QString &typed)
	{
		const QString address = typed.trimmed();
		const int colon = address.lastIndexOf(QLatin1Char(':'));
		bool port_ok = false;
		const uint port = colon > 0 ? address.mid(colon + 1).toUInt(&port_ok) : 0u;

		if (colon <= 0 || !port_ok || port == 0u || port > 65535u)
			return QObject::tr("Write where this device is reached as HOST:PORT.");
		const QByteArray value = (address.left(colon) + QLatin1Char(' ') + address.mid(colon + 1)).toUtf8();
		if (fzn_rpc_config_set(&m_rpc->c, "net.address", 11u, value.constData(), (size_t)value.size(), nullptr, 0,
		                       nullptr)
		    != FZN_RPC_OK)
			return QObject::tr("%1 was refused: %2").arg(address, QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		hide();
		return QString();
	}

private:
	/* The addresses to offer, `not_this` left out. */
	void fill(const QString &not_this)
	{
		fzn_rpc_addr_observe_resp_t seen;
		fzn_rpc_status_resp_t self;

		memset(&seen, 0, sizeof seen);
		memset(&self, 0, sizeof self);
		m_address->clear();
		if (fzn_rpc_addr_observe(&m_rpc->c, 0, &seen) == FZN_RPC_OK)
			for (size_t i = 0; i < seen.count; i++)
				add(not_this, QString::fromUtf8(seen.entries[i].address, (int)seen.entries[i].address_len));
		if (fzn_rpc_status(&m_rpc->c, &self) == FZN_RPC_OK && self.peer_port) {
			fzn_iface_addr_t locals[16];
			char found[16][FZN_OWN_ADDRESS_MAX + 1];
			const size_t n = fzn_local_ipv4_addresses(locals, 16u);
			const size_t k = fzn_own_address_candidates(nullptr, locals, n, self.peer_port, found, 16u);

			for (size_t i = 0; i < k; i++)
				add(not_this, QString::fromUtf8(found[i]));
		}
	}
	void add(const QString &not_this, const QString &at)
	{
		if (!at.isEmpty() && at != not_this && m_address->findText(at) < 0)
			m_address->addItem(at);
	}
	fzn_gui_rpc *m_rpc;
	fzn_combo_box *m_address;
};

#endif /* FZN_GUI_OWN_ADDRESS_ROW_H */
