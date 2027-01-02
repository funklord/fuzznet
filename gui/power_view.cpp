/* See power_view.h. */
#include "power_view.h"
#include "answer_near.h"
#include "host_names.h"
#include "phone_layout.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "keep_place.h"
#include "tab_as_read.h"

#include <QCheckBox>
#include <QDateTime>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

static void gather(void *ctx, const fzn_rpc_power_t *p) { static_cast<QList<fzn_rpc_power_t> *>(ctx)->append(*p); }

/* A RULE'S LINE in words, LEVEL WHAT WHERE [until=S] WHO, whose last word may be escaped. */
static QString rule_words(const QString &line, const QHash<QString, QString> &contacts)
{
	const QStringList w = line.split(QLatin1Char(' '));

	if (w.size() < 4)
		return line;
	QString who = QString::fromUtf8(QByteArray::fromPercentEncoding(w.last().toLatin1()));
	const QString contact = contacts.value(who), what = w[1] == QLatin1String("everything") ? QObject::tr("everything") : w[1];
	const int machines = w[2] == QLatin1String("all") ? 0 : (int)w[2].count(QLatin1Char(',')) + 1;
	const QString where = machines ? QObject::tr("%n machine(s)", nullptr, machines) : QObject::tr("every machine");

	if (!contact.isEmpty())
		who = contact;
	else if (who.startsWith(QLatin1String("login:")))
		who = who.mid(6);
	else if (who.startsWith(QLatin1String("fuzznet:")))
		who = QObject::tr("somebody by the key %1").arg(who.mid(8, 8));
	return (w[0] == QLatin1String("look")  ? QObject::tr("%1 may look at %2 on %3")
	        : w[0] == QLatin1String("use") ? QObject::tr("%1 may use %2 on %3")
	                                       : QObject::tr("%1 may manage %2 on %3"))
	        .arg(who, what, where);
}

/* ONE CHANGE in words, whose doing first where it is known. THIS PERSON AS
 * "you", sec 1985: `self` is their own key, which a device newly joined read
 * as "0caa3c391b4d40a3 (0caa3c39) put 0caa3c391b4d40a3 (0caa3c39) in charge" --
 * the person's first device, whose key is theirs, beginning the estate. */
static QString change_words(const fzn_rpc_power_t &p, const QHash<QString, QString> &hosts, const QHash<QString, QString> &contacts,
                            const QString &self)
{
	const QString what = QString::fromLatin1(p.key), by = p.by[0] ? fzn_host_named(hosts, QString::fromLatin1(p.by)) : QString();
	const QString at = QDateTime::fromSecsSinceEpoch((qint64)p.at_s).toString(QStringLiteral("yyyy-MM-dd hh:mm"));
	const bool by_you = !self.isEmpty() && QString::fromLatin1(p.by).compare(self, Qt::CaseInsensitive) == 0;
	const bool is_you = !self.isEmpty() && p.kind != FZN_RPC_POWER_RULE && what.compare(self, Qt::CaseInsensitive) == 0;
	QString said;

	if (p.kind == FZN_RPC_POWER_RULE) {
		const QString rule = rule_words(QString::fromUtf8(p.line), contacts);

		said = p.present ? (by_you          ? QObject::tr("You made a rule: %1").arg(rule)
		                    : by.isEmpty() ? QObject::tr("A rule was made: %1").arg(rule)
		                                   : QObject::tr("%2 made a rule: %1").arg(rule, by))
		                 : QObject::tr("Not so any more: %1").arg(rule);
	} else if (p.kind == FZN_RPC_POWER_DEVICE) {
		const QString device = is_you ? QObject::tr("your first device") : fzn_host_named(hosts, what);

		said = p.present ? (by_you         ? QObject::tr("You let %1 in as a device of yours").arg(device)
		                    : by.isEmpty() ? QObject::tr("%1 was let in as a device of yours").arg(device)
		                                   : QObject::tr("%2 let %1 in as a device of yours").arg(device, by))
		                 : (by_you         ? QObject::tr("You took %1 out of your devices").arg(device)
		                    : by.isEmpty() ? QObject::tr("%1 was taken out of your devices").arg(device)
		                                   : QObject::tr("%2 took %1 out of your devices").arg(device, by));
	} else if (is_you) {
		/* PUT IN CHARGE BY ITSELF: the first set, which its only member signed. */
		said = p.present ? (by_you         ? QObject::tr("You have been in charge since your estate began")
		                    : by.isEmpty() ? QObject::tr("You were put in charge")
		                                   : QObject::tr("%1 put you in charge").arg(by))
		                 : (by_you         ? QObject::tr("You gave up the charge")
		                    : by.isEmpty() ? QObject::tr("You are no longer in charge")
		                                   : QObject::tr("%1 took the charge from you").arg(by));
	} else {
		const QString device = fzn_host_named(hosts, what);

		said = p.present ? (by_you         ? QObject::tr("You put %1 in charge").arg(device)
		                    : by.isEmpty() ? QObject::tr("%1 was put in charge").arg(device)
		                                   : QObject::tr("%2 put %1 in charge").arg(device, by))
		                 : (by_you         ? QObject::tr("You took the charge from %1").arg(device)
		                    : by.isEmpty() ? QObject::tr("%1 is no longer in charge").arg(device)
		                                   : QObject::tr("%2 took the charge from %1").arg(device, by));
	}
	return QObject::tr("%1: %2").arg(at, said);
}

/* THIS PERSON'S OWN KEY, `get identity`'s second, 64 hex; empty where the node
 * does not say. */
static QString own_key(struct fzn_gui_rpc *rpc)
{
	const char *rest = nullptr;
	size_t rest_len = 0;

	if (fzn_rpc_node(&rpc->c, "get", "identity", 8, &rest, &rest_len) != FZN_RPC_OK || rest_len != 129u)
		return QString();
	return QString::fromLatin1(rest + 65, 64).toLower();
}

/* EVERY CHANGE, the last first, and in words: whether the node answered. */
static bool changes_read(struct fzn_gui_rpc *rpc, QList<fzn_rpc_power_t> *out, QStringList *words)
{
	QHash<QString, QString> contacts;
	QStringList wanted;
	fzn_rpc_peer_list_resp_t list;

	if (fzn_rpc_power(&rpc->c, gather, out, nullptr) != FZN_RPC_OK)
		return false;
	for (const fzn_rpc_power_t &p : std::as_const(*out)) {
		if (p.by[0])
			wanted << QString::fromLatin1(p.by);
		if (p.kind != FZN_RPC_POWER_RULE)
			wanted << QString::fromLatin1(p.key);
	}
	const QHash<QString, QString> hosts = fzn_host_names(&rpc->c, wanted);

	memset(&list, 0, sizeof list);
	if (!out->isEmpty() && fzn_rpc_peer_list(&rpc->c, &list) == FZN_RPC_OK)
		for (size_t i = 0; i < list.count; i++)
			contacts.insert(QStringLiteral("fuzznet:") + QString::fromLatin1(QByteArray((const char *)list.entries[i].root_pubkey, 32).toHex()),
			                QString::fromUtf8(list.entries[i].name, (int)list.entries[i].name_len));
	fzn_rpc_peer_list_release(&list);
	const QString self = out->isEmpty() ? QString() : own_key(rpc);

	for (const fzn_rpc_power_t &p : std::as_const(*out))
		*words << change_words(p, hosts, contacts, self);
	return true;
}

QString fzn_power_notice(fzn_notebook_view_ask_t ask, void *ask_ctx)
{
	QString text;

	(void)fzn_power_notice_read(ask, ask_ctx, &text);
	return text;
}

bool fzn_power_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text)
{
	fzn_gui_rpc rpc;
	QList<fzn_rpc_power_t> got;
	QStringList words;
	QString last;
	int n = 0;

	text->clear();
	fzn_gui_rpc_init(&rpc, ask, ask_ctx);
	if (!changes_read(&rpc, &got, &words))
		return rpc.c.answered;
	for (int i = 0; i < got.size(); i++)
		if (!got[i].seen && !n++)
			last = words[i];
	*text = n < 2 ? last : QObject::tr("%n change(s) to your devices; the last, %1", nullptr, n).arg(last);
	return true;
}

fzn_power_view::fzn_power_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc)
{
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_title = fzn_plain_label(tr("Done on another device of yours"), this);
	QFont bold = m_title->font();
	bold.setBold(true);
	m_title->setFont(bold);
	m_rows = new QListWidget(this);
	m_rows->setAccessibleName(tr("What changed in who has a say"));
	m_rows->setWordWrap(true);
	m_rows->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_rows->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
	m_rows->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
	m_advice = fzn_plain_label(tr("Not you? Then somebody else has the device that did it: choose that one among your devices, and say "
	                              "that it is lost."), this);
	m_advice->setWordWrap(true);
	m_known = new QPushButton(tr("I know about this"), this);
	m_earlier = new QCheckBox(tr("Earlier changes too"), this);
	m_status = fzn_plain_label(this);
	m_status->setWordWrap(true);
	auto *col = new QVBoxLayout(this);
	col->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	col->addWidget(m_title);
	col->addWidget(m_rows);
	col->addWidget(m_advice);
	col->addWidget(m_known, 0, Qt::AlignLeft);
	col->addWidget(m_earlier);
	col->addWidget(m_status);
	connect(m_known, &QPushButton::clicked, [this]() { known(); });
	connect(m_earlier, &QCheckBox::toggled, [this](bool) { fill(); });
	/* NO TALLER THAN WHAT IT SAYS, above a list that wants the room. */
	setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
	fzn_answer_near(this, m_status);
	fill();
	fzn_tab_as_read(this);
}

fzn_power_view::~fzn_power_view()
{
	m_earlier->blockSignals(true);
	delete m_rpc;
}

void fzn_power_view::fill()
{
	const fzn_keep_place place(m_rows);

	m_rows->clear();
	for (const change &c : std::as_const(m_all))
		if (!c.seen || m_earlier->isChecked()) {
			auto *item = new QListWidgetItem(c.text, m_rows);
			QFont f = item->font();

			f.setBold(!c.seen);
			item->setFont(f);
		}
	m_rows->updateGeometry();
	m_rows->setVisible(m_rows->count() != 0);
	m_title->setVisible(m_unseen != 0);
	m_advice->setVisible(m_unseen != 0);
	m_known->setVisible(m_unseen != 0);
	m_earlier->setVisible(m_all.size() > m_unseen);
	m_status->setVisible(!m_status->text().isEmpty());
}

bool fzn_power_view::refresh()
{
	QList<fzn_rpc_power_t> got;
	QStringList words;

	if (!changes_read(m_rpc, &got, &words)) {
		/* A NODE OF BEFORE THIS has none to show, and what it says is no news. */
		m_all.clear();
		m_unseen = 0;
		m_status->clear();
		fill();
		return m_rpc->c.answered;
	}
	m_all.clear();
	m_unseen = 0;
	m_newest = 0;
	for (int i = 0; i < got.size(); i++) {
		m_all.append({ words[i], got[i].seen != 0 });
		m_unseen += !got[i].seen;
		m_newest = qMax(m_newest, (quint64)got[i].at_s);
	}
	m_status->clear();
	fill();
	return true;
}

bool fzn_power_view::known()
{
	if (fzn_rpc_power_seen(&m_rpc->c, m_newest) != FZN_RPC_OK) {
		m_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));
		m_status->show();
		return false;
	}
	return refresh();
}

void fzn_power_view::show_earlier(bool on) { m_earlier->setChecked(on); }

QStringList fzn_power_view::rows() const
{
	QStringList out;

	for (int i = 0; i < m_rows->count(); i++)
		out << m_rows->item(i)->text();
	return out;
}

QString fzn_power_view::status() const { return m_status->text(); }
