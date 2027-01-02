/*
 * The library's duplicates, as a person looks them over: duplicates_page.h,
 * project.md sec 1704.
 */
#include "duplicates_page.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_wrapping_check.h>
#include "count_words.h"
#include "combo.h"
#include "notice_line.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "size_words.h"
#include "tab_as_read.h"

#include <QCheckBox>
#include <QSet>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <string.h>

/* The kept-copy presets, as `library/trump` says them: the first is the
 * default, so choosing it clears the setting. */
static const char *const trump_presets[3] = { "", "smaller", "larger" };
static const char *const method_words[3] = { "recording", "sound", "looks" };

fzn_duplicates_page::fzn_duplicates_page(struct fzn_gui_rpc *rpc, QWidget *parent, fzn_notice_line *notice)
    : QWidget(parent), m_rpc(rpc)
{
	m_status = fzn_plain_label(this);
	qtkit_announce_changes(m_status);
	m_status->setWordWrap(true);
	m_tree = new QTreeWidget(this);
	m_tree->setColumnCount(4);
	m_tree->setHeaderLabels({ tr("File"), tr("Size"), tr("What it is"), tr("Where") });
	/* THE NAME TAKES THE ROOM, the rest what they need, so a name and its
	 * "kept" are read whole. */
	m_tree->header()->setStretchLastSection(false);
	m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
	for (int k = 1; k < 4; k++)
		m_tree->header()->setSectionResizeMode(k, QHeaderView::ResizeToContents);
	m_detail = fzn_plain_label(this);
	m_detail->setWordWrap(true);
	m_keep = new QPushButton(tr("Keep this copy"), this);
	m_keep->setToolTip(tr("Keep the chosen copy of its group, whatever the order says"));
	m_keep_only = new QPushButton(tr("Keep only this..."), this);
	m_keep_only->setToolTip(tr("Keep the chosen copy and remove the group's others from every device"));
	m_tree->setAccessibleName(tr("The library's duplicates, a group at a time"));
	m_tree->setRootIsDecorated(true);
	m_mode = new fzn_combo_box(this);
	m_mode->setAccessibleName(tr("What is done with duplicates on every device"));
	m_mode->addItem(tr("Listed only"));
	m_mode->addItem(tr("Removed on every device"));
	m_mode->addItem(tr("Not looked for"));
	m_more = new qtkit_wrapping_check(tr("More choices"), this);
	m_choices = new QWidget(this);
	m_trump = new fzn_combo_box(m_choices);
	m_trump->setAccessibleName(tr("Which copy of a group is kept"));
	m_trump->addItem(tr("The best: lossless, most pixels, most detail"));
	m_trump->addItem(tr("The smallest file"));
	m_trump->addItem(tr("The largest file"));
	m_trump->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	m_trump->setMinimumContentsLength(12);
	m_by[0] = new qtkit_wrapping_check(tr("By recording"), m_choices);
	m_by[0]->setToolTip(tr("The same recording, as AcoustID names it, where an AcoustID key is set"));
	m_by[1] = new qtkit_wrapping_check(tr("By sound"), m_choices);
	m_by[2] = new qtkit_wrapping_check(tr("By look"), m_choices);
	m_notice = notice ? notice : new fzn_notice_line(this);

	auto *mode_row = fzn_field_row(fzn_plain_label(tr("Duplicates are"), this), m_mode);
	auto *keep_row = fzn_field_row(fzn_plain_label(tr("Keep"), m_choices), m_trump);
	auto *by_row = new QHBoxLayout;
	by_row->addWidget(fzn_plain_label(tr("Found"), m_choices));
	for (QCheckBox *b : m_by)
		by_row->addWidget(b);
	by_row->addStretch(1);
	auto *choices = new QVBoxLayout(m_choices);
	choices->addLayout(keep_row);
	choices->addLayout(by_row);
	m_choices->hide();
	auto *col = new QVBoxLayout(this);
	col->addWidget(m_status);
	col->addWidget(m_tree, 1);
	col->addWidget(m_detail);
	auto *word_row = new QHBoxLayout;
	word_row->addWidget(m_keep);
	word_row->addWidget(m_keep_only);
	word_row->addStretch(1);
	col->addLayout(word_row);
	col->addLayout(mode_row);
	col->addWidget(m_more);
	col->addWidget(m_choices);
	if (!notice)
		col->addWidget(m_notice);

	connect(m_more, &QCheckBox::toggled, [this](bool on) { m_choices->setVisible(on); });
	/* THE CHOSEN ROW, said whole under the tree. */
	connect(m_tree, &QTreeWidget::currentItemChanged, [this](QTreeWidgetItem *, QTreeWidgetItem *) { chosen_changed(); });
	connect(m_keep, &QPushButton::clicked, [this]() { (void)keep(); });
	connect(m_keep_only, &QPushButton::clicked, [this]() { (void)keep_only(); });
	connect(m_mode, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int i) {
		if (m_reading || unread(0))
			return;
		if (i == 1) {
			/* REMOVING IS SAID FIRST, and the chooser stays at what the estate
			 * does until the person says so. */
			read_settings();
			m_notice->offer(m_copies
			                        ? (m_copies == 1 ? tr("Remove 1 copy (%1) from every device that holds it? "
			                                              "The kept copy stays.")
			                                         : tr("Remove %1 copies (%2) from every device that holds "
			                                              "them? The kept copy of each group stays.")
			                                                   .arg(m_copies))
			                                  .arg(fzn_size_words(m_bytes))
			                        : tr("Remove duplicates from every device as they are found? None are found "
			                             "now; the kept copy of each group will stay."),
			                tr("Remove them"), [this]() {
				                set_setting("library.duplicates", QStringLiteral("remove"));
				                refresh();
			                });
			return;
		}
		set_setting("library.duplicates", i == 2 ? QStringLiteral("off") : QString());
		refresh();
	});
	connect(m_trump, QOverload<int>::of(&QComboBox::currentIndexChanged), [this](int i) {
		if (m_reading || i < 0 || i > 2 || unread(1))
			return;
		set_setting("library.trump", QString::fromLatin1(trump_presets[i]));
		refresh();
	});
	for (int k = 0; k < 3; k++) {
		connect(m_by[k], &QCheckBox::toggled, [this, k](bool) {
			if (m_reading || unread(2))
				return;
			/* THE ONE TICK THAT CHANGED, put into the setting as it is now, sec
			 * 2440, and not the three as this page last read them: those took back
			 * what another device had ticked since. */
			const bool on = m_by[k]->isChecked();
			read_settings();
			if (unread(2))
				return;
			QStringList words;
			for (int j = 0; j < 3; j++)
				if (j == k ? on : m_by[j]->isChecked())
					words << QString::fromLatin1(method_words[j]);
			/* ONE WAY AT LEAST: none would be the same as not looking. */
			if (words.isEmpty()) {
				m_notice->say(tr("Duplicates are found one way at least; choose \"Not looked for\" to stop."));
				return;
			}
			set_setting("library.duplicates-by", words.size() == 3 ? QString() : words.join(QLatin1Char(' ')));
			refresh();
		});
	}
	fzn_tab_as_read(this);
}

void fzn_duplicates_page::set_names(const QHash<QByteArray, QPair<QString, QString>> &names) { m_names = names; }

void fzn_duplicates_page::set_setting(const char *key, const QString &value)
{
	const QByteArray v = value.toUtf8();
	const int rc = value.isEmpty() ? fzn_rpc_config_clear(&m_rpc->c, key, strlen(key))
	                               : fzn_rpc_config_set(&m_rpc->c, key, strlen(key), v.constData(), (size_t)v.size(),
	                                                    nullptr, 0, nullptr);

	m_notice->say(rc == FZN_RPC_OK ? QString()
	                               : tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error)));
}

/* A SETTING NOT READ, sec 2025: shown as its default, one tick or choice
 * wrote over what the estate had set. Its control is greyed with why, and
 * a change asked of it anyway is refused, said, and the setting read again. */
bool fzn_duplicates_page::unread(int which)
{
	if (!m_unread[which])
		return false;
	m_notice->say(tr("Not changed: the setting could not be read, so a change would write over it."));
	read_settings();
	return true;
}

/* THE THREE SETTINGS, as the chooser, the presets and the ticks show them. */
void fzn_duplicates_page::read_settings()
{
	fzn_rpc_config_get_resp_t got;
	QString v;
	const QString why = tr("Could not be read: %1");

	m_reading = true;
	memset(&got, 0, sizeof got);
	m_unread[0] = fzn_rpc_config_get(&m_rpc->c, "library.duplicates", 18, &got) != FZN_RPC_OK;
	m_mode->setEnabled(!m_unread[0]);
	m_mode->setToolTip(m_unread[0] ? why.arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))) : QString());
	v = !m_unread[0] ? QString::fromUtf8(got.value, (int)got.value_len) : QString();
	m_mode->setCurrentIndex(v == QLatin1String("remove") ? 1 : v == QLatin1String("off") ? 2 : 0);
	memset(&got, 0, sizeof got);
	m_unread[1] = fzn_rpc_config_get(&m_rpc->c, "library.trump", 13, &got) != FZN_RPC_OK;
	m_trump->setEnabled(!m_unread[1]);
	m_trump->setToolTip(m_unread[1] ? why.arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))) : QString());
	v = !m_unread[1] ? QString::fromUtf8(got.value, (int)got.value_len) : QString();
	/* AN ORDER SET BY HAND, one of no preset's, is shown as it is set. */
	while (m_trump->count() > 3)
		m_trump->removeItem(3);
	if (v.isEmpty() || v == QLatin1String("lossless pixels rate longer said"))
		m_trump->setCurrentIndex(0);
	else if (v == QLatin1String("smaller"))
		m_trump->setCurrentIndex(1);
	else if (v == QLatin1String("larger"))
		m_trump->setCurrentIndex(2);
	else {
		m_trump->addItem(tr("As set: %1").arg(v));
		m_trump->setCurrentIndex(3);
	}
	memset(&got, 0, sizeof got);
	m_unread[2] = fzn_rpc_config_get(&m_rpc->c, "library.duplicates-by", 21, &got) != FZN_RPC_OK;
	v = !m_unread[2] ? QString::fromUtf8(got.value, (int)got.value_len) : QString();
	const QStringList by = v.split(QLatin1Char(' '), Qt::SkipEmptyParts);
	for (int k = 0; k < 3; k++) {
		m_by[k]->setChecked(by.isEmpty() || by.contains(QString::fromLatin1(method_words[k])));
		m_by[k]->setEnabled(!m_unread[2]);
		m_by[k]->setToolTip(m_unread[2] ? why.arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)))
		                    : k == 0    ? tr("The same recording, as AcoustID names it, where an AcoustID key is set")
		                                : QString());
	}
	m_reading = false;
}

struct page_copies {
	QList<fzn_rpc_duplicate_copy_t> copies;
};

static int one_copy(void *ctx, const fzn_rpc_duplicate_copy_t *copy)
{
	((struct page_copies *)ctx)->copies << *copy;
	return 1;
}

/* What a copy is, as a person compares two: a picture's pixels, a tune's or
 * a video's length and bytes a second; whether it loses nothing. */
static QString what_it_is(const fzn_rpc_duplicate_copy_t &c, const QString &kind)
{
	QStringList said;

	/* ITS FORMAT, as the kind names it: MPEG, FLAC, JPEG, PNG. */
	if (kind.contains(QLatin1Char('/')))
		said << kind.section(QLatin1Char('/'), 1).remove(QStringLiteral("x-")).toUpper();
	if (c.width && c.height)
		said << QStringLiteral("%1 x %2").arg(c.width).arg(c.height);
	if (c.duration_ms) {
		const uint64_t s = c.duration_ms / 1000u;
		said << QStringLiteral("%1:%2").arg(s / 60u).arg(s % 60u, 2, 10, QLatin1Char('0'));
		said << QObject::tr("%1 kbit/s").arg((unsigned long long)(c.bytes * 8u / c.duration_ms));
	}
	if (c.lossless >= 0)
		said << (c.lossless ? QObject::tr("lossless") : QObject::tr("lossy"));
	return said.join(QStringLiteral(", "));
}

bool fzn_duplicates_page::refresh()
{
	fzn_rpc_duplicates_said_t said;
	struct page_copies got;
	size_t from = 0, total = 0;

	memset(&said, 0, sizeof said);
	if (fzn_rpc_library_duplicates_said(&m_rpc->c, &said) != FZN_RPC_OK) {
		m_status->setText(m_rpc->c.answered ? tr("This device does not look for duplicates.")
		                                    : tr("The node did not answer."));
		return m_rpc->c.answered;
	}
	read_settings();
	do {
		size_t next = 0;

		if (fzn_rpc_library_duplicate_copies(&m_rpc->c, from, &total, &next, one_copy, &got) != FZN_RPC_OK
		    || next <= from)
			break;
		from = next;
	} while (from < total);
	m_copies = said.copies;
	m_bytes = said.bytes;
	/* HOW FAR IT HAS GOT, in one line. */
	QString line = said.media ? tr("%1 of %2 media files looked at").arg(said.printed).arg(said.media)
	                          : tr("No media files yet");
	if (said.waiting)
		line += tr("; %1 waiting on this device").arg(said.waiting);
	line += QStringLiteral(". ");
	if (m_mode->currentIndex() == 2)
		line += tr("Duplicates are not looked for.");
	else if (said.groups)
		line += (said.groups == 1 ? tr("1 group") : tr("%1 groups").arg(said.groups))
		        + (said.copies == 1 ? tr("; 1 copy could go (%1).") : tr("; %1 copies could go (%2).").arg(said.copies))
		                  .arg(fzn_size_words(said.bytes));
	else
		line += tr("No duplicates found.");
	m_status->setText(line);

	/* THE GROUPS A PERSON FOLDED KEPT FOLDED, by the copy that trumps
	 * the rest, sec 1736. */
	QSet<QByteArray> folded;
	for (int i = 0; i < m_tree->topLevelItemCount(); i++)
		if (!m_tree->topLevelItem(i)->isExpanded())
			folded.insert(m_tree->topLevelItem(i)->data(0, Qt::UserRole + 3).toByteArray());
	/* THE GROUPS, each its copies under it, the kept one first and bold. */
	m_tree->clear();
	m_detail->clear();
	chosen_changed();
	QTreeWidgetItem *group = nullptr;
	QByteArray trump;
	for (const fzn_rpc_duplicate_copy_t &c : got.copies) {
		const QByteArray root((const char *)c.root, 32), of((const char *)c.trump, 32);
		const QPair<QString, QString> named = m_names.value(root);
		const QString name = named.first.isEmpty() ? QString::fromLatin1(root.toHex().left(16)) : named.first;
		const QString how = !strcmp(c.how, "looks")   ? tr("Look alike")
		                    : !strcmp(c.how, "sound") ? tr("Sound alike")
		                                              : tr("One recording");

		if (!group || of != trump) {
			group = new QTreeWidgetItem(m_tree);
			group->setData(0, Qt::UserRole + 1,
			               !strcmp(c.how, "looks")   ? tr("These look alike: the same picture, or the same video.")
			               : !strcmp(c.how, "sound") ? tr("These sound alike: the same recording, in other files.")
			                                         : tr("AcoustID names these one recording."));
			group->setText(0, tr("%1: %2").arg(how, name));
			group->setFirstColumnSpanned(true);
			group->setData(0, Qt::UserRole + 3, of);
			group->setExpanded(!folded.contains(of));
			trump = of;
		}
		auto *item = new QTreeWidgetItem(group);
		item->setText(0, c.kept == 2   ? tr("%1 (kept; the others go)").arg(name)
		                 : c.kept    ? tr("%1 (kept, your choice)").arg(name)
		                 : root == of ? tr("%1 (kept)").arg(name)
		                              : name);
		item->setData(0, Qt::UserRole + 2, c.kept);
		item->setData(0, Qt::UserRole + 3, (qulonglong)c.bytes);
		item->setText(1, c.bytes ? fzn_size_words(c.bytes) : QString());
		item->setText(2, what_it_is(c, named.second));
		item->setText(3, c.here ? (c.holders > 1 ? tr("here, and on %1").arg(fzn_count_words(c.holders - 1, "other", "others")) : tr("here"))
		                        : c.holders ? tr("on %1").arg(fzn_count_words(c.holders, "device", "devices"))
		                                    : tr("nowhere seen"));
		{
			QStringList all({ item->text(1), item->text(2), item->text(3) });
			all.removeAll(QString());
			item->setData(0, Qt::UserRole + 1,
			              tr("%1: %2. %3").arg(name, all.join(QStringLiteral("; ")),
			                                  c.kept == 2 ? tr("You chose to keep only this copy; the others go "
			                                                   "from every device.")
			                                  : c.kept    ? tr("You chose to keep this copy.")
			                                  : root == of ? tr("This is the copy kept.")
			                                             : tr("A copy of %1, which is kept.")
			                                                       .arg(m_names.value(of).first.isEmpty()
			                                                                    ? QString::fromLatin1(of.toHex().left(16))
			                                                                    : m_names.value(of).first)));
		}
		item->setData(0, Qt::UserRole, root);
		if (root == of) {
			QFont bold = item->font(0);
			bold.setBold(true);
			for (int k = 0; k < 4; k++)
				item->setFont(k, bold);
		}
		group->setText(0, tr("%1: %2, %3 files").arg(how, m_names.value(of).first.isEmpty()
		                                                         ? QString::fromLatin1(of.toHex().left(16))
		                                                         : m_names.value(of).first)
		                          .arg(group->childCount()));
	}
	return true;
}

QStringList fzn_duplicates_page::rows() const
{
	QStringList out;

	for (int i = 0; i < m_tree->topLevelItemCount(); i++) {
		const QTreeWidgetItem *g = m_tree->topLevelItem(i);

		out << g->text(0);
		for (int k = 0; k < g->childCount(); k++) {
			const QTreeWidgetItem *c = g->child(k);
			out << QStringLiteral("  ") + c->text(0) + QStringLiteral(" | ") + c->text(1) + QStringLiteral(" | ")
			               + c->text(2) + QStringLiteral(" | ") + c->text(3);
		}
	}
	return out;
}

QString fzn_duplicates_page::status() const { return m_status->text(); }
QString fzn_duplicates_page::detail() const { return m_detail->text(); }

/* THE CHOSEN ROW said whole, and the word a person can give on it. */
void fzn_duplicates_page::chosen_changed()
{
	const QTreeWidgetItem *now = m_tree->currentItem();
	const bool copy = now && now->parent();
	const int kept = copy ? now->data(0, Qt::UserRole + 2).toInt() : 0;

	m_detail->setText(now ? now->data(0, Qt::UserRole + 1).toString() : QString());
	m_keep->setEnabled(copy);
	m_keep_only->setEnabled(copy && kept != 2);
	m_keep->setText(kept ? tr("Let the order choose") : tr("Keep this copy"));
}

bool fzn_duplicates_page::keep()
{
	const QTreeWidgetItem *now = m_tree->currentItem();

	if (!now || !now->parent())
		return false;
	const QByteArray root = now->data(0, Qt::UserRole).toByteArray();
	const int kept = now->data(0, Qt::UserRole + 2).toInt();

	if (fzn_rpc_library_duplicate_keep(&m_rpc->c, (const uint8_t *)root.constData(), kept ? 0 : 1) != FZN_RPC_OK) {
		m_notice->say(tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error)));
		return false;
	}
	refresh();
	return true;
}

/* KEEPING ONLY ONE, said first: how many copies, and how many bytes, go
 * from every device. */
bool fzn_duplicates_page::keep_only()
{
	const QTreeWidgetItem *now = m_tree->currentItem();

	if (!now || !now->parent())
		return false;
	const QByteArray root = now->data(0, Qt::UserRole).toByteArray();
	uint64_t bytes = 0;
	int others = 0;

	for (int k = 0; k < now->parent()->childCount(); k++) {
		const QTreeWidgetItem *c = now->parent()->child(k);

		if (c != now) {
			others++;
			bytes += c->data(0, Qt::UserRole + 3).toULongLong();
		}
	}
	const QString name = m_names.value(root).first.isEmpty() ? tr("this copy") : m_names.value(root).first;
	m_notice->offer((others == 1 ? tr("Keep only %1, and remove the other copy (%2) from every device that holds it?")
	                             : tr("Keep only %1, and remove the %3 other copies (%2) from every device that holds "
	                                  "them?")
	                                       .arg(others))
	                        .arg(name, fzn_size_words(bytes)),
	                tr("Keep only this"), [this, root]() {
		                if (fzn_rpc_library_duplicate_keep(&m_rpc->c, (const uint8_t *)root.constData(), 2)
		                    != FZN_RPC_OK)
			                m_notice->say(tr("Not changed: %1").arg(QString::fromUtf8(m_rpc->c.error)));
		                else
			                refresh();
	                });
	return true;
}

void fzn_duplicates_page::set_narrow(bool narrow)
{
	m_tree->setColumnHidden(1, narrow);
	m_tree->setColumnHidden(3, narrow);
	/* THE NAME AND ITS "kept" WHOLE on a phone; what it is takes what is
	 * left, and the line under the tree says all of it. */
	m_tree->header()->setSectionResizeMode(0, narrow ? QHeaderView::ResizeToContents : QHeaderView::Stretch);
	m_tree->header()->setSectionResizeMode(2, narrow ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
}

void fzn_duplicates_page::choose(int row)
{
	int at = 0;

	for (int i = 0; i < m_tree->topLevelItemCount(); i++) {
		QTreeWidgetItem *g = m_tree->topLevelItem(i);

		if (at++ == row) {
			m_tree->setCurrentItem(g);
			return;
		}
		for (int k = 0; k < g->childCount(); k++)
			if (at++ == row) {
				m_tree->setCurrentItem(g->child(k));
				return;
			}
	}
}
QString fzn_duplicates_page::notice() const { return m_notice->text(); }
int fzn_duplicates_page::mode() const { return m_mode->currentIndex(); }
void fzn_duplicates_page::choose_mode(int mode) { m_mode->setCurrentIndex(mode); }
void fzn_duplicates_page::choose_trump(int preset) { m_trump->setCurrentIndex(preset); }
void fzn_duplicates_page::tick_method(int method, bool on) { m_by[method]->setChecked(on); }
bool fzn_duplicates_page::confirm() { return m_notice->act(); }
