/*
 * gui/quiet_page.h -- do not disturb, sec 2288: everybody kept quiet, and the calls of each, on
 * every device of this user's.
 *
 * A STRIP over the list of conversations says that it is quiet and till when, with the way to end
 * it, since a person who forgot would believe that nobody writes. The page opens in the list's
 * place: quiet from now for an hour, until the morning or until it is ended, and the hours each
 * day it is so by itself. The same page for one conversation has its own hours, and whether it
 * is heard though everybody is quiet.
 *
 * As others have it: Android's and iOS's modes for the three, and Slack's for the days.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_QUIET_PAGE_H
#define FZN_GUI_QUIET_PAGE_H

#include "compact.h"
#include "plain_label.h"
#include "rpc_ask.h"
#include "own_way.h"
#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QByteArray>
#include <QCheckBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QScrollArea>
#include <QStringList>
#include <QTimeEdit>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>
#include <utility>

class fzn_quiet_page : public QWidget {
      public:
	/* `strip_in` HOLDS THE STRIP, laid out where the host puts `strip()`. */
	fzn_quiet_page(fzn_gui_rpc *rpc, QWidget *strip_in, QWidget *parent = nullptr) : QWidget(parent), m_rpc(rpc)
	{
		auto *col = new QVBoxLayout(this);
		auto *top = new QHBoxLayout;
		auto *now = new qtkit_flow_layout(nullptr, -1, 6, 6);
		auto *times = new qtkit_flow_layout(nullptr, -1, 6, 6);
		auto *days = new qtkit_flow_layout(nullptr, -1, 6, 6);

		fzn_no_margins(col);
		m_said = label(this);
		m_close = new QPushButton(tr("Close"), this);
		m_close->setAccessibleName(tr("Close do not disturb"));
		top->addWidget(m_said, 1);
		top->addWidget(m_close, 0, Qt::AlignTop);
		m_hour = new QPushButton(tr("For an hour"), this);
		m_morning = new QPushButton(tr("Until the morning"), this);
		m_until = new QPushButton(tr("Until I turn it off"), this);
		m_off = new QPushButton(tr("Turn off"), this);
		m_off->setAccessibleName(tr("Turn off do not disturb"));
		for (QPushButton *b : { m_hour, m_morning, m_until, m_off })
			now->addWidget(b);
		m_here = new qtkit_wrapping_check(tr("Now, on this device only:"), this);
		m_let = new qtkit_wrapping_check(tr("Heard though everybody is quiet"), this);
		m_hours = new qtkit_wrapping_check(tr("Quiet by itself, each day chosen:"), this);
		m_from = time_of(tr("Quiet from"));
		m_to = time_of(tr("Quiet until"));
		times->addWidget(m_from);
		times->addWidget(m_dash = label(this, tr("until", "from one time until another")));
		times->addWidget(m_to);
		for (int i = 0; i < 7; i++) {
			m_day[i] = new qtkit_wrapping_check(QLocale().standaloneDayName(i + 1, QLocale::ShortFormat), this);
			m_day[i]->setAccessibleName(QLocale().standaloneDayName(i + 1));
			days->addWidget(m_day[i]);
		}
		m_set = new QPushButton(tr("Set the hours"), this);
		m_through = label(this);
		/* OVER A SMALL SCREEN'S HEIGHT it scrolls, sec 2297, Close staying where it is. */
		auto *scroll = new QScrollArea(this);
		auto *page = new QWidget(scroll);
		auto *rows = new QVBoxLayout(page);
		scroll->setWidgetResizable(true);
		scroll->setFrameShape(QFrame::NoFrame);
		scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		scroll->setFocusPolicy(Qt::NoFocus);
		fzn_no_margins(rows);
		rows->addWidget(m_here);
		rows->addLayout(now);
		rows->addWidget(m_let);
		rows->addWidget(m_hours);
		rows->addLayout(times);
		rows->addLayout(days);
		rows->addWidget(m_set, 0, Qt::AlignLeft);
		rows->addWidget(m_through);
		rows->addStretch(1);
		scroll->setWidget(page);
		col->addLayout(top);
		col->addWidget(scroll, 1);

		m_strip = new QWidget(strip_in);
		m_strip_said = label(m_strip);
		m_strip_off = new QPushButton(tr("Turn off"), m_strip);
		m_strip_off->setAccessibleName(tr("Everything is quiet: turn it off"));
		auto *bar = new QHBoxLayout(m_strip);
		fzn_no_margins(bar);
		bar->addWidget(m_strip_said, 1);
		bar->addWidget(m_strip_off, 0, Qt::AlignVCenter);
		m_strip->hide();
		hide();

		connect(m_close, &QPushButton::clicked, [this]() { close_it(); });
		connect(m_hour, &QPushButton::clicked, [this]() { (void)turn(true, 3600u); });
		connect(m_morning, &QPushButton::clicked, [this]() { (void)turn(true, until_morning(now_s())); });
		connect(m_until, &QPushButton::clicked, [this]() { (void)turn(true, 0u); });
		connect(m_off, &QPushButton::clicked, [this]() { (void)turn(false, 0u); });
		connect(m_strip_off, &QPushButton::clicked, [this]() { (void)turn(false, 0u); });
		connect(m_set, &QPushButton::clicked, [this]() { (void)set_hours(); });
		connect(m_let, &QCheckBox::clicked, [this](bool on) { (void)let_through(on); });
		connect(m_hours, &QCheckBox::toggled, [this](bool) { enable(); });
	}

	QWidget *strip() const { return m_strip; }
	/* THE HOST VIEW'S LIST gives way while this is open; and what is quiet changed here. */
	void on_open(std::function<void(bool)> open) { m_open = std::move(open); }
	void on_changed(std::function<void()> changed) { m_changed = std::move(changed); }
	void set_now(uint32_t now) { m_now = now; }

	/* THE NEXT EIGHT IN THE MORNING at least four hours off, as a mute has it, in seconds. */
	static uint32_t until_morning(uint32_t now)
	{
		const QDateTime at = QDateTime::fromSecsSinceEpoch((qint64)now);
		QDateTime end(at.date(), QTime(8, 0));

		while (at.secsTo(end) < 4 * 3600)
			end = end.addDays(1);
		return (uint32_t)at.secsTo(end);
	}

	/* READ AGAIN, of everything: false where the node did not say or knows nothing of it. */
	bool read()
	{
		fzn_rpc_quiet_t q;

		if (fzn_rpc_quiet(&m_rpc->c, nullptr, &q) != FZN_RPC_OK) {
			/* NOT ANSWERED IS NOT HEARD: what is shown stays. */
			if (m_rpc->c.answered) {
				m_known = false;
				m_all = fzn_rpc_quiet_t();
				m_strip->hide();
			}
			return false;
		}
		m_known = true;
		m_all = q;
		m_strip_said->setText(quiet() ? words() : QString());
		m_strip->setVisible(quiet() && isHidden());
		if (!isHidden() && m_key.isEmpty())
			draw(q, false, false);
		return true;
	}
	bool known() const { return m_known; }
	bool quiet() const { return m_all.why != FZN_RPC_QUIET_HEARD; }
	/* SECONDS TILL IT BEGINS OR ENDS by itself, 0 where it does not. */
	uint32_t changes_in() const { return quiet() ? m_all.left_s : m_all.next_s; }
	/* WHO IS HEARD all the same, as the list names them. */
	void set_through(const QStringList &names)
	{
		m_names = names;
		if (!isHidden())
			draw_through();
	}

	/* OPENED for everything, or for the conversation `key` that is shown as `name`. */
	bool open(const QByteArray &key = QByteArray(), const QString &name = QString())
	{
		fzn_rpc_quiet_t q;
		const bool one = key.size() == 32;

		if (fzn_rpc_quiet(&m_rpc->c, one ? (const uint8_t *)key.constData() : nullptr, &q) != FZN_RPC_OK)
			return false;
		if (!one)
			m_all = q;
		m_key = one ? key : QByteArray();
		m_name = name;
		m_here->setChecked(!one && q.here);
		show();
		m_strip->hide();
		draw(q);
		if (m_open)
			m_open(true);
		if (one)
			m_let->setFocus();
		else if (quiet())
			m_off->setFocus();
		else
			m_hour->setFocus();
		return true;
	}
	bool opened() const { return !isHidden(); }
	void close_it()
	{
		if (isHidden())
			return;
		hide();
		m_strip->setVisible(quiet());
		if (m_open)
			m_open(false);
	}

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	bool turn(bool on, uint32_t for_s)
	{
		/* ENDED WHERE IT WAS BEGUN: what this device alone keeps quiet is taken back here. */
		const bool here = on ? !isHidden() && m_here->isChecked() : m_all.here != 0;

		if (fzn_rpc_quiet_set(&m_rpc->c, on, for_s, here) != FZN_RPC_OK)
			return refused();
		return changed();
	}
	bool set_hours()
	{
		unsigned days = 0;

		for (int i = 0; m_hours->isChecked() && i < 7; i++)
			days |= m_day[i]->isChecked() ? 1u << i : 0u;
		if (m_hours->isChecked() && !days) {
			say(tr("Choose a day at least."));
			return false;
		}
		const QTime from = m_from->time(), to = m_to->time();
		if (fzn_rpc_quiet_hours(&m_rpc->c, m_key.isEmpty() ? nullptr : (const uint8_t *)m_key.constData(),
		                        (unsigned)(from.hour() * 60 + from.minute()), (unsigned)(to.hour() * 60 + to.minute()), days)
		    != FZN_RPC_OK)
			return refused();
		return changed(true, true);
	}
	bool let_through(bool on)
	{
		if (m_key.isEmpty())
			return false;
		if (fzn_rpc_mark(&m_rpc->c, FZN_RPC_MARK_THROUGH, (const uint8_t *)m_key.constData(), on) != FZN_RPC_OK) {
			m_let->setChecked(!on);
			return refused();
		}
		return changed(false);
	}
	/* THE HOURS as a person puts them in. */
	void choose_hours(bool on, const QTime &from, const QTime &to, unsigned days)
	{
		m_hours->setChecked(on);
		m_from->setTime(from);
		m_to->setTime(to);
		for (int i = 0; i < 7; i++)
			m_day[i]->setChecked(days >> i & 1u);
	}
	void choose_here(bool on) { m_here->setChecked(on); }

	/* WHAT IS ON SCREEN. */
	QString strip_words() const { return m_strip->isHidden() ? QString() : m_strip_said->text(); }
	QString said() const { return m_said->text(); }
	QString through() const { return m_through->isHidden() ? QString() : m_through->text(); }
	bool hours_on() const { return m_hours->isChecked(); }
	void set_least_height(int px)
	{
		for (QWidget *w : std::initializer_list<QWidget *>{ m_close, m_hour, m_morning, m_until, m_off, m_here, m_let, m_hours, m_from, m_to, m_set, m_strip_off })
			w->setMinimumHeight(px);
		for (QCheckBox *d : m_day)
			d->setMinimumHeight(px);
	}

      protected:
	/* ESCAPE, AND A PHONE'S BACK, CLOSE IT. */
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) {
			close_it();
			return;
		}
		QWidget::keyPressEvent(event);
	}

      private:
	static QLabel *label(QWidget *in, const QString &text = QString())
	{
		QLabel *out = fzn_plain_label(in);

		out->setWordWrap(text.isEmpty());
		out->setText(text);
		return out;
	}
	QTimeEdit *time_of(const QString &called)
	{
		auto *out = new QTimeEdit(this);

		out->setDisplayFormat(QStringLiteral("HH:mm"));
		out->setAccessibleName(called);
		return out;
	}
	uint32_t now_s() const { return m_now ? m_now : (uint32_t)QDateTime::currentSecsSinceEpoch(); }
	/* THE TIME where that is within a day, and the day beside it where it is further. */
	QString time_words(uint32_t in) const
	{
		const QDateTime end = QDateTime::fromSecsSinceEpoch(((qint64)now_s() + in + 30) / 60 * 60);
		const QString time = end.toString(QStringLiteral("HH:mm"));

		return in < 86400u ? time : tr("%1 at %2", "a day, at a time").arg(QLocale().toString(end.date(), QStringLiteral("ddd d MMM")), time);
	}
	QString words() const
	{
		if (!quiet())
			return m_all.next_s ? tr("Do not disturb begins by itself, %1.").arg(time_words(m_all.next_s))
			                    : tr("Do not disturb is off.");
		if (!m_all.left_s)
			return m_all.here ? tr("Do not disturb, on this device only.") : tr("Do not disturb.");
		return (m_all.here ? tr("Do not disturb until %1, on this device only.") : tr("Do not disturb until %1."))
		        .arg(time_words(m_all.left_s));
	}
	void draw(const fzn_rpc_quiet_t &q, bool let = true, bool hours = true)
	{
		const bool one = !m_key.isEmpty();

		for (QWidget *w : std::initializer_list<QWidget *>{ m_hour, m_morning, m_until, m_here })
			w->setVisible(!one);
		m_off->setVisible(!one && quiet());
		m_let->setVisible(one);
		m_said->setText(one ? tr("When %1 is quiet").arg(fzn_own_way(m_name)) : words());
		draw_through();
		/* NOT WHAT A PERSON IS CHANGING, as the node is read again under them. */
		if (let)
			m_let->setChecked(q.through);
		if (!hours)
			return;
		if (q.days)
			choose_hours(true, QTime((int)q.from / 60, (int)q.from % 60), QTime((int)q.to / 60, (int)q.to % 60), q.days);
		else
			choose_hours(false, QTime(22, 0), QTime(7, 0), 0x7fu);
		enable();
	}
	void draw_through()
	{
		m_through->setText(m_names.isEmpty() ? tr("Nobody is heard then. To let somebody through, choose \"When it is quiet...\" in the menu of their chat.")
		                                     : tr("Heard all the same: %1.").arg(fzn_own_ways(m_names).join(QStringLiteral(", "))));
		m_through->setVisible(m_key.isEmpty());
	}
	void enable()
	{
		const bool on = m_hours->isChecked();

		for (QWidget *w : std::initializer_list<QWidget *>{ m_from, m_dash, m_to })
			w->setEnabled(on);
		for (QCheckBox *d : m_day)
			d->setEnabled(on);
	}
	void say(const QString &what)
	{
		(isHidden() ? m_strip_said : m_said)->setText(what);
		qtkit_announce(isHidden() ? m_strip : (QWidget *)this, what);
	}
	bool refused()
	{
		say(tr("Not changed: %1").arg(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc))));
		return false;
	}
	/* `hours` DRAWN AS THEY ARE SET: not over what is being chosen, where it is not they that changed. */
	bool changed(bool hours = true, bool set = false)
	{
		const QByteArray key = m_key;
		const bool read_now = read();

		if (m_changed)
			m_changed();
		if (!isHidden() && !key.isEmpty()) {
			fzn_rpc_quiet_t q;
			if (fzn_rpc_quiet(&m_rpc->c, (const uint8_t *)key.constData(), &q) == FZN_RPC_OK)
				draw(q, true, hours);
			say(!q.days        ? q.through ? tr("%1 is heard though everybody is quiet.").arg(fzn_own_way(m_name))
			                               : tr("%1 is quiet when everybody is.").arg(fzn_own_way(m_name))
			    : q.why == FZN_RPC_QUIET_HEARD ? tr("%1 is quiet in those hours on all your devices.").arg(fzn_own_way(m_name))
			                                   : tr("%1 is quiet now, until %2.").arg(fzn_own_way(m_name), time_words(q.left_s)));
		} else if (read_now && set && !isHidden()) {
			say(m_all.days ? tr("Everybody is quiet in those hours, on all your devices.") : tr("No hours of each day, on any of your devices."));
		} else if (read_now) {
			qtkit_announce(isHidden() ? m_strip->parentWidget() : this, words());
		}
		return true;
	}

	fzn_gui_rpc *m_rpc;
	fzn_rpc_quiet_t m_all = fzn_rpc_quiet_t();
	bool m_known = false;
	uint32_t m_now = 0;
	QByteArray m_key;
	QString m_name;
	QStringList m_names;
	std::function<void(bool)> m_open;
	std::function<void()> m_changed;
	QLabel *m_said, *m_dash, *m_through, *m_strip_said;
	QWidget *m_strip;
	QPushButton *m_close, *m_hour, *m_morning, *m_until, *m_off, *m_set, *m_strip_off;
	QCheckBox *m_here, *m_let, *m_hours, *m_day[7];
	QTimeEdit *m_from, *m_to;
};

#endif /* FZN_GUI_QUIET_PAGE_H */
