/* See load_view.h. */

#include "load_view.h"
#include "contrast.h"

#include "plain_label.h"
#include "tab_as_read.h"

#include <QFontMetrics>
#include <QLabel>
#include <QPainter>
#include <QScrollArea>
#include <QScrollBar>
#include <QVBoxLayout>

#define PAD 6
#define CELL_MIN 8
#define CELL_MAX 18
#define CELL_GAP 2

/* HOW FULL: there is room, it is busy, there is none left. */
static QColor fullness(int percent)
{
	return percent >= 90 ? QColor(0xd6, 0x45, 0x45) : percent >= 70 ? QColor(0xd9, 0x9a, 0x1c) : QColor(0x3a, 0x9d, 0x5d);
}

static QString gigabytes(quint64 bytes)
{
	const double g = (double)bytes / (1024.0 * 1024.0 * 1024.0);

	return QString::number(g, 'f', g < 100.0 ? 1 : 0);
}

static int share(quint64 used, quint64 all)
{
	return all ? (int)qMin<quint64>(100u, (used * 100u + all / 2u) / all) : FZN_LOAD_UNKNOWN;
}

/* ONE HOST. */
class fzn_load_host : public QWidget {
public:
	explicit fzn_load_host(QWidget *parent) : QWidget(parent)
	{
		QSizePolicy p(QSizePolicy::Expanding, QSizePolicy::Fixed);

		p.setHeightForWidth(true);
		setSizePolicy(p);
	}

	void set(const fzn_load_row &row)
	{
		const bool as_tall = row.cpus.size() == m_row.cpus.size() && row.cards.size() == m_row.cards.size()
		                     && (row.away_s > 0) == (m_row.away_s > 0) && row.waits == m_row.waits
		                     && row.instead == m_row.instead;

		m_row = row;
		setAccessibleName(said());
		setToolTip(m_row.cpus.isEmpty() ? QString() : tr("%n processor(s)", nullptr, (int)m_row.cpus.size()));
		if (!as_tall)
			updateGeometry();
		update();
	}

	QString said() const
	{
		QStringList w;

		w << name();
		if (!m_row.instead.isEmpty())
			return w.join(QString()) + QStringLiteral(", ") + m_row.instead;
		if (grey())
			w << away();
		else if (m_row.waits && m_row.away_s > 0)
			w << tr("as it said %1 ago, asked in turns").arg(ago());
		if (m_row.load_100 != FZN_LOAD_UNKNOWN)
			w << tr("load %1").arg(load());
		if (m_row.busy != FZN_LOAD_UNKNOWN)
			w << tr("processors %1%").arg(m_row.busy);
		if (m_row.memory)
			w << tr("memory %1%").arg(share(m_row.memory_used, m_row.memory));
		for (int i = 0; i < m_row.cards.size(); i++)
			if (m_row.cards[i].busy != FZN_LOAD_UNKNOWN)
				w << tr("%1 %2%").arg(card(i)).arg(m_row.cards[i].busy);
		return w.join(QStringLiteral(", "));
	}

	int heightForWidth(int w) const override
	{
		return drawn(nullptr, w);
	}
	QSize sizeHint() const override { return QSize(320, heightForWidth(320)); }
	QSize minimumSizeHint() const override { return QSize(200, line() + 2 * PAD); }

protected:
	void paintEvent(QPaintEvent *) override
	{
		QPainter p(this);

		(void)drawn(&p, width());
	}

private:
	fzn_load_row m_row;

	int line() const { return fontMetrics().height(); }
	/* NOT HEARD FROM: one waiting its turn (sec 2053) is not, what it said last being no
	 * silence. */
	bool grey() const { return m_row.away_s > 0 && !m_row.waits; }
	QString name() const
	{
		const QString n = m_row.name.isEmpty() ? m_row.key.left(16) : m_row.name;

		return m_row.visited ? tr("%1 (visited)").arg(n) : n;
	}
	QString ago() const
	{
		return m_row.away_s < 120    ? tr("%n second(s)", nullptr, m_row.away_s)
		       : m_row.away_s < 7200 ? tr("%n minute(s)", nullptr, m_row.away_s / 60)
		                             : tr("%n hour(s)", nullptr, m_row.away_s / 3600);
	}
	QString load() const { return QString::number(m_row.load_100 / 100.0, 'f', 2); }
	QString card(int i) const
	{
		return !m_row.cards[i].name.isEmpty() ? m_row.cards[i].name
		       : m_row.cards.size() > 1       ? tr("Graphics %1").arg(i + 1)
		                                      : tr("Graphics");
	}
	QString away() const
	{
		return m_row.away_s < 120    ? tr("not heard for %n second(s)", nullptr, m_row.away_s)
		       : m_row.away_s < 7200 ? tr("not heard for %n minute(s)", nullptr, m_row.away_s / 60)
		                             : tr("not heard for %n hour(s)", nullptr, m_row.away_s / 3600);
	}

	/* A LINE: what it is, its bar, and the number. The next one's top. */
	int bar(QPainter *p, int w, int y, const QString &what, int percent, const QString &number) const
	{
		if (p) {
			const QFontMetrics m = fontMetrics();
			const int left = qMin(w / 3, m.horizontalAdvance(tr("Graphics memory")) + PAD),
			          right = m.horizontalAdvance(QStringLiteral("000.0 / 000.0 GB")) + PAD;
			const QRect track(PAD + left, y + 2, qMax(10, w - 2 * PAD - left - right), line() - 4);

			p->setPen(words());
			p->drawText(QRect(PAD, y, left - PAD, line()), Qt::AlignLeft | Qt::AlignVCenter,
			            m.elidedText(what, Qt::ElideRight, left - PAD));
			p->drawText(QRect(w - PAD - right, y, right, line()), Qt::AlignRight | Qt::AlignVCenter, number);
			fill(p, track, percent, false);
		}
		return y + line() + 2;
	}

	QColor words() const
	{
		/* DIMMED, AND STILL READ (fuzzypickles' a11y walk). */
		return grey() || !m_row.instead.isEmpty() ? fzn_dim(palette(), QPalette::WindowText, QPalette::Window)
		                                          : palette().color(QPalette::WindowText);
	}

	void fill(QPainter *p, const QRect &track, int percent, bool up) const
	{
		QColor back = palette().color(QPalette::WindowText);

		back.setAlpha(34);
		p->fillRect(track, back);
		if (percent <= 0)
			return;
		const QColor c = grey() ? palette().color(QPalette::Disabled, QPalette::WindowText) : fullness(percent);

		/* A LITTLE IS SEEN: one point, however small the share. */
		if (up) {
			const int h = qMax(1, track.height() * qMin(percent, 100) / 100);

			p->fillRect(QRect(track.left(), track.bottom() + 1 - h, track.width(), h), c);
		} else {
			p->fillRect(QRect(track.topLeft(), QSize(qMax(1, track.width() * qMin(percent, 100) / 100), track.height())), c);
		}
	}

	/* DRAWN, or with no painter measured: one walk, so the two cannot differ. */
	int drawn(QPainter *p, int w) const
	{
		const QString dash = QStringLiteral("–");
		int y = PAD, i;

		if (p) {
			QFont bold = font();
			const QString right = grey()                                ? away()
			                      : m_row.load_100 == FZN_LOAD_UNKNOWN ? QString()
			                      : m_row.waits && m_row.away_s > 0    ? tr("load %1, %2 ago").arg(load(), ago())
			                                                           : tr("load %1").arg(load());
			const int r = fontMetrics().horizontalAdvance(right);

			bold.setBold(true);
			p->setPen(words());
			p->drawText(QRect(PAD, y, w - 2 * PAD, line()), Qt::AlignRight | Qt::AlignVCenter, right);
			p->setFont(bold);
			p->drawText(QRect(PAD, y, qMax(0, w - 3 * PAD - r), line()), Qt::AlignLeft | Qt::AlignVCenter,
			            QFontMetrics(bold).elidedText(name(), Qt::ElideRight, qMax(0, w - 3 * PAD - r)));
			p->setFont(font());
		}
		y += line() + 2;
		if (!m_row.instead.isEmpty()) {
			/* IN WORDS, as many lines as they take. */
			const QRect room(PAD, y, qMax(10, w - 2 * PAD), 1 << 16);
			const QRect took = fontMetrics().boundingRect(room, Qt::AlignLeft | Qt::TextWordWrap, m_row.instead);

			if (p)
				p->drawText(room, Qt::AlignLeft | Qt::TextWordWrap, m_row.instead);
			return took.bottom() + 1 + PAD;
		}
		y = bar(p, w, y, tr("Processors"), m_row.busy, m_row.busy == FZN_LOAD_UNKNOWN ? dash : tr("%1%").arg(m_row.busy));
		if (!m_row.cpus.isEmpty()) {
			const int n = (int)m_row.cpus.size(), room = qMax(CELL_MIN, w - 2 * PAD),
			          cell = qBound(CELL_MIN, room / n - CELL_GAP, CELL_MAX), across = qMax(1, (room + CELL_GAP) / (cell + CELL_GAP)),
			          tall = line() + 2;

			for (i = 0; p && i < n; i++)
				fill(p, QRect(PAD + (i % across) * (cell + CELL_GAP), y + (i / across) * (tall + CELL_GAP), cell, tall), m_row.cpus[i], true);
			y += (n + across - 1) / across * (tall + CELL_GAP) + 2;
		}
		y = bar(p, w, y, tr("Memory"), share(m_row.memory_used, m_row.memory),
		        m_row.memory ? tr("%1 / %2 GB").arg(gigabytes(m_row.memory_used), gigabytes(m_row.memory)) : dash);
		for (i = 0; i < m_row.cards.size(); i++) {
			const fzn_load_card &c = m_row.cards[i];

			y = bar(p, w, y, card(i), c.busy, c.busy == FZN_LOAD_UNKNOWN ? dash : tr("%1%").arg(c.busy));
			if (c.memory)
				y = bar(p, w, y, tr("%1 memory").arg(card(i)), share(c.memory_used, c.memory),
				        tr("%1 / %2 GB").arg(gigabytes(c.memory_used), gigabytes(c.memory)));
		}
		return y + PAD;
	}
};

fzn_load_view::fzn_load_view(QWidget *parent) : QWidget(parent)
{
	auto *all = new QVBoxLayout(this);

	all->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	m_notice = fzn_plain_label(tr("No host has said how hard it works yet."), this);
	m_notice->setWordWrap(true);
	all->addWidget(m_notice);
	m_scroll = new QScrollArea(this);
	m_scroll->setWidgetResizable(true);
	m_scroll->setFrameShape(QFrame::NoFrame);
	m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
	m_scroll->setAccessibleName(tr("How hard each host works"));
	m_list = new QWidget(m_scroll);
	m_rows = new QVBoxLayout(m_list);
	m_rows->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
	m_rows->addStretch(1);
	m_scroll->setWidget(m_list);
	all->addWidget(m_scroll, 1);
	fzn_tab_as_read(this);
}

void fzn_load_view::set_rows(const QList<fzn_load_row> &rows)
{
	/* THE SAME WIDGETS GO ON, each given its row: a sample every two seconds must move
	 * nothing but the bars. */
	while (m_hosts.size() > rows.size())
		delete m_hosts.takeLast();
	while (m_hosts.size() < rows.size()) {
		m_hosts.append(new fzn_load_host(m_list));
		m_rows->insertWidget((int)m_hosts.size() - 1, m_hosts.last());
	}
	for (int i = 0; i < rows.size(); i++)
		m_hosts[i]->set(rows[i]);
	if (!rows.isEmpty())
		set_notice(QString());
	else
		set_notice(tr("No host has said how hard it works yet."));
}

void fzn_load_view::set_notice(const QString &words)
{
	m_notice->setText(words);
	m_notice->setVisible(!words.isEmpty());
}

QString fzn_load_view::said(int i) const
{
	return i >= 0 && i < m_hosts.size() ? m_hosts[i]->said() : QString();
}
