/*
 * gui/pin_bar.h -- the line pinned for everybody in a conversation, sec 2277, above its
 * lines: its words on one row, as many as there is room for. Pressed, the line is shown in
 * its place; Unpin asks to have it there no more.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_PIN_BAR_H
#define FZN_GUI_PIN_BAR_H

#include "own_way.h"
#include "../messages/reply.h"

#include <QHBoxLayout>
#include <QPushButton>
#include <QResizeEvent>
#include <QWidget>

#include <functional>

/* 1 where `text` pins a line or none, `*out` then in words. */
static inline bool fzn_pin_said(const char *text, size_t len, bool own, QString *out)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	const int is = fzn_message_pin_parse(text, len, id);

	if (!is)
		return false;
	*out = is == 1 ? own ? QObject::tr("You pinned a line.") : QObject::tr("Pinned a line.")
	       : own  ? QObject::tr("You unpinned the line at the top.")
	              : QObject::tr("Unpinned the line at the top.");
	return true;
}

class fzn_pin_bar : public QWidget {
      public:
	explicit fzn_pin_bar(QWidget *of) : QWidget(of)
	{
		auto *row = new QHBoxLayout(this);

		row->setContentsMargins(0, 0, 0, 0); /* qtty-allow: none at all, in pixels or cells */
		m_go = new QPushButton(this);
		m_go->setObjectName(QStringLiteral("pinned_line"));
		/* AS MUCH OF IT AS FITS: its words ask for no room, and take no more than they fill. */
		m_go->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
		m_off = new QPushButton(tr("Unpin"), this);
		m_off->setAccessibleName(tr("Unpin the line for everybody"));
		row->addWidget(m_go, 1);
		row->addWidget(m_off);
		row->addStretch(0);
		connect(m_go, &QPushButton::clicked, this, [this] { run(go); });
		connect(m_off, &QPushButton::clicked, this, [this] { run(off); });
		hide();
	}
	std::function<void()> go, off;

	/* `words` OF THE LINE `id`, or an empty id for none. */
	void show_pin(const QByteArray &id, const QString &words)
	{
		const QString said = id.isEmpty() ? QString() : tr("Pinned: %1").arg(fzn_own_way(words.simplified()));

		if (id == m_id && said == m_said)
			return;
		m_id = id;
		m_said = said;
		m_go->setAccessibleName(said);
		m_go->setToolTip(said.toHtmlEscaped());
		fit();
		setVisible(!id.isEmpty());
	}
	const QByteArray &id() const { return m_id; }
	const QString &said() const { return m_said; }
	QList<QPushButton *> buttons() const { return { m_go, m_off }; }

      protected:
	void resizeEvent(QResizeEvent *e) override
	{
		QWidget::resizeEvent(e);
		fit();
	}

      private:
	static void run(const std::function<void()> &act)
	{
		if (act)
			act();
	}
	void fit()
	{
		m_go->setText(QString(m_said).replace(QLatin1Char('&'), QStringLiteral("&&")));
		m_go->setMaximumWidth(m_go->sizeHint().width());
		const int room = qMax(0, width() - m_off->sizeHint().width() - 3 * m_go->fontMetrics().averageCharWidth());
		QString words = m_go->fontMetrics().elidedText(m_said, Qt::ElideRight, room);

		m_go->setText(words.replace(QLatin1Char('&'), QStringLiteral("&&")));
	}
	QByteArray m_id;
	QString m_said;
	QPushButton *m_go, *m_off;
};

#endif /* FZN_GUI_PIN_BAR_H */
