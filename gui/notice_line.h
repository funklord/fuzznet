/*
 * One line saying what just happened, or offering the one thing to do next,
 * with a Dismiss: fuzznet sec 1253, fuzzypickles' notice bar (its sec 209,
 * the inline replacement for a message box), asked of the conversation
 * (fuzzypickles' 1700Z item: "notices with one action each").
 *
 * SAID: what an act came to, or why it failed, with no action. OFFERED: one
 * action, its words on the button -- "Keep this sticker pack", "Save the
 * file" -- so a page carries the button that fits the line chosen rather
 * than every button any line could want, most of them disabled.
 *
 * WHOSE IT IS, for the fault sec 1224 found in every view -- a refresh
 * dropping the answer to the person's last act: a host's refresh says
 * through `say(text, true)` and clears only what it said itself
 * (`from_refresh`), so "Saved ..." survives the next poll and is gone when
 * the person dismisses it or does something else.
 *
 * TOUCH: `set_touch(true)` makes both buttons at least
 * FZN_NOTICE_LINE_TOUCH_PX tall, a finger's target on a phone.
 *
 * Header-only, with no Q_OBJECT, so a host needs no moc for it.
 */
#ifndef FZN_GUI_NOTICE_LINE_H
#define FZN_GUI_NOTICE_LINE_H

#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_announce.h>
#include "plain_label.h"
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QResizeEvent>
#include <QString>
#include <QTimer>

#include <functional>
#include <utility>

/* A FINGER'S TARGET, in logical pixels: Android's 48 dp, which Qt's logical
 * pixel is on a phone. */
#define FZN_NOTICE_LINE_TOUCH_PX 48

/* HOW LONG WHAT IS SAID BRIEFLY STAYS: long enough to be read twice. */
#define FZN_NOTICE_LINE_BRIEF_MS 6000

class fzn_notice_line : public QFrame {
public:
	explicit fzn_notice_line(QWidget *parent = nullptr) : QFrame(parent)
	{
		setFrameShape(QFrame::StyledPanel);
		m_text = fzn_plain_label(this);
		m_text->setWordWrap(true);
		m_text->setTextInteractionFlags(Qt::TextSelectableByMouse);
		m_action = new QPushButton(this);
		m_second = new QPushButton(this);
		m_second->hide();
		m_dismiss = new QPushButton(tr("Dismiss"), this);
		m_dismiss->setAccessibleName(tr("Dismiss this notice"));
		/* THE BUTTONS UNDER THE WORDS where beside them they would be cut
		 * (fuzzypickles' Android walk, item 10): at a phone's font scale
		 * 2.0, "Save the file" was clipped beside the words it offers. */
		m_row = new QBoxLayout(QBoxLayout::LeftToRight, this);
		m_row->addWidget(m_text, 1);
		/* AND UNDER EACH OTHER where the three are wider than the screen, sec 2370. */
		auto *at_end = new QHBoxLayout;
		auto *buttons = new qtkit_flow_layout(nullptr, 0, -1, -1);
		at_end->addStretch(1);
		at_end->addLayout(buttons);
		buttons->addWidget(m_action);
		buttons->addWidget(m_second);
		buttons->addWidget(m_dismiss);
		m_row->addLayout(at_end);
		connect(m_action, &QPushButton::clicked, [this]() { (void)act(); });
		connect(m_second, &QPushButton::clicked, [this]() { (void)act_second(); });
		connect(m_dismiss, &QPushButton::clicked, [this]() { clear(); });
		/* WHAT IS SAID BRIEFLY GOES BY ITSELF, unless said over. */
		m_brief = new QTimer(this);
		m_brief->setSingleShot(true);
		m_brief->setInterval(FZN_NOTICE_LINE_BRIEF_MS);
		connect(m_brief, &QTimer::timeout, [this]() {
			if (!m_act && m_text->text() == m_brief_text)
				clear();
		});
		clear();
	}

	/* SAID, AND GONE BY ITSELF after FZN_NOTICE_LINE_BRIEF_MS unless said
	 * over (fuzzypickles' Android walk, item 8): "Sent list.txt, 19 bytes."
	 * stood over the line being written until it was dismissed, after
	 * every file. For what an act came to that needs nothing more. */
	void say_briefly(const QString &text)
	{
		say(text);
		m_brief_text = text;
		m_brief->start();
	}
	/* WHAT THE DISMISS BESIDE IT IS HEARD AS, where a view has two such lines. */
	void name_dismiss(const QString &words) { m_dismiss->setAccessibleName(words); }
	/* A TEST'S OWN WAIT, rather than six seconds. */
	void set_brief_ms(int ms) { m_brief->setInterval(ms); }

	/* SAID, with no action. Empty clears. A refresh passes `from_refresh`. */
	void say(const QString &text, bool from_refresh = false)
	{
		if (m_brief)
			m_brief->stop();
		m_act = nullptr;
		m_refresh = from_refresh;
		m_act_second = nullptr;
		m_text->setText(text);
		m_action->setText(QString());
		m_action->hide();
		m_second->setText(QString());
		m_second->hide();
		setVisible(!text.isEmpty());
		heard(text, from_refresh);
		/* TOLD, sec 1533: what an act came to, for a host's log -- not a
		 * refresh's word, nor an offer. */
		if (m_said && !text.isEmpty() && !from_refresh)
			m_said(text);
	}

	/* WHO HEARS what is said: a host's log. */
	void on_said(std::function<void(const QString &)> said) { m_said = std::move(said); }
	/* TOLD THE HOST'S LOG as what an act came to, for words then offered
	 * with what can be done next ("Saved ..." with Open). */
	void told(const QString &text)
	{
		if (m_said && !text.isEmpty())
			m_said(text);
	}

	/* OFFERED: one action, `action` its words. */
	void offer(const QString &text, const QString &action, std::function<void()> act)
	{
		m_brief->stop();
		m_act = std::move(act);
		m_act_second = nullptr;
		m_refresh = false;
		m_text->setText(text);
		m_action->setText(action);
		m_action->setVisible(!action.isEmpty() && m_act);
		m_second->setText(QString());
		m_second->hide();
		setVisible(!text.isEmpty());
		heard(text, false);
		lay_buttons();
	}

	/* OFFERED TWO WAYS, for what has two next steps that are equals -- a
	 * file saved, opened or shown in its folder (fuzzypickles' media walk,
	 * item 5): `second` beside the first. */
	void offer(const QString &text, const QString &action, std::function<void()> act, const QString &second,
	           std::function<void()> act_second)
	{
		offer(text, action, std::move(act));
		m_act_second = std::move(act_second);
		m_second->setText(second);
		m_second->setVisible(!second.isEmpty() && m_act_second);
		lay_buttons();
	}

	void clear() { say(QString()); }

	/* THE ACTION PRESSED, as the button does, for a host or a test. Whether
	 * there was one. The offer is cleared first and the action run after,
	 * so what the action says stands -- and an action that says what it
	 * came to elsewhere, or nothing, leaves no question standing: "Share
	 * stuga.jpg with bo?" stayed above "stuga.jpg is shared with bo.", and
	 * "Answer this line with the next one you send" beside "Replying to"
	 * (fuzzypickles' group week, item 6). */
	bool act()
	{
		if (!m_act)
			return false;
		const std::function<void()> run = m_act;
		clear();
		run();
		return true;
	}

	/* THE SECOND ACTION PRESSED, as act() is. */
	bool act_second()
	{
		if (!m_act_second)
			return false;
		const std::function<void()> then = m_act_second;
		clear();
		then();
		return true;
	}

	QString text() const { return m_text->text(); }
	QString action() const { return m_act ? m_action->text() : QString(); }
	QString second_action() const { return m_act_second ? m_second->text() : QString(); }
	bool from_refresh() const { return m_refresh; }
	bool offering() const { return static_cast<bool>(m_act); }

	void set_touch(bool on)
	{
		for (QPushButton *b : { m_action, m_second, m_dismiss })
			b->setMinimumHeight(on ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	}

protected:
	void resizeEvent(QResizeEvent *event) override
	{
		QFrame::resizeEvent(event);
		lay_buttons();
	}

private:
	/* SAID TO A SCREEN READER TOO, as qtkit_notice_bar says it: a notice
	 * appearing was silent to somebody who cannot see it appear
	 * (fuzzypickles' a11y walk). A refresh's words are said when they
	 * change, not at every poll; an act's every time. As an announcement
	 * with its words (qtkit_announce): QAccessible::Alert, raised here
	 * before, Qt passes on to no screen reader on Linux or Android, sec
	 * 2045. */
	void heard(const QString &text, bool from_refresh)
	{
		if (text.isEmpty()) {
			m_heard.clear();
			return;
		}
		if (from_refresh && text == m_heard)
			return;
		m_heard = text;
		setAccessibleName(text);
		qtkit_announce(this, text);
	}

	/* BENEATH where the buttons would take more than half the width, so
	 * neither they nor the words are cut. */
	void lay_buttons()
	{
		const int buttons = (m_action->isHidden() ? 0 : m_action->sizeHint().width())
		                    + (m_second->isHidden() ? 0 : m_second->sizeHint().width()) + m_dismiss->sizeHint().width()
		                    + m_row->spacing();
		const QBoxLayout::Direction want = 2 * buttons > contentsRect().width() ? QBoxLayout::TopToBottom
		                                                                         : QBoxLayout::LeftToRight;
		if (m_row->direction() != want)
			m_row->setDirection(want);
	}

	QBoxLayout *m_row = nullptr;
	QTimer *m_brief = nullptr;
	QString m_brief_text;
	QLabel *m_text;
	QPushButton *m_action;
	QPushButton *m_second;
	QPushButton *m_dismiss;
	std::function<void()> m_act;
	std::function<void()> m_act_second;
	std::function<void(const QString &)> m_said;
	bool m_refresh = false;
	QString m_heard;
};

#endif /* FZN_GUI_NOTICE_LINE_H */
