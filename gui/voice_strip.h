/*
 * gui/voice_strip.h -- the voice message that plays, under the lines: fuzznet
 * sec 2321. Where it is, to be dragged or moved by the arrow keys five seconds
 * at a time; Pause and Play; how fast; and Stop.
 *
 * It is shown while one plays or is held, by `show_of`, and hides without one.
 * It plays nothing itself: what is pressed goes to the `fzn_voice_message`, and
 * whoever owns both calls `show_of` when that tells.
 *
 * TO A SCREEN READER the place is so many seconds, and not told as it goes by:
 * a voice over the voice each second is why nobody could hear a message who
 * used one.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_VOICE_STRIP_H
#define FZN_GUI_VOICE_STRIP_H

#include "plain_label.h"
#include "voice_message.h"
#include "voice_words.h"

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_value_guard.h>

#include <QAccessible>
#include <QAccessibleWidget>
#include <QBoxLayout>
#include <QFrame>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPushButton>
#include <QSlider>
#include <QStyle>
#include <QStyleOptionSlider>

#include <functional>

/* THE PLACE in a message, in milliseconds. A slider, and what moves it by itself
 * is not what moves it by hand: `show_at` tells nobody. */
class fzn_voice_place : public QSlider {
      public:
	static constexpr int STEP_MS = 5000, PAGE_MS = 15000;

	explicit fzn_voice_place(QWidget *parent) : QSlider(Qt::Horizontal, parent)
	{
		static const bool told = (QAccessible::installFactory(&fzn_voice_place::tell), true);

		(void)told;
		setTracking(false);
		setSingleStep(STEP_MS);
		setPageStep(PAGE_MS);
		setFocusPolicy(Qt::StrongFocus);
		/* FROM THE LEFT IN A PROGRAM THAT RUNS FROM THE RIGHT TOO, as every player's does:
		 * it is a place in time, and not in a text (sec 2370). */
		setLayoutDirection(Qt::LeftToRight);
	}
	std::function<void(int ms)> go;

	/* HOW LONG IT IS, to the nearest as the line's own words are, and never 0:00. */
	int seconds() const { return qMax(1, (maximum() + 500) / 1000); }
	QString words(int ms) const
	{
		return tr("%1 of %2").arg(fzn_voice_clock(qMin(ms / 1000, seconds())), fzn_voice_clock(seconds()));
	}
	void show_at(int ms)
	{
		if (!isSliderDown())
			setSliderPosition(ms);
	}
	void move_to(int ms)
	{
		const int to = qBound(minimum(), ms, maximum());

		setSliderPosition(to);
		if (go)
			go(to);
	}

      protected:
	/* FROM WHERE IT IS SHOWN, which a slider's own keys do not know: theirs go from
	 * the last place it was put by hand. */
	void keyPressEvent(QKeyEvent *event) override
	{
		const int on = isRightToLeft() ? -1 : 1;
		int by = 0;

		switch (event->key()) {
		case Qt::Key_Right: by = on * STEP_MS; break;
		case Qt::Key_Left: by = -on * STEP_MS; break;
		case Qt::Key_Up: by = STEP_MS; break;
		case Qt::Key_Down: by = -STEP_MS; break;
		case Qt::Key_PageUp: by = PAGE_MS; break;
		case Qt::Key_PageDown: by = -PAGE_MS; break;
		case Qt::Key_Home: by = minimum() - sliderPosition(); break;
		case Qt::Key_End: by = maximum() - sliderPosition(); break;
		default: event->ignore(); return;
		}
		event->accept();
		move_to(sliderPosition() + by);
	}
	/* WHERE IT IS PRESSED, and dragged on from there: a slider goes a page towards it. */
	void mousePressEvent(QMouseEvent *event) override
	{
		if (event->button() != Qt::LeftButton) {
			event->ignore();
			return;
		}
		event->accept();
		setSliderDown(true);
		setSliderPosition(under(event->pos().x()));
	}
	void mouseMoveEvent(QMouseEvent *event) override
	{
		if (isSliderDown())
			setSliderPosition(under(event->pos().x()));
	}
	void mouseReleaseEvent(QMouseEvent *event) override
	{
		if (event->button() != Qt::LeftButton || !isSliderDown())
			return;
		const int to = under(event->pos().x());

		setSliderDown(false);
		move_to(to);
	}
	/* NOT BY THE WHEEL, which over a conversation scrolls it. */
	void wheelEvent(QWheelEvent *event) override { event->ignore(); }

      private:
	int under(int x) const
	{
		QStyleOptionSlider option;

		initStyleOption(&option);
		const QRect groove = style()->subControlRect(QStyle::CC_Slider, &option, QStyle::SC_SliderGroove, this);
		const QRect handle = style()->subControlRect(QStyle::CC_Slider, &option, QStyle::SC_SliderHandle, this);
		return QStyle::sliderValueFromPosition(minimum(), maximum(), x - groove.x() - handle.width() / 2,
		                                       groove.width() - handle.width(), option.upsideDown);
	}

	/* WHAT A SCREEN READER IS TOLD OF IT: seconds. Its own slider's answer is a number of
	 * milliseconds, and the place where it was last put. */
	class told : public QAccessibleWidget, public QAccessibleValueInterface {
	      public:
		explicit told(fzn_voice_place *of) : QAccessibleWidget(of, QAccessible::Slider), m_of(of) {}
		void *interface_cast(QAccessible::InterfaceType type) override
		{
			/* NOT ON AN OLD ANDROID, where a value told ends the program
			 * (qtkit_value_guard.h); in words there, as below. */
			return type == QAccessible::ValueInterface && qtkit_values_told()
			               ? static_cast<QAccessibleValueInterface *>(this)
			               : QAccessibleWidget::interface_cast(type);
		}
		QString text(QAccessible::Text what) const override
		{
			if (what == QAccessible::Value || what == QAccessible::Description)
				return m_of->words(m_of->sliderPosition());
			return QAccessibleWidget::text(what);
		}
		QVariant currentValue() const override { return m_of->sliderPosition() / 1000; }
		void setCurrentValue(const QVariant &value) override { m_of->move_to(value.toInt() * 1000); }
		QVariant maximumValue() const override { return m_of->seconds(); }
		QVariant minimumValue() const override { return 0; }
		QVariant minimumStepSize() const override { return STEP_MS / 1000; }
		QStringList actionNames() const override
		{
			return QAccessibleWidget::actionNames() << increaseAction() << decreaseAction();
		}
		void doAction(const QString &name) override
		{
			if (name == increaseAction() || name == decreaseAction())
				m_of->move_to(m_of->sliderPosition() + (name == increaseAction() ? STEP_MS : -STEP_MS));
			else
				QAccessibleWidget::doAction(name);
		}

	      private:
		fzn_voice_place *m_of;
	};
	static QAccessibleInterface *tell(const QString &, QObject *object)
	{
		auto *of = dynamic_cast<fzn_voice_place *>(object);

		return of ? new told(of) : nullptr;
	}
};

class fzn_voice_strip : public QFrame {
      public:
	/* `voice` outlives no call made here: whoever owns it lets it go after this
	 * is hidden for good. */
	explicit fzn_voice_strip(fzn_voice_message *voice, QWidget *parent) : QFrame(parent), m_voice(voice)
	{
		setFrameShape(QFrame::StyledPanel);
		m_hold = new QPushButton(this);
		m_place = new fzn_voice_place(this);
		m_place->setAccessibleName(tr("Where in the voice message"));
		m_clock = fzn_plain_label(this);
		m_speed = new QPushButton(this);
		m_stop = new QPushButton(tr("Stop"), this);
		m_stop->setAccessibleName(tr("Stop the voice message"));
		m_rows = new QBoxLayout(QBoxLayout::LeftToRight, this);
		auto *place = new QHBoxLayout;
		place->addWidget(m_place, 1);
		place->addWidget(m_clock);
		m_buttons = new QHBoxLayout;
		m_buttons->addWidget(m_hold);
		m_buttons->addWidget(m_speed);
		m_buttons->addWidget(m_stop);
		m_rows->addLayout(place, 1);
		m_rows->addLayout(m_buttons);
		connect(m_hold, &QPushButton::clicked, this, [this]() { hold(); });
		connect(m_speed, &QPushButton::clicked, this, [this]() { faster(); });
		connect(m_stop, &QPushButton::clicked, this, [this]() { m_voice->stop(); });
		connect(m_place, &QSlider::sliderMoved, this, [this](int ms) { say_clock(ms); });
		m_place->go = [this](int ms) {
			m_voice->seek(ms);
			say_clock(ms);
		};
		say_speed();
		hide();
	}

	/* AS THE PLAYER IS NOW: shown while it has one, hidden without. */
	void show_of()
	{
		const bool on = m_voice->playing() || m_voice->paused();

		if (!on) {
			if (isHidden())
				return;
			/* THE FOCUS BACK to whoever gave it, not to what Qt finds next. */
			const bool had = isAncestorOf(focused());
			hide();
			if (had && left)
				left();
			return;
		}
		m_place->setRange(0, m_voice->length_ms());
		m_hold->setText(m_voice->playing() ? tr("Pause") : tr("Play"));
		m_hold->setAccessibleName(m_voice->playing() ? tr("Pause the voice message") : tr("Go on with the voice message"));
		say_speed();
		show_place();
		lay();
		show();
	}
	/* WHERE IT IS, as it goes. */
	void show_place()
	{
		if (m_place->isSliderDown())
			return;
		m_place->show_at(m_voice->position_ms());
		say_clock(m_voice->position_ms());
	}
	/* ONE BEGUN: said once, and not each second. */
	void begun() { qtkit_announce(this, tr("Playing a voice message, %1").arg(fzn_voice_clock(m_place->seconds()))); }

	/* PAUSE AND PLAY, as its button does. Whether there was one. */
	bool hold()
	{
		if (m_voice->playing()) {
			m_voice->pause();
			return true;
		}
		if (!m_voice->paused())
			return false;
		if (!m_voice->resume() && failed)
			failed();
		show_of();
		return true;
	}
	/* THE NEXT SPEED: 1, 1.5, 2 and 1 again, as messengers have it. */
	void faster()
	{
		m_voice->set_speed(m_voice->speed() < 150 ? 150 : m_voice->speed() < 200 ? 200 : 100);
		say_speed();
		qtkit_announce(this, m_speed->accessibleName());
	}
	std::function<void()> left;   /* hidden with the focus in it */
	std::function<void()> failed; /* Play pressed and it did not: the player's trouble() */

	QString said() const { return m_clock->text(); }
	fzn_voice_place *place() const { return m_place; }
	QList<QPushButton *> buttons() const { return { m_hold, m_speed, m_stop }; }
	void set_least_height(int px)
	{
		for (QPushButton *b : buttons())
			b->setMinimumHeight(px);
		m_place->setMinimumHeight(px);
		lay();
	}

      protected:
	void resizeEvent(QResizeEvent *event) override
	{
		QFrame::resizeEvent(event);
		lay();
	}
	/* ESCAPE STOPS IT, from any of its parts, as it lets go of what else stands here. */
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Escape)
			m_voice->stop();
		else
			QFrame::keyPressEvent(event);
	}

      private:
	static constexpr int PLACE_CHARS = 24;
	const QWidget *focused() const { return window()->focusWidget(); }
	void say_clock(int ms) { m_clock->setText(m_place->words(ms)); }
	void say_speed()
	{
		const QString times = locale().toString(m_voice->speed() / 100.0, 'g', 3);

		/*: How fast a voice message plays: 1x, 1.5x, 2x. */
		m_speed->setText(tr("%1x").arg(times));
		m_speed->setAccessibleName(tr("Speed: %1 times").arg(times));
		/* AS WIDE FOR EACH, so that nothing beside it moves under the finger. */
		const int now = m_speed->sizeHint().width();
		m_widest = qMax(m_widest, now);
		m_speed->setMinimumWidth(m_widest);
	}
	/* THE BUTTONS BENEATH where beside it they would leave too little to drag along, and not
	 * before: a phone held sideways has no height for two rows. */
	void lay()
	{
		int buttons = m_clock->sizeHint().width();

		for (const QPushButton *b : this->buttons())
			buttons += b->sizeHint().width() + m_rows->spacing();
		const QBoxLayout::Direction want = contentsRect().width() - buttons < PLACE_CHARS * fontMetrics().averageCharWidth()
		                                          ? QBoxLayout::TopToBottom
		                                          : QBoxLayout::LeftToRight;
		if (m_rows->direction() != want)
			m_rows->setDirection(want);
	}

	fzn_voice_message *m_voice;
	QBoxLayout *m_rows;
	QHBoxLayout *m_buttons;
	QPushButton *m_hold, *m_speed, *m_stop;
	fzn_voice_place *m_place;
	QLabel *m_clock;
	int m_widest = 0;
};

#endif /* FZN_GUI_VOICE_STRIP_H */
