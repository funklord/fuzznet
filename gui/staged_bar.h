/*
 * gui/staged_bar.h -- FILES CHOSEN AND NOT SENT YET, sec 2290, said over the line being
 * written: what goes, that what is written goes with it, and the way out. The conversation
 * keeps which files they are, one list to each conversation; this says them, and shows the
 * pictures among them small, each a button that opens it to be changed (sec 2302). Of several
 * each has a button that takes it out by itself (sec 2320).
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_STAGED_BAR_H
#define FZN_GUI_STAGED_BAR_H

#include "compact.h"
#include "picture_edit.h"
#include "plain_label.h"
#include "size_words.h"
#include "staged_file.h"
#include "own_way.h"

#include <QApplication>
#include <QFile>
#include <QFrame>
#include <QHash>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QStringList>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_picked.h>

#include <functional>
#include <memory>
#include <utility>

/* A PICTURE IN THE ROW, its longer side. */
#define FZN_STAGED_PICTURE_PX 56
/* THE NAME OF ONE THAT IS NO PICTURE, in letters: more is cut in its middle. */
#define FZN_STAGED_NAME_CHARS 16

/* ONE FILE'S PLACE IN THE ROW: Delete takes it out, from its picture as from its button. */
class fzn_staged_tile : public QFrame {
      public:
	using QFrame::QFrame;
	std::function<void()> take;

      protected:
	void keyPressEvent(QKeyEvent *event) override
	{
		if (event->key() == Qt::Key_Delete && take)
			take();
		else
			QFrame::keyPressEvent(event);
	}
};

class fzn_staged_bar : public QWidget {
      public:
	explicit fzn_staged_bar(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = m_all = new QVBoxLayout(this);
		auto *bar = new QHBoxLayout;
		auto *held = new QWidget;

		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_remove = new QPushButton(this);
		fzn_no_margins(col);
		fzn_no_margins(bar);
		bar->addWidget(m_said, 1);
		bar->addWidget(m_remove);
		/* ONE ROW HOWEVER MANY there are, which goes sideways: thirty photographs would push the
		 * line being written off a phone. */
		m_row = new QHBoxLayout(held);
		fzn_no_margins(m_row);
		m_row->addStretch(1);
		m_strip = new QScrollArea(this);
		m_strip->setFrameShape(QFrame::NoFrame);
		m_strip->setFocusPolicy(Qt::NoFocus);
		m_strip->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
		m_strip->setWidgetResizable(true);
		m_strip->setWidget(held);
		m_strip->hide();
		col->addLayout(bar, 1);
		col->addWidget(m_strip, 1);
		hide();
	}

	QPushButton *button() const { return m_remove; }
	QString said() const { return isHidden() ? QString() : m_said->text(); }

	/* ONE PRESSED, by its path. */
	void on_edit(std::function<void(const QString &path)> edit) { m_edit = std::move(edit); }
	/* ONE OF SEVERAL TAKEN OUT: who keeps the list takes it from there and says the rest. */
	void on_take_out(std::function<void(const QString &path)> take) { m_take = std::move(take); }
	/* THE PICTURES AND NAMES ALONE, where what goes is said elsewhere on the page. */
	void row_alone()
	{
		m_alone = true;
		m_said->hide();
		m_remove->hide();
	}
	/* THE PICTURE SHOWN FOR THE FILE, null for none, and its button, null where it cannot be
	 * changed: one that moves, is damaged or too large. */
	QPixmap picture(const QString &path) const { return m_pictures.value(path).small; }
	QToolButton *edit_button(const QString &path) const { return m_pictures.value(path).button; }
	/* WHAT TAKES THE FILE OUT, null where it is the only one: "Remove" does that. */
	QToolButton *take_button(const QString &path) const { return m_paths.size() > 1 ? m_pictures.value(path).take : nullptr; }
	void set_least_height(int px)
	{
		m_least = px;
		m_remove->setMinimumHeight(px);
		for (const shown &s : std::as_const(m_pictures))
			size(s);
		fit();
	}

	/* THE FILES AS THEY ARE, a screen reader told where they changed; none, and it is gone. */
	void say(const QStringList &paths)
	{
		const QString was = said();
		QString words;

		if (paths.size() == 1) {
			const qint64 size = QFileInfo(paths[0]).size();
			const QString name = fzn_attachment_name_shown(qtkit_picked_name(paths[0]));

			/* A PHONE'S PICKED FILE says its size to nobody before it is read. */
			words = (size > 0 ? tr("%1, %2, is ready to send. What you write goes with it.").arg(fzn_own_way(name), fzn_size_words((uint64_t)size))
			                  : tr("%1 is ready to send. What you write goes with it.").arg(fzn_own_way(name)));
		} else if (!paths.isEmpty()) {
			words = tr("%n file(s) are ready to send. What you write goes with the first.", nullptr, (int)paths.size());
		}
		m_said->setText(words);
		const bool several = paths.size() > 1;
		m_remove->setText(several ? tr("Remove all") : tr("Remove"));
		m_remove->setAccessibleName(several ? tr("Remove the files that were to be sent") : tr("Remove the file that was to be sent"));
		setVisible(!paths.isEmpty());
		if (!words.isEmpty() && words != was)
			qtkit_announce(m_alone ? (QWidget *)m_strip : m_said, m_took.isEmpty() ? words : tr("%1 is taken out. %2").arg(m_took, words));
		if (paths == m_paths)
			return;
		m_paths = paths;
		for (auto it = m_pictures.begin(); it != m_pictures.end();)
			if (paths.contains(it.key())) {
				++it;
			} else {
				/* LATER, as it may be its own button that was pressed. */
				it->tile->hide();
				m_row->removeWidget(it->tile);
				it->tile->deleteLater();
				it = m_pictures.erase(it);
			}
		for (int i = 0; i < paths.size(); i++) {
			if (!m_pictures.contains(paths[i]))
				m_pictures.insert(paths[i], tile(paths[i]));
			QFrame *const at = m_pictures[paths[i]].tile;
			if (m_row->indexOf(at) != i) {
				m_row->removeWidget(at);
				m_row->insertWidget(i, at);
			}
			dress(m_pictures[paths[i]]);
		}
		order();
		fit();
		look_next();
	}

      protected:
	void resizeEvent(QResizeEvent *event) override
	{
		QWidget::resizeEvent(event);
		fit();
	}

      private:
	/* WHAT IS SHOWN OF ONE: its picture once it is read, or its name, and what takes it out. */
	struct shown {
		QPixmap small;
		fzn_staged_tile *tile = nullptr;
		QLabel *name = nullptr;
		QWidget *place = nullptr; /* the button, or the picture alone */
		QToolButton *button = nullptr;
		QToolButton *take = nullptr;
		bool read = false;
	};

	shown tile(const QString &path)
	{
		const QString name = fzn_attachment_name_shown(qtkit_picked_name(path));
		shown s;

		s.tile = new fzn_staged_tile(m_strip->widget());
		auto *row = new QHBoxLayout(s.tile);
		fzn_no_margins(row);
		s.name = fzn_plain_label(s.tile);
		s.name->setText(s.name->fontMetrics().elidedText(name, Qt::ElideMiddle,
		                                                 s.name->fontMetrics().averageCharWidth() * FZN_STAGED_NAME_CHARS));
		s.name->setIndent(s.name->fontMetrics().averageCharWidth()); /* qtty-allow: a letter of it, off its frame */
		s.name->setAccessibleName(name);
		s.name->setToolTip(fzn_plain_tip(name));
		s.take = new QToolButton(s.tile);
		s.take->setText(QString(QChar(0x00d7)));
		s.take->setAutoRaise(true);
		s.take->setAccessibleName(tr("Take out %1").arg(fzn_own_way(name)));
		s.take->setToolTip(fzn_plain_tip(tr("Take out %1 and send the others").arg(fzn_own_way(name))));
		row->addWidget(s.name);
		row->addWidget(s.take);
		connect(s.take, &QToolButton::clicked, [this, path]() { take_out(path); });
		s.tile->take = [this, path]() {
			if (m_paths.size() > 1)
				take_out(path);
		};
		size(s);
		return s;
	}
	/* ONE ALONE is its picture, as its name and what removes it are beside it already. */
	void dress(const shown &s)
	{
		const bool several = m_paths.size() > 1;

		s.tile->setFrameShape(several ? QFrame::StyledPanel : QFrame::NoFrame);
		s.name->setVisible(several && !s.place);
		s.take->setVisible(several);
		s.tile->setVisible(several || s.place);
		s.tile->updateGeometry();
	}
	void size(const shown &s)
	{
		/* NEVER LESS THAN ITS PICTURE AND "Edit": given a least size that is, a row takes the least
		 * for what is wanted, and the word was cut off. */
		if (s.button) {
			s.button->ensurePolished();
			s.button->setMinimumSize(s.button->sizeHint().expandedTo(QSize(m_least, m_least)));
		}
		s.take->setMinimumSize(m_least, m_least);
		/* A FINGER LEAVES THE LINE BEING WRITTEN ITS FOCUS, sec 1751, and the keyboard with it. */
		s.take->setFocusPolicy(m_least ? Qt::TabFocus : Qt::StrongFocus);
	}
	/* TAB GOES ALONG THE ROW, whichever picture was read first. */
	void order()
	{
		QWidget *last = m_remove;

		for (const QString &path : std::as_const(m_paths)) {
			const shown s = m_pictures.value(path);

			for (QWidget *w : { (QWidget *)s.button, (QWidget *)s.take })
				if (w) {
					setTabOrder(last, w);
					last = w;
				}
		}
	}
	/* THE NEXT ONE HAS THE KEYBOARD AFTER, so that two are two presses. */
	void take_out(const QString path)
	{
		const int at = (int)m_paths.indexOf(path);
		const bool held = m_strip->isAncestorOf(QApplication::focusWidget());

		if (at < 0 || !m_take)
			return;
		m_took = fzn_attachment_name_shown(qtkit_picked_name(path));
		m_take(path);
		m_took.clear();
		if (!held || m_paths.isEmpty())
			return;
		const shown next = m_pictures.value(m_paths.value(qMin(at, (int)m_paths.size() - 1)));
		if (m_paths.size() > 1)
			next.take->setFocus(Qt::OtherFocusReason);
		else if (!m_alone)
			m_remove->setFocus(Qt::OtherFocusReason);
	}

	/* ONE AFTER ANOTHER, read beside the window: thirty at once would be thirty photographs
	 * unpacked. What is no picture is looked at once as well, and shows nothing. */
	void look_next()
	{
		if (m_reading.running())
			return;
		for (const QString &path : std::as_const(m_paths)) {
			if (m_pictures.value(path).read)
				continue;
			auto in = std::make_shared<QFile>(path);
			const int side = qRound(FZN_STAGED_PICTURE_PX * devicePixelRatioF());

			if (!fzn_open_picked(*in, QIODevice::ReadOnly)) {
				m_pictures[path].read = true;
				continue;
			}
			(void)m_reading.start(
			        [in, side]() {
				        fzn_picture_opened o = fzn_picture_open(*in, side);

				        o.bytes.clear();
				        return o;
			        },
			        [this, path](fzn_picture_opened &o) {
				        if (m_paths.contains(path))
					        put(path, o);
				        look_next();
			        });
			return;
		}
	}
	void put(const QString &path, const fzn_picture_opened &o)
	{
		const QString name = fzn_attachment_name_shown(qtkit_picked_name(path));
		shown &s = m_pictures[path];

		s.read = true;
		if (!o.got.image.isNull()) {
			s.small = QPixmap::fromImage(o.got.image);
			s.small.setDevicePixelRatio(devicePixelRatioF());
			/* NOT EDITED where nobody listens: a page that only sends. */
			if (o.may && m_edit) {
				s.button = new QToolButton(s.tile);
				s.button->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);
				s.button->setIcon(QIcon(s.small));
				s.button->setIconSize(s.small.deviceIndependentSize().toSize());
				s.button->setText(tr("Edit"));
				s.button->setAccessibleName(tr("Edit the picture %1").arg(fzn_own_way(name)));
				s.button->setToolTip(fzn_plain_tip(tr("Crop, turn or cover parts of %1 before it is sent").arg(fzn_own_way(name))));
				s.button->setFocusPolicy(Qt::StrongFocus);
				connect(s.button, &QToolButton::clicked, [this, path]() {
					if (m_edit)
						m_edit(path);
				});
				s.place = s.button;
			} else {
				auto *alone = fzn_plain_label(s.tile);

				alone->setPixmap(s.small);
				alone->setAccessibleName(tr("The picture %1, which goes as it is").arg(fzn_own_way(name)));
				s.place = alone;
			}
			((QHBoxLayout *)s.tile->layout())->insertWidget(0, s.place);
			s.place->show();
			size(s);
			dress(s);
			order();
		}
		fit();
	}
	void fit()
	{
		bool any = false;

		for (const shown &s : std::as_const(m_pictures))
			any = any || !s.tile->isHidden();
		const QSize need = m_strip->widget()->sizeHint();
		/* BESIDE THE WORDS ON A PHONE HELD SIDEWAYS, where a row more puts Send off the screen. */
		const bool beside = m_least && !m_alone && window()->width() > window()->height();

		m_all->setDirection(beside ? QBoxLayout::LeftToRight : QBoxLayout::TopToBottom);
		m_strip->setVisible(any);
		if (any)
			m_strip->setFixedHeight(/* qtty-allow: measured from what it holds, in whatever unit that is */
			        need.height() + (need.width() > (beside ? (width() - m_all->spacing()) / 2 : width()) ? m_strip->horizontalScrollBar()->sizeHint().height() : 0));
	}

	std::function<void(const QString &)> m_edit, m_take;
	QString m_took; /* the one just taken out, said with what is left */
	bool m_alone = false;
	QStringList m_paths;
	QHash<QString, shown> m_pictures;
	fzn_pool_job<fzn_picture_opened> m_reading;
	QScrollArea *m_strip;
	QHBoxLayout *m_row;
	QBoxLayout *m_all;
	QLabel *m_said;
	QPushButton *m_remove;
	int m_least = 0;
};

#endif /* FZN_GUI_STAGED_BAR_H */
