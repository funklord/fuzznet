/*
 * gui/staged_bar.h -- FILES CHOSEN AND NOT SENT YET, sec 2290, said over the line being
 * written: what goes, that what is written goes with it, and the way out. The conversation
 * keeps which files they are, one list to each conversation; this says them, and shows the
 * pictures among them small, each a button that opens it to be changed (sec 2302).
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

#include <QFile>
#include <QHash>
#include <QHBoxLayout>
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

class fzn_staged_bar : public QWidget {
      public:
	explicit fzn_staged_bar(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *col = new QVBoxLayout(this);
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
		col->addLayout(bar);
		col->addWidget(m_strip);
		hide();
	}

	QPushButton *button() const { return m_remove; }
	QString said() const { return isHidden() ? QString() : m_said->text(); }

	/* ONE PRESSED, by its path. */
	void on_edit(std::function<void(const QString &path)> edit) { m_edit = std::move(edit); }
	/* THE PICTURE SHOWN FOR THE FILE, null for none, and its button, null where it cannot be
	 * changed: one that moves, is damaged or too large. */
	QPixmap picture(const QString &path) const { return m_pictures.value(path).small; }
	QToolButton *edit_button(const QString &path) const { return m_pictures.value(path).button; }
	void set_least_height(int px)
	{
		m_least = px;
		m_remove->setMinimumHeight(px);
		for (const shown &s : std::as_const(m_pictures))
			if (s.button)
				s.button->setMinimumSize(px, px);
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
			words = (size > 0 ? tr("%1, %2, is ready to send. What you write goes with it.").arg(name, fzn_size_words((uint64_t)size))
			                  : tr("%1 is ready to send. What you write goes with it.").arg(name));
		} else if (!paths.isEmpty()) {
			words = tr("%n file(s) are ready to send. What you write goes with the first.", nullptr, (int)paths.size());
		}
		m_said->setText(words);
		m_remove->setText(tr("Remove"));
		m_remove->setAccessibleName(paths.size() > 1 ? tr("Remove the files that were to be sent") : tr("Remove the file that was to be sent"));
		setVisible(!paths.isEmpty());
		if (!words.isEmpty() && words != was)
			qtkit_announce(m_said, words);
		if (paths == m_paths)
			return;
		m_paths = paths;
		for (auto it = m_pictures.begin(); it != m_pictures.end();)
			if (paths.contains(it.key())) {
				++it;
			} else {
				delete it->place;
				it = m_pictures.erase(it);
			}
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
	struct shown {
		QPixmap small;
		QWidget *place = nullptr; /* the button, or the picture alone */
		QToolButton *button = nullptr;
	};

	/* ONE AFTER ANOTHER, read beside the window: thirty at once would be thirty photographs
	 * unpacked. What is no picture is looked at once as well, and shows nothing. */
	void look_next()
	{
		if (m_reading.running())
			return;
		for (const QString &path : std::as_const(m_paths)) {
			if (m_pictures.contains(path))
				continue;
			auto in = std::make_shared<QFile>(path);
			const int side = qRound(FZN_STAGED_PICTURE_PX * devicePixelRatioF());

			if (!fzn_open_picked(*in, QIODevice::ReadOnly)) {
				m_pictures.insert(path, shown());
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
		shown s;

		if (!o.got.image.isNull()) {
			s.small = QPixmap::fromImage(o.got.image);
			s.small.setDevicePixelRatio(devicePixelRatioF());
			if (o.may) {
				s.button = new QToolButton(m_strip->widget());
				s.button->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);
				s.button->setIcon(QIcon(s.small));
				s.button->setIconSize(s.small.deviceIndependentSize().toSize());
				s.button->setText(tr("Edit"));
				s.button->setAccessibleName(tr("Edit the picture %1").arg(name));
				s.button->setToolTip(fzn_plain_tip(tr("Crop, turn or cover parts of %1 before it is sent").arg(name)));
				s.button->setFocusPolicy(Qt::StrongFocus);
				s.button->setMinimumSize(m_least, m_least);
				connect(s.button, &QToolButton::clicked, [this, path]() {
					if (m_edit)
						m_edit(path);
				});
				s.place = s.button;
			} else {
				auto *alone = fzn_plain_label(m_strip->widget());

				alone->setPixmap(s.small);
				alone->setAccessibleName(tr("The picture %1, which goes as it is").arg(name));
				s.place = alone;
			}
			/* WHERE ITS FILE STANDS among them, whichever was read first. */
			int at = 0;
			for (const QString &p : std::as_const(m_paths)) {
				if (p == path)
					break;
				at += m_pictures.value(p).place ? 1 : 0;
			}
			m_row->insertWidget(at, s.place, 0, Qt::AlignBottom);
			s.place->show();
		}
		m_pictures.insert(path, s);
		fit();
	}
	void fit()
	{
		bool any = false;

		for (const shown &s : std::as_const(m_pictures))
			any = any || s.place;
		const QSize need = m_strip->widget()->sizeHint();

		m_strip->setVisible(any);
		if (any)
			m_strip->setFixedHeight(/* qtty-allow: measured from what it holds, in whatever unit that is */
			        need.height() + (need.width() > width() ? m_strip->horizontalScrollBar()->sizeHint().height() : 0));
	}

	std::function<void(const QString &)> m_edit;
	QStringList m_paths;
	QHash<QString, shown> m_pictures;
	fzn_pool_job<fzn_picture_opened> m_reading;
	QScrollArea *m_strip;
	QHBoxLayout *m_row;
	QLabel *m_said;
	QPushButton *m_remove;
	int m_least = 0;
};

#endif /* FZN_GUI_STAGED_BAR_H */
