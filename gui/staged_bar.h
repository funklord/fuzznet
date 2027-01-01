/*
 * gui/staged_bar.h -- FILES CHOSEN AND NOT SENT YET, sec 2290, said over the line being
 * written: what goes, that what is written goes with it, and the way out. The conversation
 * keeps which files they are, one list to each conversation; this says them.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_STAGED_BAR_H
#define FZN_GUI_STAGED_BAR_H

#include "compact.h"
#include "plain_label.h"
#include "size_words.h"
#include "staged_file.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QStringList>
#include <QWidget>

#include <qtkit/qtkit_announce.h>
#include <qtkit/qtkit_picked.h>

class fzn_staged_bar : public QWidget {
      public:
	explicit fzn_staged_bar(QWidget *parent = nullptr) : QWidget(parent)
	{
		auto *bar = new QHBoxLayout(this);

		m_said = fzn_plain_label(this);
		m_said->setWordWrap(true);
		m_remove = new QPushButton(this);
		fzn_no_margins(bar);
		bar->addWidget(m_said, 1);
		bar->addWidget(m_remove);
		hide();
	}

	QPushButton *button() const { return m_remove; }
	QString said() const { return isHidden() ? QString() : m_said->text(); }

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
	}

      private:
	QLabel *m_said;
	QPushButton *m_remove;
};

#endif /* FZN_GUI_STAGED_BAR_H */
