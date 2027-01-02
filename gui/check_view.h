/*
 * IS IT REALLY THEM, as a widget: fuzznet sec 1873. The number two contacts compare, shown
 * to be read aloud and as a code the other's camera reads; the other's typed or scanned
 * here; and this person's word that the two were the same, with when.
 *
 * A NUMBER THAT IS ANOTHER is said at once and as what it means: somebody may stand between,
 * and what to do. One that is the same is kept as checked without a further press, as that
 * was the question. Read aloud, nothing here hears it, and the button says so instead.
 *
 * HEARD AS ANOTHER, sec 2410, they say so too, and are told the same, with the way to block
 * whoever this is. That it was is not kept: a mark nobody can act on stays where the person
 * was removed and added anew.
 *
 * NOT CHECKED IS NO WARNING, as most never are.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CHECK_VIEW_H
#define FZN_GUI_CHECK_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QDateTime>
#include <QObject>
#include <QWidget>

#include <functional>
#include <utility>

class QBoxLayout;
class QImage;
class QLabel;
class QLineEdit;
class QPushButton;
class fzn_camera_feed;
class fzn_qr_frame_reader;
class fzn_qr_view;
struct fzn_gui_rpc;

/* WHAT CHECKED MEANS, in the words every view says it with (sec 2410). */
static inline QString fzn_checked_words(const QString &who, quint64 since)
{
	return QObject::tr("You compared numbers with %1 on %2: nobody stands between you.")
	        .arg(who, QDateTime::fromSecsSinceEpoch((qint64)since).toString(QStringLiteral("yyyy-MM-dd")));
}

class fzn_check_view : public QWidget {
public:
	fzn_check_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_check_view() override;

	/* WHOM, a contact by the key they are known by in 64 hex, and the name a person knows
	 * them by. Whether there is a number to compare. Nobody, and the camera off, for "". */
	bool show_for(const QString &key, const QString &name);

	/* WHAT A PERSON DOES, public because a headless test cannot click. What the other read
	 * out or sent, or a picture of their screen: whether it was the same. */
	bool compare(const QString &theirs);
	bool scan_frame(const QImage &frame);
	/* Their word, after hearing it read; or taken back. */
	bool say_checked(bool on);

	QString number() const; /* in fives, as shown */
	quint64 checked_s() const { return m_checked_s; }
	/* THEY ARE DIFFERENT, as a person says who heard another number: no longer checked where
	 * they were, and what to do said. */
	void say_different();
	/* THE WAY TO BLOCK them from there, the host's: offered where it gives one. */
	void on_block(std::function<bool()> block) { m_block_them = std::move(block); }
	bool block_offered() const;
	QString status() const;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	bool fail();
	void shown();
	void stop_camera();

	struct fzn_gui_rpc *m_rpc;
	QString m_key, m_name, m_digits;
	quint64 m_checked_s = 0;
	QLabel *m_intro, *m_number, *m_since, *m_status;
	fzn_qr_view *m_qr;
	QBoxLayout *m_shown; /* the number and the code */
	QLineEdit *m_theirs;
	QPushButton *m_same, *m_other, *m_block, *m_scan;
	std::function<bool()> m_block_them;
	fzn_camera_feed *m_camera;
	fzn_qr_frame_reader *m_reader;
	QByteArray m_scanned;
};

#endif /* FZN_GUI_CHECK_VIEW_H */
