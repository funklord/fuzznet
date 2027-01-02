/*
 * What another program shares, sent to a conversation: fuzznet sec 1257,
 * the register's share target (sec 1070), which the holder put with the
 * conversation screens ("all belong in fuzznet").
 *
 * A HOST HANDS IT WHAT WAS SHARED -- a file by its path, or a text -- from
 * its platform: Android's SEND intent, a desktop's "open with", a drop.
 * The view says what it is (a file's name and size, the text itself, which
 * the person may change), lists this user's contacts and groups, which a
 * filter narrows, and sends to the one chosen: a file stored here, private,
 * and sent as a line that grants it to the conversation, as the
 * conversation's own Send a file does; a text as a line. The host is told
 * where it went, to open that conversation.
 *
 * WHERE THE HOST CAN SHOW THE CONVERSATION (`on_prepare`, sec 2320) nothing goes
 * from here to one person: what was shared is put before them in that
 * conversation, to be looked at, cut, written to and sent there. Several are
 * ticked instead, and it goes to them all from here.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as the
 * other views are. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_SHARE_VIEW_H
#define FZN_GUI_SHARE_VIEW_H

#include "notebook_view.h"

#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class fzn_notice_line;
struct fzn_gui_rpc;

class fzn_share_view : public QWidget {
public:
	fzn_share_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_share_view() override;

	/* WHAT WAS SHARED: files by their paths -- several, as a gallery's
	 * selection arrives -- and words, which may come with them (a browser
	 * sharing a picture and its link). Files replace files and words
	 * words; each keeps the other (sec 1573). Whether there is something
	 * to send. */
	bool set_file(const QString &path);
	bool set_files(const QStringList &paths);
	bool set_text(const QString &text);
	/* DON'T SEND: nothing is held after, and the host is told, to drop
	 * whatever copies it made (sec 1573). */
	void decline();
	void on_declined(std::function<void()> declined) { m_declined = std::move(declined); }

	/* PREPARED IN ITS CONVERSATION, sec 2320: with one chosen the button is
	 * "Next", and `prepare` is given whom, the files and the words. The host
	 * shows that conversation and hands them to
	 * fzn_conversation_view::share_in, with what removes its copies when they
	 * are over; one taken out here is not among them, and is the host's to
	 * remove. It may hide this view from in there, and not delete it. True,
	 * and nothing is held here, and neither on_sent nor on_declined is called.
	 * Set before the view is shown. Without it one is chosen and sent to, as before. */
	void on_prepare(std::function<bool(const QString &to, const QStringList &files, const QString &words)> prepare);

	/* Ask for this user's contacts and groups. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click: the
	 * filter, a conversation chosen by its row as listed (groups as
	 * `@NAME`), and Send. Whether it went. With on_prepare a row chosen is
	 * ticked beside the others, and chosen again no more. */
	void set_filter(const QString &words);
	void choose(int row);
	/* SENT WHILE THE PERSON GOES ON (sec 1710): begun, each file taken a
	 * step at a time, what it came to said when it ends. Whether it began. */
	bool send();
	/* LONG WORK RUNNING here, and stopping it. */
	bool working() const;
	void stop();

	/* WHERE IT WENT, a contact's name or `@GROUP`, once sent and nothing is
	 * held here since (sec 2202). Of several, once, and the first of them. */
	void on_sent(std::function<void(const QString &to)> told);

	/* WHAT IS ON SCREEN: what is shared, the conversations listed, the
	 * one chosen, or all of them, and the notice. */
	QString shared() const;
	QStringList listed() const;
	QString chosen() const;
	QStringList all_chosen() const;
	QString send_words() const;
	class fzn_staged_bar *row() const { return m_row; }
	QString status() const;

protected:
	void resizeEvent(class QResizeEvent *event) override;

private:
	void fit_low();
	class fzn_long_work *m_work = nullptr;
	struct sending;
	int send_step(sending *st);
	void sent(const sending &st);
	void tick(class QListWidgetItem *item);
	void may_send();
	struct fzn_gui_rpc *m_rpc;
	QStringList m_files;
	QStringList m_all;
	bool m_read = false; /* m_all is what the node said */
	std::function<void(const QString &)> m_sent;
	std::function<void()> m_declined;
	std::function<bool(const QString &, const QStringList &, const QString &)> m_prepare;
	/* TICKED, in the order they were; and what has gone where of what is held,
	 * so that what is sent again reaches nobody twice. */
	QStringList m_ticked;
	bool m_busy = false;
	QSet<QString> m_gone;
	QHash<QString, int> m_gone_pieces; /* of words past one line, how many went, where not all did */
	QString words_left(const QString &to, const QString &words) const;
	void fill();
	/* What is held, said, and Send offered or not. */
	void say_shared();
	bool holding() const;
	void let_go();

	QLabel *m_what, *m_to;
	class fzn_staged_bar *m_row;
	QLineEdit *m_text;
	QLineEdit *m_filter;
	QListWidget *m_list;
	/* A refill waits while a finger is down on the list (sec 1989). */
	class qtkit_refill *m_refill = nullptr;
	QPushButton *m_send;
	QPushButton *m_decline;
	fzn_notice_line *m_notice;
};

#endif /* FZN_GUI_SHARE_VIEW_H */
