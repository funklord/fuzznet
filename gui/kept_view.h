/*
 * THE LINES A PERSON KEEPS, as a widget: fuzznet sec 2185. From every conversation, the one
 * kept last at the top, each with who said it, where and when over its words, as WhatsApp's
 * starred messages and Telegram's saved ones are listed. A box finds words among them.
 *
 * A row chosen is shown in its conversation by the host, which `on_open` tells, or kept no
 * more. One whose conversation no longer has it says so, and is still read here: this is
 * then the only copy, so letting it go is asked twice.
 *
 * Kept and let go for this user alone, on all their devices.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`).
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_KEPT_VIEW_H
#define FZN_GUI_KEPT_VIEW_H

#include "hidden_file_words.h"
#include "notebook_view.h"
#include "press_again.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
struct fzn_gui_rpc;

/* How many rows are laid out at once; "Show more" adds as many again. */
#define FZN_KEPT_ROWS 200

class fzn_kept_view : public QWidget {
public:
	fzn_kept_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_kept_view() override;

	/* Read again. Whether the node answered. */
	bool refresh();

	/* TO ITS PLACE: `conversation` NAME or `@NAME` as the conversation view opens one, its
	 * key, and the line's id for `show_line`. */
	void on_open(std::function<void(const QString &conversation, const QByteArray &key, const QByteArray &id)> open);
	/* A HOST'S WORDS for a file not to be had (sec 2089). */
	void set_hidden_file_words(fzn_hidden_file_words_t words);

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void find(const QString &words);
	void select(int row);
	bool open();
	bool keep_no_more();
	bool show_more();

	/* WHAT IS ON SCREEN. */
	QStringList rows() const;
	QString status() const;

private:
	struct line {
		QString name, head, words;
		QByteArray key, id;
		bool group = false, outgoing = false, here = false;
	};
	void lay_out();
	void chosen();
	const line *at() const;

	struct fzn_gui_rpc *m_rpc;
	std::function<void(const QString &, const QByteArray &, const QByteArray &)> m_open;
	fzn_hidden_file_words_t m_hidden_file_words;
	QVector<line> m_lines;
	QVector<int> m_shown; /* the rows' places in m_lines */
	int m_room = FZN_KEPT_ROWS;
	fzn_press_again m_again;

	QLineEdit *m_find;
	QListWidget *m_list;
	QPushButton *m_show, *m_let_go, *m_more;
	QLabel *m_status;
};

#endif /* FZN_GUI_KEPT_VIEW_H */
