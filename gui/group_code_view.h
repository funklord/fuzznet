/*
 * The code that lets people into a group, as a widget: fuzznet sec 2270.
 *
 * For somebody in charge of a group: a code to show, scan or send, by which whoever has it
 * comes into the group with nobody adding them -- while this device is on, which is the one
 * that lets them in, and that is said. How many came by it and when it ends are said too; a new
 * one takes the place of the one before, and it can be taken back, both asked by pressing again.
 *
 * `fzn_group_join_view` (`group_join_view.h`) is the other end. Asked off the window's thread
 * (`ask_aside.h`). NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_GROUP_CODE_VIEW_H
#define FZN_GUI_GROUP_CODE_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QByteArray>
#include <QString>
#include <QWidget>

class QComboBox;
class QLabel;
class QPushButton;
class fzn_qr_view;

class fzn_group_code_view : public QWidget {
public:
	fzn_group_code_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_group_code_view() override;

	/* WHICH GROUP, by its id of 32 bytes, and its name as it is said. Another than before
	 * empties the view; `read` then asks for the code open here. */
	void set_group(const QByteArray &id, const QString &name);
	bool read();

	/* WHAT A PERSON DOES, public because a headless test cannot click: one made that is good for
	 * `days`, the one open taken back, and its text on the clipboard. */
	bool make(unsigned days);
	bool take_back();
	bool copy();

	/* WHAT IS ON SCREEN: the code, empty for none, what is said of it, and the status line. */
	QString code() const { return m_code; }
	QByteArray group() const { return m_id; }
	QString said() const;
	QString status() const;

	/* A test's node, called on a thread of its own. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len),
	                   void *ctx)
	{
		m_answer = answer;
		m_answer_ctx = ctx;
	}

private:
	bool ask_for(unsigned days);
	void draw();

	class fzn_ask_aside *m_aside;
	int (*m_answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len) = nullptr;
	void *m_answer_ctx = nullptr;
	QByteArray m_id;
	QString m_name, m_code;
	quint64 m_until = 0;
	unsigned m_used = 0;
	bool m_known = false; /* what is open here was read */
	fzn_press_again m_again;
	QLabel *m_said, *m_status;
	fzn_qr_view *m_qr;
	QComboBox *m_days;
	QPushButton *m_copy, *m_make, *m_end;
};

#endif /* FZN_GUI_GROUP_CODE_VIEW_H */
