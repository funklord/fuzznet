/*
 * Joining a group by a code somebody gave, as a widget: fuzznet sec 2270.
 *
 * The code pasted, or handed over by a host whose camera read it (`look`): whose group it is is
 * said before anything is asked, by what whoever made the code calls themselves, which is their
 * own word. Where this user has not said what they call themselves, that is asked for with it, as
 * the people in the group read nothing else of them. Then each group asked to join is shown with
 * how it goes, until it is among this user's groups or refused, and why: the device that made the
 * code may be off for hours, and the node goes on asking.
 *
 * `fzn_group_code_view` is the other end. Asked off the window's thread (`ask_aside.h`). NO
 * Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_GROUP_JOIN_VIEW_H
#define FZN_GUI_GROUP_JOIN_VIEW_H

#include "notebook_view.h"

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;
class QVBoxLayout;

class fzn_group_join_view : public QWidget {
public:
	fzn_group_join_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_group_join_view() override;

	/* WHETHER `text` IS A GROUP'S CODE by its looks, for a host that reads codes of several
	 * kinds from one line or one camera. */
	static bool is_code(const QString &text);

	/* WHAT A PERSON DOES, public because a headless test cannot click. `look` puts `text` in the
	 * line and says whose group it is; `join` asks by it, `self` the name typed, empty for the
	 * one said before; `end` asks no more for the group in ROW, or lets go of a refusal. */
	bool look(const QString &text);
	bool join(const QString &self);
	bool end(int row);
	/* The groups asked to join, read anew: by itself while any is waiting, and by a host told
	 * of `event group-join` or `group-joined`. */
	bool refresh();

	/* IN A GROUP, by its name as its maker gave it: a host refreshes its list of groups. */
	void on_joined(std::function<void(const QString &group)> joined) { m_joined = std::move(joined); }

	/* WHAT IS ON SCREEN. */
	QString about() const;
	QStringList asked() const;
	bool may_join() const;
	bool name_wanted() const;
	QString status() const;

	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len),
	                   void *ctx)
	{
		m_answer = answer;
		m_answer_ctx = ctx;
	}

private:
	struct one {
		QByteArray group;
		QString name, by, why;
		int state;
		bool operator==(const one &o) const
		{
			return group == o.group && name == o.name && by == o.by && why == o.why && state == o.state;
		}
	};
	static one one_of(const void *row);
	static QString named(const one &o);
	static QString said(const one &o);
	void draw_asked();
	void show_about(const one &o);

	class fzn_ask_aside *m_aside, *m_reading;
	int (*m_answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len) = nullptr;
	void *m_answer_ctx = nullptr;
	std::function<void(const QString &)> m_joined;
	QString m_looked; /* the code `m_about` is of */
	QString m_own;    /* what this user calls themselves */
	QList<one> m_rows;
	QList<QByteArray> m_ended; /* let go of from here: gone from the list, and not joined */
	QLineEdit *m_code, *m_self;
	QLabel *m_about, *m_status;
	QPushButton *m_look, *m_join;
	QWidget *m_asked_box;
	QVBoxLayout *m_asked_col;
	QTimer *m_again;
};

#endif /* FZN_GUI_GROUP_JOIN_VIEW_H */
