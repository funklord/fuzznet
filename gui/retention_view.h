/*
 * The retention rules as a widget other software hosts. sec 485: secs 475
 * to 483's rules, which the node's socket has carried as verbs, put in front
 * of a person.
 *
 * TWO SETS, SIDE BY SIDE, because they are two decisions with two owners:
 * THIS NODE'S rules (`list retention`), set by its own user and applied to
 * its own log, and THE ESTATE'S (`list estate-retention`), set by a root or
 * an estate admin and applied on every host they reach. The estate's carry
 * a note saying so, read before the click.
 *
 * A RULE IS TYPED AS A LINE, the syntax `log/retain.h` gives -- `prune *
 * level=D age 7d` -- and shown in its canonical spelling as the node lists
 * it, so what is listed is what the node holds.
 *
 * WHAT THE NODE REFUSES IS SAID IN ITS WORDS: a rule that is not one, one
 * held already, a node that stands as neither a root nor an admin. A node
 * that does not answer says so, as the notebook does (sec 439): "no rules"
 * and "the node did not answer" are different words.
 *
 * WHAT A RULE WEIGHS, sec 2069 -- the holder's "see the load created by a
 * new rule, beforehand while editing it, or a warning before applying it":
 * as the line changes, a moment after the last key, the node is asked what
 * it would hold and move here and across the estate (`get weigh`), off the
 * window's thread in the shape of sec 2030, and the answer stands under
 * the line. A rule the node weighs past the estate's bounds is not sent at
 * the first Add: it says so, and a second press adds it anyway (`force`).
 * A refusal the node makes for weight is answered the same way.
 *
 * WHAT EACH RULE COSTS, sec 2081 -- the holder's "evaluation and panic
 * deactivation of impossible (too heavy) rules": every rule in force
 * weighed beside the load it made here the last day and the budget one
 * rule has (`list rule-evaluate`, `list rule-budget`), ok, heavy or
 * suspended, asked off the window's thread with a word while it weighs;
 * Suspend stops the rule chosen on every host, Resume lets it run again,
 * and Keep running marks one its load never suspends.
 *
 * THE WAY TO ASK is the notebook's callback, so a host hands in
 * `fzn_notebook_view_socket_ask` and a test a node of its own -- through
 * the typed client since sec 1258, so on the node's socket the rules go in
 * binary, and as the verbs where it reads none. NO Q_OBJECT AND THEREFORE
 * NO moc: buttons connect to lambdas.
 */

#ifndef FZN_GUI_RETENTION_VIEW_H
#define FZN_GUI_RETENTION_VIEW_H

#include "notebook_view.h"

#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <memory>

extern "C" {
#include "../local/rpc.h"
}

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

class fzn_retention_view : public QWidget {
public:
	/* THE RULE THE FORM'S CHOICES MAKE, written to the line (sec 1804). */
	QString compose();
	fzn_retention_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_retention_view() override;

	/* Ask for both sets and show them. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. The
	 * rule is the line typed, or for a removal with nothing typed, the row
	 * selected. Whether the node took it. */
	void set_rule(const QString &rule);
	bool add(bool estate);
	bool remove(bool estate);
	void select(bool estate, int row);

	/* WHAT THE RULE TYPED WEIGHS, sec 2069: asked now rather than a moment
	 * after the last key; whether it was asked. `busy` while an asking is
	 * out; `weighed` the words under the line. */
	bool weigh_now();
	bool busy() const;
	QString weighed() const;
	/* THE PROGRAM'S ASK SAFE TO CALL FROM THE VIEW'S THREADS: without it,
	 * a program's own ask is called on the window's thread, each line
	 * handed there. */
	void ask_from_threads(bool safe);

	/* WHAT EACH RULE COSTS, sec 2081: evaluated now, off the window's
	 * thread (whether it was asked; `evaluating` while it is out); the rule
	 * of row `row` suspended, resumed, kept running or not, and the rules
	 * evaluated again. Whether the node took it. */
	bool evaluate_now();
	bool evaluating() const;
	bool suspend(int row);
	bool resume(int row);
	bool keep_running(int row, bool keep);
	QStringList load_rules() const;
	QString load_status() const;

	/* WHAT IS ON SCREEN. */
	QStringList node_rules() const;
	QStringList estate_rules() const;
	QString status() const;
	QString estate_status() const;

private:
	bool fill(bool estate);
	bool change(bool estate, bool add, const QString &rule);

	struct fzn_gui_rpc *m_rpc;
	fzn_notebook_view_ask_t m_ask;
	void *m_ask_ctx;

	/* WHAT THE RULE WEIGHS, sec 2069: the rule last weighed, this host's
	 * and the estate's answers, and the rule a second Add will force. */
	QLabel *m_weigh = nullptr;
	class QTimer *m_weigh_soon = nullptr;
	QString m_weighed_rule, m_confirm;
	bool m_confirm_estate = false;
	bool m_weighed_ok[2] = { false, false };
	fzn_rpc_weigh_t m_weighed[2];
	QString weigh_words(const fzn_rpc_weigh_t &w, bool estate) const;
	/* ASKED OFF THE WINDOW'S THREAD, as pair_view (sec 2042). */
	struct job;
	struct life;
	struct hand;
	std::shared_ptr<job> m_job, m_load_job;
	std::shared_ptr<life> m_life;
	bool m_ask_threads = false;
	typedef std::function<std::function<void()>(struct fzn_gui_rpc *rpc)> work_fn;
	bool run(work_fn work, std::shared_ptr<job> &slot);
	bool run(work_fn work) { return run(work, m_job); }
	bool hold(int row, int what);
	class QListWidget *m_load = nullptr;
	bool m_load_unheard = false; /* the last weighing asked was not answered at all */
	QPushButton *m_evaluate = nullptr, *m_suspend = nullptr, *m_resume = nullptr, *m_keep = nullptr;
	QLabel *m_load_status = nullptr;
	void landed(const std::shared_ptr<job> &j, const std::function<void()> &land);
	static int window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
	                         size_t reply_cap, size_t *reply_len);

	QLineEdit *m_rule;
	/* THE FORM, sec 1804, which writes m_rule. */
	class QComboBox *m_action = nullptr, *m_limit = nullptr, *m_unit = nullptr;
	QLineEdit *m_program = nullptr, *m_subsystem = nullptr, *m_match = nullptr;
	class QCheckBox *m_copy = nullptr, *m_levels[8] = {};
	class QSpinBox *m_amount = nullptr;
	void units_for_limit();
	QListWidget *m_node;
	QListWidget *m_estate;
	QPushButton *m_add_node;
	QPushButton *m_remove_node;
	QPushButton *m_add_estate;
	QPushButton *m_remove_estate;
	QPushButton *m_refresh;
	QLabel *m_status;
	QLabel *m_estate_status;
	QLabel *m_estate_note;
};

#endif /* FZN_GUI_RETENTION_VIEW_H */
