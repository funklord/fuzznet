/*
 * THIS DEVICE KEEPS WHERE IT IS, sec 2197: said on its own screen, plainly, for as long as it is
 * so. A device's position can be let kept from another of the same person's devices (sec 2190), and
 * whoever holds a device is to know of it without looking for it: that it is kept, which device
 * turned that on and when, and who can see it. One press leads to where it is stopped.
 *
 * NOT DISMISSED, unlike a notice (gui/notice_line.h): it goes when the position is kept no more.
 * Hidden meanwhile, taking no room, so a host puts it at the top of its first page and leaves it
 * there. Where to stop it is the host's page with fzn_location_view on it: `on_open` shows that
 * page and calls its `show_own_choices`.
 *
 * It asks by itself every FZN_PLACE_NOTICE_EVERY_MS and when shown; a host that hears of a setting
 * changed calls `refresh`. Where the node does not answer, what it said stands.
 *
 * `fzn_place_notice_read` is its words alone, for a phone's standing notice over other programs.
 *
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_PLACE_NOTICE_H
#define FZN_GUI_PLACE_NOTICE_H

#include "notebook_view.h"

#include <QFrame>
#include <QString>

#include <functional>

#define FZN_PLACE_NOTICE_EVERY_MS 30000

class QBoxLayout;
class QLabel;
class QPushButton;
class QTimer;
struct fzn_gui_rpc;

/* What is said, empty where the position is not kept. Whether the node answered: where it did not,
 * `*text` is empty and means nothing. */
bool fzn_place_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text);

class fzn_place_notice : public QFrame {
public:
	fzn_place_notice(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_place_notice() override;

	/* Ask again, and be shown or hidden by it. Whether the node answered. */
	bool refresh();
	/* WHERE IT IS STOPPED, shown by the host at one press. Without it there is no button. */
	void on_open(std::function<void()> open);
	bool open();

	QString text() const;

protected:
	void resizeEvent(QResizeEvent *event) override;

private:
	void lay();

	struct fzn_gui_rpc *m_rpc;
	std::function<void()> m_open;
	QBoxLayout *m_row;
	QLabel *m_text;
	QPushButton *m_change;
	QTimer *m_again;
};

#endif /* FZN_GUI_PLACE_NOTICE_H */
