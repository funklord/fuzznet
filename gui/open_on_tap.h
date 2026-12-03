/*
 * A list whose rows open with one tap: fuzznet sec 1651, the rule sec 1496
 * settled for the conversations list -- "one click or tap opens it", and
 * Enter -- for every list whose row has one thing to do.
 *
 * Activation alone wanted a double click in most desktop styles and a
 * double tap on Android, which nobody expects to give a row; and a screen
 * reader's double tap only selects (sec 1423), so a list that opened on
 * activation alone could not be opened under TalkBack at all
 * (fuzzypickles, inbox 20261203T2103Z, the agenda and tasks lists).
 *
 * So a click opens the row; the activation a double click brings after it
 * is swallowed, one act and not two; Enter's activation, which no click
 * came before, opens it; and a screen reader's choice opens it.
 *
 * HEADER-ONLY, as choose_accessible.h is: every view includes it and no
 * link line names it.
 */
#ifndef FZN_GUI_OPEN_ON_TAP_H
#define FZN_GUI_OPEN_ON_TAP_H

#include "choose_accessible.h"

#include <QApplication>
#include <QDateTime>
#include <QListWidget>

#include <functional>
#include <memory>

inline void fzn_open_on_tap(QListWidget *list, std::function<void(int row)> open)
{
	struct last {
		int row = -1;
		qint64 at = 0;
	};
	auto was = std::make_shared<last>();

	QObject::connect(list, &QListWidget::itemClicked, list, [list, open, was](QListWidgetItem *item) {
		was->row = list->row(item);
		was->at = QDateTime::currentMSecsSinceEpoch();
		open(was->row);
	});
	QObject::connect(list, &QListWidget::itemActivated, list, [list, open, was](QListWidgetItem *item) {
		const int row = list->row(item);

		/* THE ACTIVATION A DOUBLE CLICK BRINGS after its first click
		 * opened the row already. */
		if (row == was->row && QDateTime::currentMSecsSinceEpoch() - was->at <= QApplication::doubleClickInterval())
			return;
		open(row);
	});
	fzn_choose_on_accessible_select(list, [open](const QModelIndex &at) { open(at.row()); });
}

#endif /* FZN_GUI_OPEN_ON_TAP_H */
