/*
 * gui/test/unseen.h -- a view as somebody has it who sees nothing of it, and as somebody has it who
 * has a keyboard and no pointer: fuzznet sec 2450. Asked of every view a test shows (gui/test/shot.h),
 * with the data its scripted node gave it.
 *
 * WHAT A SCREEN READER READS is QAccessible's tree, through AT-SPI on a desktop and through TalkBack on
 * a phone. So: each part that is acted on or written in has a name with a letter or a digit in it; no
 * name holds the marks that set a name apart (sec 2370); a row with a picture or a box has words; and
 * no row keeps for a pointer held over it what it does not say.
 *
 * AND THE KEYBOARD: all that takes the keyboard is reached by Tab and left by it, and in the order the
 * page is read; a link in a text is followed from the keyboard as with a pointer.
 *
 * With FZN_UNSEEN_DIR set, what is read of each view is written to DIR/NAME.txt, to be read.
 */
#ifndef FZN_GUI_TEST_UNSEEN_H
#define FZN_GUI_TEST_UNSEEN_H

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractSlider>
#include <QAbstractSpinBox>
#include <QAccessible>
#include <QApplication>
#include <QCalendarWidget>
#include <QComboBox>
#include <QElapsedTimer>
#include <QFile>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QMetaEnum>
#include <QPointer>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QStringList>
#include <QTabBar>
#include <QTableView>
#include <QTextDocumentFragment>
#include <QWidget>

#include <utility>

/* THE MOST ROWS read of one list: what is wrong with them all is wrong with the first. */
#define FZN_UNSEEN_ROWS 24

static inline bool fzn_unseen_wordless(const QString &s)
{
	for (const QChar c : s)
		if (c.isLetterOrNumber())
			return false;
	return true;
}

static inline QString fzn_unseen_what(const QWidget *w)
{
	QString words = w->property("text").toString();

	if (words.isEmpty())
		words = w->property("placeholderText").toString();
	return QStringLiteral("%1 \"%2\"%3").arg(QLatin1String(w->metaObject()->className()),
	                                         w->accessibleName().isEmpty() ? words : w->accessibleName(),
	                                         w->objectName().isEmpty() ? QString() : QStringLiteral(" (%1)").arg(w->objectName()));
}

/* The parts of a view that take the keyboard by Tab, as they stand. */
static inline bool fzn_unseen_tabbed(const QWidget *w, const QWidget *view)
{
	return w->isVisibleTo(view) && w->isEnabled() && (w->focusPolicy() & Qt::TabFocus) && !w->focusProxy();
}

static inline QStringList fzn_unseen_index_says(const QAbstractItemView *v, const QModelIndex &at)
{
	Q_UNUSED(v);
	return { at.data(Qt::AccessibleTextRole).toString(), at.data(Qt::DisplayRole).toString(),
	         at.data(Qt::AccessibleDescriptionRole).toString(), at.data(Qt::ToolTipRole).toString() };
}

static inline void fzn_unseen_rows(const QAbstractItemView *v, const QModelIndex &under, int depth, int *left, QStringList &read,
                                   QStringList &wrong)
{
	const QAbstractItemModel *const m = v->model();

	for (int r = 0; m && r < m->rowCount(under) && *left > 0; r++) {
		QString row, all, tips;

		--*left;
		for (int c = 0; c < m->columnCount(under); c++) {
			const QModelIndex at = m->index(r, c, under);
			const QStringList s = fzn_unseen_index_says(v, at);
			const QString said = s[0].isEmpty() ? s[1] : s[0];

			if (v->inherits("QTableView") && static_cast<const QTableView *>(v)->isColumnHidden(c))
				continue;
			if (v->inherits("QListView") && c != static_cast<const QListView *>(v)->modelColumn())
				continue;
			row += QStringLiteral(" | ") + said;
			if (!s[0].isEmpty() && s[0] != s[1])
				row += QStringLiteral("   <shown: %1>").arg(s[1]);
			if (!s[2].isEmpty())
				row += QStringLiteral("   <description: %1>").arg(s[2]);
			all += said + QLatin1Char(' ') + s[2] + QLatin1Char(' ');
			if (at.data(Qt::CheckStateRole).isValid())
				row += at.data(Qt::CheckStateRole).toInt() == Qt::Checked ? QStringLiteral(" [x]") : QStringLiteral(" [ ]");
			/* A BOX QT TELLS OF is one a row's own press ticks: else its words say whether it is. */
			if (at.data(Qt::CheckStateRole).isValid() && !(at.flags() & Qt::ItemIsUserCheckable) && s[0].isEmpty())
				wrong << QStringLiteral("a box in row %1 of \"%2\" is not told of, nor whether it is ticked").arg(r).arg(v->accessibleName());
			if (!s[3].isEmpty() && !tips.contains(s[3]))
				tips += s[3] + QLatin1Char(' ');
			if (fzn_unseen_wordless(said) && (at.data(Qt::CheckStateRole).isValid() || !at.data(Qt::DecorationRole).isNull()))
				wrong << QStringLiteral("a box or a picture in row %1, column %2 of \"%3\" has no words (\"%4\")")
				                 .arg(r).arg(c).arg(v->accessibleName(), said);
			for (const QChar mark : { QChar(0x2066), QChar(0x2067), QChar(0x2068), QChar(0x2069) })
				if (s[0].contains(mark)) {
					wrong << QStringLiteral("row %1 of \"%2\" is read with marks of direction").arg(r).arg(v->accessibleName());
					break;
				}
		}
		if (!tips.isEmpty() && !all.simplified().contains(tips.simplified())) {
			row += QStringLiteral("   <ONLY HELD OVER: %1>").arg(tips.simplified());
			if (fzn_unseen_wordless(all))
				wrong << QStringLiteral("row %1 of \"%2\" says only to a pointer: %3").arg(r).arg(v->accessibleName(), tips);
		}
		read << QString(2 * depth, QLatin1Char(' ')) + QStringLiteral("row%1").arg(row.replace(QLatin1Char('\n'), QLatin1String(" / ")));
		fzn_unseen_rows(v, m->index(r, 0, under), depth + 1, left, read, wrong);
	}
}

static inline QString fzn_unseen_state(const QAccessible::State &s)
{
	QString out;

	if (s.checkable)
		out += s.checked ? QStringLiteral(" checked") : s.checkStateMixed ? QStringLiteral(" half checked") : QStringLiteral(" unchecked");
	if (s.disabled)
		out += QStringLiteral(" disabled");
	if (s.expandable)
		out += s.expanded ? QStringLiteral(" expanded") : QStringLiteral(" collapsed");
	if (s.focused)
		out += QStringLiteral(" FOCUS");
	if (s.passwordEdit)
		out += QStringLiteral(" password");
	return out;
}

static inline void fzn_unseen_read(QAccessibleInterface *of, int depth, QStringList &read, QStringList &wrong)
{
	if (!of || !of->isValid() || depth > 40)
		return;
	QWidget *const w = qobject_cast<QWidget *>(of->object());
	const QAccessible::State state = of->state();

	if (state.invisible || (w && !w->isVisible()))
		return;
	const QString name = of->text(QAccessible::Name), value = of->text(QAccessible::Value),
	              more = of->text(QAccessible::Description);
	const QAccessible::Role role = of->role();
	QAccessibleActionInterface *const acts = of->actionInterface();
	const QString type = QString::fromLatin1(QMetaEnum::fromType<QAccessible::Role>().valueToKey(role));
	const QAbstractItemView *const list = qobject_cast<QAbstractItemView *>(w);
	const bool plain = role == QAccessible::Client && name.isEmpty() && more.isEmpty();

	if (!plain)
		read << QString(2 * depth, QLatin1Char(' ')) + type + QStringLiteral(" \"%1\"").arg(name)
		                + (value.isEmpty() || value == name ? QString() : QStringLiteral(" = \"%1\"").arg(value.left(200)))
		                + (more.isEmpty() || more == name ? QString() : QStringLiteral(" (%1)").arg(more))
		                + fzn_unseen_state(state)
		                + (acts && w && !list ? QStringLiteral(" {%1}").arg(acts->actionNames().join(QLatin1Char(','))) : QString());
	for (const QChar mark : { QChar(0x2066), QChar(0x2067), QChar(0x2068), QChar(0x2069) })
		if (name.contains(mark) || more.contains(mark)) {
			if (w && !w->accessibleName().isEmpty() && name == w->accessibleName())
				wrong << QStringLiteral("a %1 is named with marks of direction: \"%2\"").arg(type, name);
			break;
		}
	/* A LABEL'S NAME IS SAID IN PLACE OF ITS WORDS, which nobody hears then. */
	if (const QLabel *const label = qobject_cast<QLabel *>(w)) {
		QString shown = label->text();

		if (Qt::mightBeRichText(shown))
			shown = QTextDocumentFragment::fromHtml(shown).toPlainText();
		if (!fzn_unseen_wordless(shown) && !(name + more).simplified().contains(shown.simplified()))
			wrong << QStringLiteral("a label shows \"%1\" and is read \"%2\"").arg(shown, name);
	}
	/* A CHOICE is its question and its answer. */
	if (const QComboBox *const choice = qobject_cast<QComboBox *>(w))
		if (fzn_unseen_wordless(choice->accessibleName()) || !(name + more).contains(choice->accessibleName())
		    || !(name + more + value).contains(choice->currentText()))
			wrong << QStringLiteral("a choice of \"%1\" is read \"%2\", and is named \"%3\"")
			                 .arg(choice->currentText(), name, choice->accessibleName());
	/* A PART ACTED ON OR WRITTEN IN, or a list, has a name. */
	if (w && !w->focusProxy() && (w->focusPolicy() & Qt::TabFocus || qobject_cast<QAbstractButton *>(w)) && !qobject_cast<QScrollArea *>(w)
	    && !(w->parentWidget() && (qobject_cast<QAbstractSpinBox *>(w->parentWidget()) || qobject_cast<QComboBox *>(w->parentWidget())))
	    && fzn_unseen_wordless(name))
		wrong << QStringLiteral("a %1 has no name to be read, but \"%2\"").arg(fzn_unseen_what(w), name);
	if (list) {
		int left = FZN_UNSEEN_ROWS;

		if (!qobject_cast<QCalendarWidget *>(list->parentWidget()))
			fzn_unseen_rows(list, list->rootIndex(), depth + 1, &left, read, wrong);
		/* WIDGETS IN ITS ROWS */
		for (QWidget *in : list->viewport()->findChildren<QWidget *>(QString(), Qt::FindDirectChildrenOnly))
			if (in->isVisible())
				fzn_unseen_read(QAccessible::queryAccessibleInterface(in), depth + 2, read, wrong);
		return;
	}
	if (qobject_cast<QComboBox *>(w) || qobject_cast<QAbstractSpinBox *>(w))
		return;
	for (int i = 0; i < of->childCount(); i++)
		fzn_unseen_read(of->child(i), plain ? depth : depth + 1, read, wrong);
}

/* THE KEYBOARD'S WAY through it. */
static inline void fzn_unseen_keys(QWidget *view, bool press, QStringList &read, QStringList &wrong)
{
	QWidget *const window = view->window();
	QList<QWidget *> chain;
	QPointer<QWidget> was = window->focusWidget();

	for (QWidget *w = view->nextInFocusChain(); w && w != view; w = w->nextInFocusChain())
		if (view->isAncestorOf(w) && fzn_unseen_tabbed(w, view) && !chain.contains(w))
			chain << w;
	for (int i = 0; i < chain.size(); i++) {
		const QWidget *const w = chain[i];
		const QRect at(w->mapTo(view, QPoint(0, 0)), w->size());

		read << QStringLiteral("tab %1: %2 at %3,%4 %5x%6").arg(i + 1).arg(fzn_unseen_what(w))
		                .arg(at.x()).arg(at.y()).arg(at.width()).arg(at.height());
		if (!i || !at.isValid())
			continue;
		const QWidget *const b = chain[i - 1];
		const QRect before(b->mapTo(view, QPoint(0, 0)), b->size());

		/* UP TO THE NEXT COLUMN is as it is read. */
		if (at.bottom() < before.top() && at.left() <= before.right())
			wrong << QStringLiteral("Tab goes up, from %1 to %2").arg(fzn_unseen_what(b), fzn_unseen_what(w));
		else if (at.right() < before.left() && qAbs(at.center().y() - before.center().y()) < 8 && !view->isRightToLeft())
			wrong << QStringLiteral("Tab goes back, from %1 to %2").arg(fzn_unseen_what(b), fzn_unseen_what(w));
	}
	for (QLabel *l : view->findChildren<QLabel *>())
		if (l->isVisibleTo(view) && (l->textInteractionFlags() & Qt::LinksAccessibleByMouse) && l->text().contains(QLatin1String("<a "))
		    && !(l->textInteractionFlags() & Qt::LinksAccessibleByKeyboard))
			wrong << QStringLiteral("a link is followed with a pointer alone: %1").arg(fzn_unseen_what(l));
	for (QWidget *w : view->findChildren<QWidget *>())
		if (w->isVisibleTo(view) && w->isEnabled() && !chain.contains(w) && !w->focusProxy() && !(w->focusPolicy() & Qt::TabFocus)
		    && (qobject_cast<QAbstractButton *>(w) || qobject_cast<QLineEdit *>(w) || qobject_cast<QAbstractSlider *>(w)
		        || w->cursor().shape() == Qt::PointingHandCursor)
		    /* ONE OF A CHOICE OF BUTTONS is come to by the arrows, from the one Tab stops at. */
		    && !(qobject_cast<QAbstractButton *>(w) && static_cast<QAbstractButton *>(w)->autoExclusive())
		    && !qobject_cast<QScrollBar *>(w) && !qobject_cast<QAbstractSpinBox *>(w->parentWidget())
		    && !qobject_cast<QLineEdit *>(w->parentWidget()) && !qobject_cast<QTabBar *>(w->parentWidget())
		    && !w->inherits("QTableCornerButton") && !w->parentWidget()->inherits("QCalendarWidget")
		    && !w->parentWidget()->inherits("QtPrivate::QCalendarView") && w->objectName() != QLatin1String("qt_calendar_yearbutton"))
			wrong << QStringLiteral("no key reaches %1").arg(fzn_unseen_what(w));
	/* PRESSED TOO, and not only as it is chained, where it is read: a list of names goes, and a
	 * question is taken back, as the focus leaves them, so not in a test's own run. */
	if (press && chain.size() > 1) {
		window->activateWindow();
		for (QWidget *from : chain) {
			int presses = 0;

			from->setFocus(Qt::TabFocusReason);
			/* A DATE goes from its year to its month by it, and then on. */
			for (; window->focusWidget() == from && presses < 8; presses++) {
				QKeyEvent down(QEvent::KeyPress, Qt::Key_Tab, Qt::NoModifier, QStringLiteral("\t"));

				QApplication::sendEvent(from, &down);
			}
			if (presses == 8)
				wrong << QStringLiteral("Tab stays in %1").arg(fzn_unseen_what(from));
		}
		if (was)
			was->setFocus(Qt::OtherFocusReason);
	}
}

/* WHAT A POLL SAYS with nothing new, heard: each row told of as the one somebody has come to, and each
 * thing announced. */
static inline QStringList &fzn_unseen_told()
{
	static QStringList told;
	return told;
}

static inline void fzn_unseen_hear(QAccessibleEvent *event)
{
	if (event->type() == QAccessible::Announcement)
		fzn_unseen_told() << QStringLiteral("says \"%1\"").arg(static_cast<QAccessibleAnnouncementEvent *>(event)->message());
	else if (event->type() == QAccessible::Focus && event->accessibleInterface())
		fzn_unseen_told() << QStringLiteral("is come to anew at \"%1\"").arg(event->accessibleInterface()->text(QAccessible::Name));
}

/* A HOST'S REFRESH, with the keyboard in each part in turn and in each list on its second row: the
 * keyboard stays where it was, and nothing is said again. Asked only where it is read, as it takes
 * answers from the node a test has scripted. */
template <typename F> static inline void fzn_unseen_polled(QWidget *view, F refresh, QStringList &wrong)
{
	QList<QPointer<QWidget>> chain;

	const auto settled = []() {
		QElapsedTimer t;

		/* A LINE THAT ANSWERS says so once its words have stood still (qtkit_announce_changes). */
		for (t.start(); t.elapsed() < 500;)
			QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
	};

	view->activateWindow();
	refresh();
	settled();
	for (QWidget *w = view->nextInFocusChain(); w && w != view; w = w->nextInFocusChain())
		if (view->isAncestorOf(w) && fzn_unseen_tabbed(w, view) && !chain.contains(w))
			chain << w;
	for (const QPointer<QWidget> &w : chain) {
		if (!w || !fzn_unseen_tabbed(w, view))
			continue;
		const QString what = fzn_unseen_what(w);
		auto *const list = qobject_cast<QAbstractItemView *>(w.data());
		const QAccessible::UpdateHandler was = QAccessible::installUpdateHandler(nullptr);

		w->setFocus(Qt::TabFocusReason);
		if (list && list->model() && list->model()->rowCount() > 1 && !list->visualRect(list->model()->index(1, 0)).isEmpty()
		    && !list->inherits("QtPrivate::QCalendarView"))
			list->setCurrentIndex(list->model()->index(1, 0));
		if (!fzn_unseen_tabbed(w, view)) {
			QAccessible::installUpdateHandler(was);
			continue;
		}
		QCoreApplication::processEvents();
		if (!w || view->window()->focusWidget() != w) {
			QAccessible::installUpdateHandler(was);
			continue;
		}
		const QString row = list ? list->currentIndex().data().toString() : QString();

		fzn_unseen_told().clear();
		QAccessible::installUpdateHandler(fzn_unseen_hear);
		refresh();
		QCoreApplication::processEvents();
		QAccessible::installUpdateHandler(was);
		if (!w || view->window()->focusWidget() != w)
			wrong << QStringLiteral("a refresh takes the keyboard from %1 to %2")
			                 .arg(what, view->window()->focusWidget() ? fzn_unseen_what(view->window()->focusWidget()) : QStringLiteral("nothing"));
		else if (list && list->currentIndex().data().toString() != row)
			wrong << QStringLiteral("a refresh moves %1 from \"%2\" to \"%3\"").arg(what, row, list->currentIndex().data().toString());
		for (const QString &t : fzn_unseen_told())
			wrong << QStringLiteral("at a refresh %1 %2").arg(what, t);
	}
	settled();
	fzn_unseen_told().clear();
	const QAccessible::UpdateHandler was = QAccessible::installUpdateHandler(fzn_unseen_hear);
	for (int i = 0; i < 2; i++) {
		refresh();
		settled();
	}
	QAccessible::installUpdateHandler(was);
	for (const QString &t : fzn_unseen_told())
		wrong << QStringLiteral("a refresh with nothing new %1").arg(t);
}

/* THE VIEW AS IT STANDS, read whole. Empty where nothing is wrong. */
static inline QStringList fzn_unseen_wrong(QWidget *view, QStringList *all = nullptr)
{
	QStringList read, wrong;

	fzn_unseen_read(QAccessible::queryAccessibleInterface(view), 0, read, wrong);
	fzn_unseen_keys(view, !qEnvironmentVariableIsEmpty("FZN_UNSEEN_DIR"), read, wrong);
	if (all)
		*all = read;
	wrong.removeDuplicates();
	return wrong;
}

template <typename V, typename = void> struct fzn_unseen_refreshed {
	static void poll(V *, QStringList &) {}
};
template <typename V> struct fzn_unseen_refreshed<V, decltype((void)std::declval<V &>().refresh())> {
	static void poll(V *view, QStringList &wrong)
	{
		fzn_unseen_polled(view, [view]() { (void)view->refresh(); }, wrong);
	}
};

template <typename V> static inline void fzn_test_unseen(V *view, const char *name)
{
	const QString dir = qEnvironmentVariable("FZN_UNSEEN_DIR");
	const QSize was = view->size();
	const bool shown = view->isVisible();
	QStringList read;

	view->resize(900, 680);
	view->show();
	QCoreApplication::processEvents();
	QStringList wrong = fzn_unseen_wrong(view, &read);

	if (!dir.isEmpty())
		fzn_unseen_refreshed<V>::poll(view, wrong);

	if (!dir.isEmpty()) {
		QFile f(dir + QLatin1Char('/') + QString::fromUtf8(name) + QStringLiteral(".txt"));

		if (f.open(QIODevice::WriteOnly))
			f.write((read.join(QLatin1Char('\n')) + QLatin1Char('\n')).toUtf8());
	}
	for (const QString &w : wrong)
		fprintf(stderr, "  UNSEEN %s: %s\n", name, w.toUtf8().constData());
	if (!wrong.isEmpty() && dir.isEmpty())
		exit(1);
	view->resize(was);
	if (!shown)
		view->hide();
	QCoreApplication::processEvents();
}

#endif /* FZN_GUI_TEST_UNSEEN_H */
