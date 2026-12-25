/*
 * WHAT FILLS A LOAD VIEW, sec 1867: the node asked for every machine's load, again and again
 * while the view is on the screen and the application the one in use, and not otherwise.
 * Asking is what keeps the other machines measuring, so a page left open in a window that is
 * hidden costs nobody anything.
 *
 * Apart from the view (`load_view.h`), which a program with figures of its own feeds itself.
 * Make one beside the view; it goes with it. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_LOAD_FEED_H
#define FZN_GUI_LOAD_FEED_H

#include "load_view.h"
#include "rpc_ask.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QGuiApplication>
#include <QObject>
#include <QTimer>

class fzn_load_feed : public QObject {
public:
	/* `every_s`, 1 to 60. How busy a processor is takes two readings, so the second
	 * asking comes after a second whatever it says. */
	fzn_load_feed(fzn_load_view *view, fzn_notebook_view_ask_t ask, void *ask_ctx, int every_s = 2)
	        : QObject(view), m_view(view), m_every_s(qBound(1, every_s, 60))
	{
		fzn_gui_rpc_init(&m_rpc, ask, ask_ctx);
		m_timer.setSingleShot(true);
		connect(&m_timer, &QTimer::timeout, this, [this]() { asked(); });
		connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState) { seen(); });
		view->installEventFilter(this);
		seen();
	}

	bool running() const { return m_timer.isActive(); }
	/* The client asked through, for a test's node. */
	fzn_rpc_t *client() { return &m_rpc.c; }

	/* ASKED NOW, and again in a while if the view is seen. */
	void asked()
	{
		QList<fzn_load_row> rows;

		const int rc = fzn_rpc_loads(&m_rpc.c, (unsigned)m_every_s, row, &rows);

		if (rc == FZN_RPC_OK) {
			for (fzn_load_row &r : rows)
				if (r.away_s <= 3 * m_every_s + 3 && !r.waits)
					r.away_s = 0;
			m_rows = rows;
			m_answered.start();
			m_view->set_rows(m_rows);
		} else {
			/* WHAT WAS LAST KNOWN GOES GREY, and why is said over it: numbers that
			 * stand still look like a machine at rest. */
			QList<fzn_load_row> old = m_rows;
			const int since = m_answered.isValid() ? (int)qMin<qint64>(m_answered.elapsed() / 1000, 1 << 30) : 0;

			for (fzn_load_row &r : old) {
				r.away_s += qMax(1, since);
				r.waits = false;
			}
			m_view->set_rows(old);
			m_view->set_notice(QString::fromUtf8(fzn_gui_rpc_silent(&m_rpc)));
		}
		if (on_screen()) {
			m_timer.start((m_first ? 1 : m_every_s) * 1000);
			m_first = false;
		}
	}

protected:
	bool eventFilter(QObject *what, QEvent *event) override
	{
		if (what == m_view && (event->type() == QEvent::Show || event->type() == QEvent::Hide))
			QTimer::singleShot(0, this, [this]() { seen(); });
		return QObject::eventFilter(what, event);
	}

private:
	/* INACTIVE IS SEEN STILL: a window beside the one being typed in. */
	bool on_screen() const
	{
		const Qt::ApplicationState s = QGuiApplication::applicationState();

		return m_view->isVisible() && s != Qt::ApplicationSuspended && s != Qt::ApplicationHidden;
	}

	void seen()
	{
		if (!on_screen()) {
			m_timer.stop();
			m_first = true;
		} else if (!m_timer.isActive()) {
			asked();
		}
	}

	static void row(void *ctx, const fzn_rpc_load_t *l)
	{
		auto *rows = static_cast<QList<fzn_load_row> *>(ctx);
		fzn_load_row r;

		r.key = QString::fromLatin1(QByteArray((const char *)l->host, (int)sizeof l->host).toHex());
		r.name = QString::fromUtf8(l->name);
		r.waits = l->waits != 0;
		r.visited = l->visited != 0;
		if (l->state != FZN_RPC_LOAD_SAID) {
			r.instead = l->state == FZN_RPC_LOAD_CANNOT
			                    ? QCoreApplication::translate("fzn_load_feed", "does not say: its fuzznet is older, or its system shows it none of the figures")
			            : l->waits ? QCoreApplication::translate("fzn_load_feed", "not asked yet: there are more hosts than are asked at once, and its turn has not come")
			                       : QCoreApplication::translate("fzn_load_feed", "has not answered yet");
			rows->append(r);
			return;
		}
		r.away_s = (int)qMin<quint32>(l->age_s, 1u << 30);
		r.load_100 = l->load_100 == FZN_RPC_LOAD_NO_LOAD ? FZN_LOAD_UNKNOWN : (int)qMin<quint32>(l->load_100, 1u << 30);
		r.busy = share(l->busy);
		for (size_t i = 0; i < l->cpu_count; i++)
			r.cpus << share(l->cpus[i]);
		r.memory = l->memory;
		r.memory_used = l->memory_used;
		for (size_t i = 0; i < l->card_count; i++) {
			fzn_load_card c;

			c.busy = share(l->cards[i].busy);
			c.memory = l->cards[i].memory;
			c.memory_used = l->cards[i].memory_used;
			r.cards << c;
		}
		rows->append(r);
	}

	static int share(uint8_t percent) { return percent > 100u ? FZN_LOAD_UNKNOWN : (int)percent; }

	fzn_gui_rpc m_rpc;
	fzn_load_view *m_view;
	const int m_every_s;
	QTimer m_timer;
	QElapsedTimer m_answered;
	QList<fzn_load_row> m_rows;
	bool m_first = true;
};

#endif /* FZN_GUI_LOAD_FEED_H */
