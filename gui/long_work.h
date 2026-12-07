/*
 * LONG WORK WHILE THE PERSON GOES ON, sec 1710: the holder's rule that a
 * view locks its window only for short work that cannot normally fail.
 * Anything long -- a file added, saved or checked, a folder imported or
 * exported -- or anything that can fail on the way is a series of short
 * steps run from the event loop, so the view stays live between them.
 *
 * A step is one short act -- an RPC page, a poll, a chunk copied -- and says
 * what comes next: FZN_WORK_MORE (the next step at once), FZN_WORK_WAIT (the
 * next after FZN_WORK_WAIT_MS, for a poll), or FZN_WORK_DONE. Cancel stops
 * it before its next step and runs what the work gave to undo itself. One
 * job at a time per object; `running()` says whether one is, and a test
 * waits for the end by spinning the event loop on it.
 */
#ifndef FZN_GUI_LONG_WORK_H
#define FZN_GUI_LONG_WORK_H

#include <QObject>
#include <QTimer>

#include <functional>
#include <utility>

enum fzn_work_next { FZN_WORK_DONE = 0, FZN_WORK_MORE = 1, FZN_WORK_WAIT = 2 };

/* How long a polling step waits before asking again. */
#define FZN_WORK_WAIT_MS 100

class fzn_long_work : public QObject {
public:
	explicit fzn_long_work(QObject *parent = nullptr) : QObject(parent)
	{
		m_timer.setSingleShot(true);
		QObject::connect(&m_timer, &QTimer::timeout, this, [this]() { turn(); });
	}

	/* Begun with its first step at once; `cancelled` runs if it is stopped. */
	bool start(std::function<int()> step, std::function<void()> cancelled = nullptr)
	{
		if (m_step)
			return false;
		m_step = std::move(step);
		m_cancelled = std::move(cancelled);
		m_timer.start(0);
		return true;
	}

	void cancel()
	{
		if (!m_step)
			return;
		std::function<void()> undo = std::move(m_cancelled);

		m_timer.stop();
		m_step = nullptr;
		m_cancelled = nullptr;
		if (undo)
			undo();
	}

	bool running() const { return (bool)m_step; }

private:
	void turn()
	{
		if (!m_step)
			return;
		const int next = m_step();

		if (!m_step)
			return; /* cancelled from inside its own step */
		if (next == FZN_WORK_DONE) {
			m_step = nullptr;
			m_cancelled = nullptr;
			return;
		}
		m_timer.start(next == FZN_WORK_WAIT ? FZN_WORK_WAIT_MS : 0);
	}

	QTimer m_timer;
	std::function<int()> m_step;
	std::function<void()> m_cancelled;
};

#endif /* FZN_GUI_LONG_WORK_H */
