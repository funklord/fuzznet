/*
 * gui/ask_aside.h -- what a view reads again by itself, asked off the window's thread (sec 2190):
 * how a device rings, each second and a half, and where one's devices are. On a node that is slow
 * the window stood still for as long as each asking took, over and over, with nobody's hand on it.
 *
 * One asking at a time: `start` while one is under way asks nothing. `work` runs on a thread with
 * a client of its own, touches no widget, and gives back what the window does with what it found;
 * that is run from the window's event loop, and not at all once the view is gone. A program's own
 * ask is called on the window's thread, a line at a time between its events, unless the program said
 * that it may be called on others (the shape of secs 2030, 2042 and 2069).
 *
 * Header-only, with no Q_OBJECT and therefore no moc.
 */
#ifndef FZN_GUI_ASK_ASIDE_H
#define FZN_GUI_ASK_ASIDE_H

#include "rpc_ask.h"

#include <QMetaObject>
#include <QObject>

#include <string.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

class fzn_ask_aside {
public:
	typedef std::function<std::function<void()>(fzn_gui_rpc *rpc)> work_fn;

	fzn_ask_aside(QObject *view, fzn_notebook_view_ask_t ask, void *ask_ctx)
	    : m_ask(ask), m_ask_ctx(ask_ctx), m_life(std::make_shared<life>())
	{
		m_life->view = view;
	}
	~fzn_ask_aside()
	{
		std::lock_guard<std::mutex> hold(m_life->lock);

		m_life->view = nullptr;
	}
	fzn_ask_aside(const fzn_ask_aside &) = delete;
	fzn_ask_aside &operator=(const fzn_ask_aside &) = delete;

	void ask_from_threads(bool safe) { m_threads = safe; }
	bool busy() const { return m_life->busy; }

	/* Whether it is asked: not while one is, nor where no thread could be started. */
	bool start(work_fn work)
	{
		std::shared_ptr<life> alive = m_life;
		auto rpc = std::make_shared<fzn_gui_rpc>();
		std::shared_ptr<hand> handed;

		if (alive->busy)
			return false;
		fzn_gui_rpc_init(rpc.get(), m_ask, m_ask_ctx);
		if (m_ask && !m_threads && !rpc->c.node_socket[0]) {
			handed = std::make_shared<hand>(hand{ m_ask, m_ask_ctx, alive });
			rpc->c.answer = window_answer;
			rpc->c.answer_ctx = handed.get();
		}
		alive->busy = true;
		try {
			std::thread([alive, rpc, handed, work]() {
				std::function<void()> land;

				try {
					land = work(rpc.get());
				} catch (...) {
					land = nullptr;
				}
				const auto ended = [alive, land]() {
					alive->busy = false;
					if (land)
						land();
				};
				std::lock_guard<std::mutex> hold(alive->lock);
				if (alive->view)
					QMetaObject::invokeMethod(alive->view, ended, Qt::QueuedConnection);
			}).detach();
		} catch (...) {
			alive->busy = false;
			return false;
		}
		return true;
	}

private:
	struct life {
		std::mutex lock;
		QObject *view = nullptr;
		std::atomic<bool> busy{ false };
	};
	struct hand {
		fzn_notebook_view_ask_t ask;
		void *ctx;
		std::shared_ptr<life> alive;
	};

	static int window_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply, size_t reply_cap,
	                         size_t *reply_len)
	{
		struct waited {
			std::mutex lock;
			std::condition_variable cv;
			bool done = false;
			std::vector<char> out;
		};
		const auto *h = static_cast<hand *>(ctx);
		auto w = std::make_shared<waited>();
		const std::string asked = std::string(verb) + (arg_len ? " " + std::string(arg, arg_len) : std::string());

		if (asked.size() >= FZN_RPC_REPLY_MAX)
			return FZN_RPC_ERR_MALFORMED;
		{
			std::lock_guard<std::mutex> hold(h->alive->lock);
			const fzn_notebook_view_ask_t ask = h->ask;
			void *const ask_ctx = h->ctx;

			if (!h->alive->view)
				return FZN_RPC_ERR_SEND_FAILED;
			QMetaObject::invokeMethod(
			        h->alive->view,
			        [w, ask, ask_ctx, asked, reply_cap]() {
				        std::vector<char> got(reply_cap);
				        const size_t len = ask(ask_ctx, asked.c_str(), got.data(), reply_cap);

				        got.resize(len < reply_cap ? len : reply_cap);
				        std::lock_guard<std::mutex> hold(w->lock);
				        w->out = std::move(got);
				        w->done = true;
				        w->cv.notify_all();
			        },
			        Qt::QueuedConnection);
		}
		for (;;) {
			{
				std::unique_lock<std::mutex> hold(w->lock);

				if (w->cv.wait_for(hold, std::chrono::milliseconds(50), [&]() { return w->done; }))
					break;
			}
			std::lock_guard<std::mutex> hold(h->alive->lock);
			if (!h->alive->view)
				return FZN_RPC_ERR_SEND_FAILED;
		}
		std::lock_guard<std::mutex> hold(w->lock);
		size_t got = w->out.size();
		if (!got)
			return FZN_RPC_ERR_SEND_FAILED;
		memcpy(reply, w->out.data(), got);
		while (got && (reply[got - 1] == '\n' || reply[got - 1] == '\r'))
			got--;
		*reply_len = got;
		return FZN_RPC_OK;
	}

	fzn_notebook_view_ask_t m_ask;
	void *m_ask_ctx;
	bool m_threads = false;
	std::shared_ptr<life> m_life;
};

#endif /* FZN_GUI_ASK_ASIDE_H */
