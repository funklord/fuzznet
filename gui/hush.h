/*
 * ONE VOICE AT A TIME, sec 2321: what a person plays here says so, and whatever
 * has to be heard over it -- a call that rings, another message played in another
 * window, a device looked for -- has it held, its place kept. In this process
 * alone, and of the window's thread.
 *
 * Header-only and it links nothing, so a call bar need not link a player.
 */
#ifndef FZN_GUI_HUSH_H
#define FZN_GUI_HUSH_H

#include <QHash>

#include <functional>
#include <utility>

struct fzn_hush_list {
	QHash<const void *, std::function<void()>> who;
	unsigned times = 0;
};

inline fzn_hush_list &fzn_hushes()
{
	static fzn_hush_list list;
	return list;
}

/* `hold` IS CALLED, until `who` is removed, when something else is to be heard. */
inline void fzn_hush_add(const void *who, std::function<void()> hold) { fzn_hushes().who.insert(who, std::move(hold)); }
inline void fzn_hush_remove(const void *who) { fzn_hushes().who.remove(who); }

/* HOLD ALL that plays, but for `except`. */
inline void fzn_hush(const void *except = nullptr)
{
	fzn_hushes().times++;
	/* A COPY: one held may remove itself. */
	const QHash<const void *, std::function<void()>> who = fzn_hushes().who;
	for (auto it = who.constBegin(); it != who.constEnd(); ++it)
		if (it.key() != except && fzn_hushes().who.contains(it.key()))
			it.value()();
}

/* HOW OFTEN so far: what was about to play, and finds it more, does not. */
inline unsigned fzn_hushed() { return fzn_hushes().times; }

#endif /* FZN_GUI_HUSH_H */
