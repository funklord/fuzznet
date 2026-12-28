/*
 * THE TYPED CLIENT ON A VIEW'S ASK CALLBACK, sec 1102: every view here takes
 * `fzn_notebook_view_ask_t` from its host -- the socket's, or a test's node --
 * and the views that read the node through `fzn_rpc_` put the client on that
 * callback by the client's `answer` hook. Each request becomes the line the
 * callback sends; the reply line comes back without its newline. One place,
 * so no view reads a reply's grammar itself.
 */
#ifndef FZN_GUI_RPC_ASK_H
#define FZN_GUI_RPC_ASK_H

#include "notebook_view.h"

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

#include <QByteArray>

#include <stdio.h>

#include <vector>

/* EVERY ROW THERE IS, sec 2163: `ask(rows, room, &n)` until some room is left
 * over, since a call that filled its table does not say whether that was all.
 * `rows` holds just those, none where it failed; what `ask` answered is
 * returned. A view's own 32 or 64 showed the first of them as if they were all. */
template <typename row, typename asker> int fzn_gui_every(std::vector<row> &rows, asker ask)
{
	size_t n = 0;
	int rc;

	rows.resize(64);
	while ((rc = ask(rows.data(), rows.size(), &n)) == FZN_RPC_OK && n >= rows.size())
		rows.resize(n < 2u * rows.size() ? 2u * rows.size() : n + 1u);
	rows.resize(rc == FZN_RPC_OK ? n : 0u);
	return rc;
}

struct fzn_gui_rpc {
	fzn_rpc_t c;
	fzn_notebook_view_ask_t ask;
	void *ask_ctx;
};

static inline int fzn_gui_rpc_answer(void *ctx, const char *verb, const char *arg, size_t arg_len,
                                     uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	auto *r = static_cast<fzn_gui_rpc *>(ctx);
	char line[FZN_RPC_REPLY_MAX];
	int n = arg_len ? snprintf(line, sizeof line, "%s %.*s", verb, (int)arg_len, arg)
	                : snprintf(line, sizeof line, "%s", verb);

	if (n < 0 || (size_t)n >= sizeof line)
		return FZN_RPC_ERR_MALFORMED;
	size_t got = r->ask(r->ask_ctx, line, (char *)reply, reply_cap);
	if (!got)
		return FZN_RPC_ERR_SEND_FAILED;
	while (got && (reply[got - 1] == '\n' || reply[got - 1] == '\r'))
		got--;
	*reply_len = got;
	return FZN_RPC_OK;
}

/* WHY A CALL FAILED, in words for a person: the node's own, or the client's
 * where it refused before asking -- a name already held, a host's own
 * setting -- and "the node did not answer" only when nothing could be asked
 * of it. `answered` alone cannot tell those apart, since a refusal made
 * before asking leaves it 0 as silence does (sec 1107). `unanswered` is that
 * silence alone: an act the node may have done without saying so (sec 2028). */
static inline bool fzn_gui_rpc_unanswered(const fzn_gui_rpc *r)
{
	return !r->c.answered
	       && (r->c.error_code == FZN_RPC_ERR_SEND_FAILED || r->c.error_code == FZN_RPC_ERR_NO_PEER_TRANSPORT
	           || r->c.error_code == FZN_RPC_ERR_TIMEOUT);
}

static inline const char *fzn_gui_rpc_silent(const fzn_gui_rpc *r)
{
	/* ASKED AND NOT ANSWERED, sec 2027: no refusal, the node may yet do it,
	 * so a person sending again knows it goes once. */
	if (!r->c.answered && r->c.error_code == FZN_RPC_ERR_TIMEOUT)
		return "The node has not answered yet -- it may still do it.";
	return fzn_gui_rpc_unanswered(r) ? "The node did not answer." : r->c.error;
}

/* WEAK HERE, sec 1181: a program that links no `notebook_view.o` -- a
 * view's own test, a host with an ask of its own -- has no socket ask, and
 * the comparison below then never holds. */
extern size_t fzn_notebook_view_socket_ask(void *ctx, const char *line, char *reply,
                                           size_t reply_cap) __attribute__((weak));

/* Ready to call: the client initialised and asking through `ask`.
 *
 * A HOST THAT GIVES THE SOCKET ASK, sec 1181, gives the node's socket path
 * as its context -- fuzzypickles' every page does -- so the client is put on
 * that socket itself rather than on the line callback: there it speaks the
 * binary messages of secs 1152-1180 where the node reads them, and the
 * verbs where it does not. Through the line callback every call was text,
 * since a callback that carries lines cannot carry a binary request. Any
 * other ask -- a test's scripted node, a host's own -- is used as before. */
static inline void fzn_gui_rpc_init(fzn_gui_rpc *r, fzn_notebook_view_ask_t ask, void *ask_ctx)
{
	fzn_rpc_init(&r->c);
	r->ask = ask;
	r->ask_ctx = ask_ctx;
	if (fzn_notebook_view_socket_ask && ask == fzn_notebook_view_socket_ask && ask_ctx
	    && fzn_rpc_set_node_socket(&r->c, (const char *)ask_ctx) == 0 && r->c.node_socket[0])
		return;
	r->c.answer = fzn_gui_rpc_answer;
	r->c.answer_ctx = r;
}

/* EVERY SIBLING (sec 1825), in the shape of fzn_rpc_sibling_list_resp_t, so a
 * view reads `entries[i]` and `count` as before -- with no 32 to stop at,
 * which that struct keeps for its C callers. */
/* ONE CONTACT OR GROUP TO RING, its name holding a comma escaped (sec
 * 2037): fzn_rpc_ring's list divides at every comma, so "Berg, Ana" was
 * "Berg" and " Ana". Escaped as contact.h escapes a name -- every byte up to
 * a space, `%`, a comma, a colon and DEL as %XX -- which the node reads back;
 * a name with no comma as it stands. */
static inline QByteArray fzn_gui_one_callee(const QByteArray &who)
{
	static const char HEX[] = "0123456789abcdef";
	QByteArray out;

	if (!who.contains(','))
		return who;
	for (const char ch : who) {
		const unsigned char b = (unsigned char)ch;
		if (b <= ' ' || b == '%' || b == ',' || b == ':' || b == 0x7fu) {
			out += '%';
			out += HEX[b >> 4];
			out += HEX[b & 15u];
		} else {
			out += ch;
		}
	}
	return out;
}

/* A KEY THAT NAMES SOMEBODY: not one added from a prekey, whose root key is not
 * known and stands as nothing but zeros. */
static inline bool fzn_gui_is_key(const QByteArray &key) { return key.size() == 32 && key.count('\0') != 32; }

/* WHOM TO ASK THE NODE FOR: a contact's key or `@` and a group's id, by which an act asked
 * now and done later, or on a row drawn a while ago, is of them whoever has their name by then;
 * by `name`, NAME or @GROUP, where no key is known. */
static inline QByteArray fzn_gui_who(const QByteArray &key, bool group, const QString &name)
{
	return fzn_gui_is_key(key) ? (group ? QByteArray("@") : QByteArray()) + key.toHex() : name.toUtf8();
}

/* WHAT THE NODE SAID OF `key`, said of its name. */
static inline QString fzn_gui_by_name(QString words, const QByteArray &key, const QString &name)
{
	return fzn_gui_is_key(key) ? words.replace(QString::fromLatin1(key.toHex()), name) : words;
}

struct fzn_gui_siblings {
	std::vector<fzn_rpc_sibling_entry_t> entries;
	size_t count = 0;
};

static inline void fzn_gui_sibling_kept(void *ctx, const fzn_rpc_sibling_entry_t *e)
{
	auto *out = static_cast<fzn_gui_siblings *>(ctx);

	out->entries.push_back(*e);
	out->count = out->entries.size();
}

static inline int fzn_gui_sibling_list(fzn_rpc_t *c, fzn_gui_siblings *out)
{
	out->entries.clear();
	out->count = 0;
	return fzn_rpc_siblings_each(c, fzn_gui_sibling_kept, out);
}

/* WHETHER this user has any other device, as `fzn_gui_sibling_list` counts them. */
static inline bool fzn_gui_siblings_any(fzn_rpc_t *c)
{
	fzn_gui_siblings *some = new fzn_gui_siblings;
	const bool any = fzn_gui_sibling_list(c, some) == FZN_RPC_OK && some->count;

	delete some;
	return any;
}

#endif /* FZN_GUI_RPC_ASK_H */
