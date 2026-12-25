/* A WRITE ASKED AND NOT ANSWERED, sec 2027: what was asked and the id it
 * went under. Asked the same again, it goes under that id, and the node
 * answers what it did the first time and does nothing twice; anything else
 * asked, or any answer, draws a new id. */
#ifndef FZN_GUI_ASKED_H
#define FZN_GUI_ASKED_H

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

#include <QByteArray>

#include <stdint.h>

struct fzn_gui_asked {
	QByteArray ask, id;

	/* The id for `what`: kept where `what` waits for an answer, else drawn;
	 * NULL where there is no randomness, `c` saying so. */
	const uint8_t *id_for(fzn_rpc_t *c, const QByteArray &what)
	{
		if (id.size() != 16 || ask != what) {
			uint8_t drawn[16];

			if (fzn_rpc_asked_id(c, drawn) != FZN_RPC_OK)
				return nullptr;
			id = QByteArray(reinterpret_cast<const char *>(drawn), 16);
			ask = what;
		}
		return reinterpret_cast<const uint8_t *>(id.constData());
	}
	/* Kept after a call that was not answered, let go after any other. */
	void after(int rc)
	{
		if (rc != FZN_RPC_ERR_TIMEOUT) {
			ask.clear();
			id.clear();
		}
	}
};

#endif /* FZN_GUI_ASKED_H */
