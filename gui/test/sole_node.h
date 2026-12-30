/* WHAT ONE DEVICE ALONE HAS, answered by a test, sec 2215: `sole_files` files on the device whose
 * key in hex is `sole_host`. Nothing else is answered in binary. */
#ifndef FZN_GUI_TEST_SOLE_NODE_H
#define FZN_GUI_TEST_SOLE_NODE_H

extern "C" {
#include "../../wire/status.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/files_local.h"
#include "../../wire/generated/files_local_build.h"
}

#include <QByteArray>
#include <cstring>

static unsigned sole_files;
static const char *sole_host = "";
/* Or these: a root and a host in hex each, `sole_files` pairs. */
static const char *const *sole_pairs;

static inline int sole_binary(void *, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
	const bool asked = len == 2u && msg[0] == FZN_CMD_FILES && msg[1] == FZN_FILES_LOCAL_OP_LIBRARY_SOLE;
	uint8_t row[48], out[64];
	size_t used = 0;
	const auto put = [&](const uint8_t *m, size_t n) {
		if (used + 2u + n > cap)
			return;
		reply[used++] = (uint8_t)(n >> 8);
		reply[used++] = (uint8_t)n;
		memcpy(reply + used, m, n);
		used += n;
	};

	for (unsigned i = 0; asked && i < sole_files; i++) {
		const QByteArray host = QByteArray::fromHex(sole_pairs ? sole_pairs[2u * i + 1u] : sole_host);
		uint8_t root[32];
		uint32_t row_len = 0, n = 0;

		memset(root, (int)(i + 1u), sizeof root);
		if (sole_pairs)
			memcpy(root, QByteArray::fromHex(sole_pairs[2u * i]).constData(), sizeof root);
		if (fzn_files_local_library_sole_row_build(row, sizeof row, root, (const uint8_t *)host.constData(), &row_len) == SITU_OK
		    && fzn_files_local_message_build_library_sole_row(out, sizeof out, (uint8_t)FZN_CMD_FILES, row, row_len, &n)
		               == SITU_OK)
			put(out, n);
	}
	uint8_t s[FZN_STATUS_LEN_MAX];
	put(s, fzn_status_write(s, sizeof s, asked ? FZN_STATUS_OK : FZN_STATUS_MALFORMED, asked ? NULL : "not here"));
	*reply_len = used;
	return 0;
}

#endif
