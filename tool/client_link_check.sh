#!/bin/sh
# A consumer's client linked from `make client-flags` alone, sec 1418, and run:
# the typed client asks a procedure of a node that is not there and says so in
# its own words. Bounded by the build and one short run; the scratch is this
# script's own, and removed.
set -eu
cc=$1
make=$2
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
flags=$("$make" -s client-flags)
cflags=$(printf '%s\n' "$flags" | sed -n 's/^FZN_CLIENT_CFLAGS=//p')
libs=$(printf '%s\n' "$flags" | sed -n 's/^FZN_CLIENT_LIBS=//p')
# WHAT A VOICE MESSAGE'S DECODE LINKS (sec 1778): FFmpeg, or nothing in a
# build without it. Only a program calling it needs these.
voice=$(printf '%s\n' "$flags" | sed -n 's/^FZN_CLIENT_VOICE_LIBS=//p')
# AND A PHOTOGRAPH'S (sec 1786): libjpeg-turbo, or nothing without it.
picture=$(printf '%s\n' "$flags" | sed -n 's/^FZN_CLIENT_PICTURE_LIBS=//p')
[ -n "$cflags" ] && [ -n "$libs" ] || { echo "client-link-check: no flags in: $flags"; exit 1; }
cat > "$scratch/main.c" <<'SOURCE'
#include "local/rpc.h"
#include "local/rpc_err.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
	static fzn_rpc_t c;
	uint8_t answer[64];
	size_t n = 0;
	int rc;

	(void)argc;
	memset(&c, 0, sizeof(c));
	snprintf(c.node_socket, sizeof(c.node_socket), "%s", argv[1]);
	rc = fzn_rpc_procedure(&c, "status", NULL, 0, answer, sizeof(answer), &n);
	printf("%d %s\n", rc, c.error);
	return rc == FZN_RPC_ERR_SEND_FAILED ? 0 : 1;
}
SOURCE
# shellcheck disable=SC2086
"$cc" $cflags -c "$scratch/main.c" -o "$scratch/main.o"
# shellcheck disable=SC2086
"$cc" "$scratch/main.o" $libs -o "$scratch/client"
# AND THE WHOLE ARCHIVE, every member pulled (sec 1422): a member calling
# what the archive does not hold fails here, where a program using a few
# members would pass. The archive is the first word of the libraries.
archive=${libs%% *}
printf 'int main(void) { return 0; }\n' > "$scratch/empty.c"
# shellcheck disable=SC2086
if ! "$cc" "$scratch/empty.c" -Wl,--whole-archive "$archive" -Wl,--no-whole-archive ${libs#* } $voice $picture \
	-o "$scratch/whole" 2> "$scratch/whole.err"; then
	echo "client-link-check: FAILED -- the archive is not closed:"
	grep -o "undefined reference to .*" "$scratch/whole.err" | sort -u
	exit 1
fi
if said=$(timeout 10 "$scratch/client" "$scratch/no-node.sock" 2>&1); then
	echo "client-link-check: a client of its own linked and ran: $said"
else
	echo "client-link-check: FAILED -- the program said: $said"
	exit 1
fi
# A TERMINAL'S PLAYER, linked as fuzzypickles' is: the reader and the decode
# from the archive, FFmpeg by the flags, and what is no voice message refused.
cat > "$scratch/voice.c" <<'SOURCE'
#include "media/voice_decode.h"

#include <stdio.h>

static int heard(void *ctx, const int16_t *mono, size_t n)
{
	(void)ctx;
	(void)mono;
	(void)n;
	return 1;
}

int main(void)
{
	static const uint8_t none[32] = { 'O', 'g', 'g', 'S' };
	const fzn_media_decode_result_t rc = fzn_voice_decode(none, sizeof(none), heard, NULL, NULL);

	printf("%d\n", (int)rc);
	return rc == FZN_MEDIA_DECODE_NO_SOUND || rc == FZN_MEDIA_DECODE_NONE ? 0 : 1;
}
SOURCE
# shellcheck disable=SC2086
"$cc" $cflags -c "$scratch/voice.c" -o "$scratch/voice.o"
# shellcheck disable=SC2086
"$cc" "$scratch/voice.o" $libs $voice -o "$scratch/voice"
if said=$(timeout 10 "$scratch/voice" 2>&1); then
	echo "client-link-check: a voice message's player linked and ran: $said"
else
	echo "client-link-check: FAILED -- the voice player said: $said"
	exit 1
fi
