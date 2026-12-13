/*
 * NAMED FILES, project.md sec 1821: a file published under a name -- a block
 * list, a firewall set -- and landed, by rename, at a path on the machines
 * that asked for it, and nowhere else. netcfgd's, on the holder's word:
 * "binary/hashed/text lists ... should probably not propagate everywhere but
 * instead handled through a separate permission and retention rule".
 *
 * A NAME IS A MEMBER OF THE RESERVED LIST `named` (sec 854), valued `REF
 * SHA256 LENGTH`: the file's reference (`node/files.h`, its root and key), the
 * SHA-256 of its bytes, which a consumer may pin, and its length. The pointer
 * is small and carried to every host; the file itself is fetched only by a
 * host that subscribes, by its own setting `named/NAME` = the PATH it lands at.
 *
 * WHO MAY PUBLISH: the estate setting `named-publishers`, sixteen hex digits
 * of each publisher's key, space separated; unset, any member. A host takes a
 * pointer written by no publisher listed as not there.
 *
 * LANDING: the new version is written beside PATH, its SHA-256 checked, then
 * renamed over PATH -- so a reader sees the old file or the new, never half --
 * and `PATH.sha256` written the same way, which is also how the next pass
 * knows it landed. Then the event `named NAME`.
 */
#ifndef FZN_NODE_NAMED_H
#define FZN_NODE_NAMED_H

#include <stddef.h>
#include <stdint.h>

#include "files.h"
#include "../state/setting.h"

#define FZN_NAMED_LIST "named"
/* THE SETTING KEY'S OWN LIMIT, not one of this file's: the name is a list member,
 * `list/named/NAME`, and a host's setting, `named/NAME`, and a key is at most
 * FZN_SETTING_KEY_MAX (64) bytes -- so 64 less `list/named/`'s 11. A person
 * types it in the setting's key, which a digest would not let them. */
#define FZN_NAMED_NAME_MAX (FZN_SETTING_KEY_MAX - 11u)
#define FZN_NAMED_SUBSCRIBE_PREFIX "named/"
#define FZN_NAMED_PUBLISHERS_KEY "named-publishers"
#define FZN_SHA256_LEN 32u

/* ---- SHA-256, FIPS 180-4 ------------------------------------------------- */

typedef struct fzn_sha256 {
	uint32_t h[8];
	uint8_t block[64];
	size_t used;
	uint64_t bytes;
} fzn_sha256_t;

void fzn_sha256_init(fzn_sha256_t *s);
void fzn_sha256_update(fzn_sha256_t *s, const void *in, size_t n);
void fzn_sha256_final(fzn_sha256_t *s, uint8_t out[FZN_SHA256_LEN]);
void fzn_sha256(const void *in, size_t n, uint8_t out[FZN_SHA256_LEN]);
/* A FILE'S: 0, its length in *length when given; -1 when it cannot be read. */
int fzn_sha256_file(const char *path, uint8_t out[FZN_SHA256_LEN], uint64_t *length);

/* ---- a name and its pointer ----------------------------------------------- */

/* a-z 0-9 `_` `-` `.`, to 40 bytes: a list member's word, and part of a key. */
int fzn_named_name_ok(const char *name, size_t n);

typedef struct fzn_named {
	char ref[2u * FZN_NODE_FILE_REF_LEN + 1u]; /* hex */
	uint8_t sha256[FZN_SHA256_LEN];
	uint64_t length;
} fzn_named_t;

/* `REF SHA256 LENGTH` read: 1, or 0 out of shape. */
int fzn_named_parse(const uint8_t *value, size_t len, fzn_named_t *out);
/* And written, into `out` of `cap`: its length, 0 when it does not fit. */
size_t fzn_named_format(const fzn_named_t *n, char *out, size_t cap);

/* ---- landing ----------------------------------------------------------------- */

/* WHAT LANDED AT `path` last, from `path`.sha256: 1 with it, 0 none. */
int fzn_named_landed(const char *path, uint8_t sha256[FZN_SHA256_LEN]);

typedef enum fzn_named_land_err {
	FZN_NAMED_LANDED = 0,
	FZN_NAMED_MISMATCH = -1, /* the new bytes are not what the pointer says: removed */
	FZN_NAMED_IO = -2        /* not read, renamed or written */
} fzn_named_land_err_t;

/* `fresh`, written beside `path`, CHECKED against `sha256`, renamed over
 * `path`, and `path`.sha256 written by rename too. */
fzn_named_land_err_t fzn_named_land(const char *fresh, const char *path, const uint8_t sha256[FZN_SHA256_LEN]);

#endif /* FZN_NODE_NAMED_H */
