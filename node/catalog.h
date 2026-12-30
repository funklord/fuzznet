/*
 * THE CATALOGUE AS THIS NODE'S JOURNAL SAYS IT, project.md sec 633: step
 * 6d of sec 608, fuzzypickles' media library (their FZP_CMD_LIBRARY, 0x37)
 * on `catalog/`, whose merge core and ATTRIBUTE encoding the holder settled
 * (sec 314, "follow the new model").
 *
 * WHERE IT LIVES: each host's assertions are records on its own journal
 * stream FZN_CATALOG_STREAM, signed by it and followed by this estate's
 * hosts alone -- a user's library is its own devices', never a contact's.
 * An ATTRIBUTE record (FZN_CATALOG_ATTRIBUTE_KIND) asserts a value; a
 * RETRACT record (FZN_CATALOG_RETRACT_KIND, its body the attribute's name)
 * takes it back. Both name the file's root as their subject.
 *
 * LIVENESS, C5c: computed from what each (issuer, stream) holds -- for each
 * (issuer, entity, attribute) the record latest in its issuer's stream
 * stands, an ATTRIBUTE live, a RETRACT dead. No tombstone needs reconciling,
 * the stream's own order saying which came last.
 *
 * WHO HOLDS A FILE, C8: the issuers of live CAP_HOLDER assertions about it.
 * A host asserts what it holds, which is how the library knows where a file
 * is to be had.
 *
 * In memory, rebuilt from the journal each start: the journal is what is
 * kept, as the notes' index is fed from it (sec 519).
 */
#ifndef FZN_NODE_CATALOG_H
#define FZN_NODE_CATALOG_H

#include <stddef.h>
#include <stdint.h>

#include "../catalog/catalog.h"

#define FZN_CATALOG_STREAM 4u
#define FZN_CATALOG_ATTRIBUTE_KIND 0x38u
#define FZN_CATALOG_RETRACT_KIND 0x138u
#define FZN_NODE_CATALOG_NAME_MAX 64u
#define FZN_NODE_CATALOG_VALUE_MAX 504u

typedef enum fzn_node_catalog_err {
	FZN_NODE_CATALOG_OK = 0,
	FZN_NODE_CATALOG_ERR_MALFORMED = -1, /* a null, or a body that is not one */
	FZN_NODE_CATALOG_ERR_STALE = -2,     /* a record older than the one standing */
	FZN_NODE_CATALOG_ERR_FULL = -3       /* no memory for another entry */
} fzn_node_catalog_err_t;

const char *fzn_node_catalog_err_str(fzn_node_catalog_err_t err);

typedef struct fzn_node_catalog_entry {
	uint8_t issuer[32];
	uint8_t entity[32];
	uint8_t name[FZN_NODE_CATALOG_NAME_MAX];
	size_t name_len;
	uint8_t *value; /* value_len bytes, held by the catalogue */
	size_t value_len, value_cap;
	fzn_catalog_class_t attr_class;
	fzn_catalog_scope_t scope;
	fzn_catalog_merge_t merge;
	fzn_catalog_capability_t capability;
	uint64_t seq;
	uint64_t when_ms; /* the record's issued time, sec 1715; 0 where not given */
	int live;
	size_t same_entity; /* the entry before it about its entity, or SIZE_MAX */
} fzn_node_catalog_entry_t;

/* AS LARGE AS MEMORY HOLDS, sec 953: a library of 20000 files is 60000
 * entries, and a fixed 1024 listed about 340 files and dropped the rest
 * while `add catalog` answered ok. Entries are found by hash, by (issuer,
 * entity, attribute) and by entity, so taking one costs the same at 60000
 * as at 0. Grown by the catalogue; `fzn_node_catalog_free` lets it go. */
typedef struct fzn_node_catalog {
	fzn_node_catalog_entry_t *entries; /* in the order first taken */
	size_t count, cap;
	size_t live;     /* entries live */
	uint64_t changed; /* each record taken that changed an entry */
	size_t *keys;     /* by (issuer, entity, name): entry + 1, 0 empty */
	size_t *entities; /* by entity: its newest entry + 1, 0 empty */
	size_t slots;     /* of each table, a power of two */
	/* WHETHER `issuer` IS NO LONGER ONE OF THE ESTATE'S, sec 2205, or NULL: what it said of a
	 * file stands, its name and its kind, but not that the file's bytes are there -- nor what it
	 * measured of them (`fzn_node_catalog_measured`, sec 2213), which one of the estate's holders
	 * measures again. */
	int (*issuer_gone)(const uint8_t issuer[32]);
	/* TOLD OF EACH CLAIM that changed an entry, sec 2206, or NULL: the file's root and the claim's name. */
	void (*touched)(const uint8_t entity[32], const uint8_t *name, size_t name_len);
} fzn_node_catalog_t;

void fzn_node_catalog_init(fzn_node_catalog_t *c);
void fzn_node_catalog_free(fzn_node_catalog_t *c);

/* TAKE one record of `issuer`'s catalogue stream: place `seq`, `kind`, its
 * subject `entity` and `body`. STALE when a later record of that (issuer,
 * entity, attribute) already stands; a record of another kind is
 * MALFORMED; FULL when memory ran out, and then nothing changed. */
fzn_node_catalog_err_t fzn_node_catalog_take(fzn_node_catalog_t *c, const uint8_t issuer[32],
                                             const uint8_t entity[32], uint64_t seq,
                                             uint32_t kind, const uint8_t *body,
                                             size_t body_len);
/* THE SAME, and when the record was issued, kept as the assertion's
 * `when_ms` (sec 1715): a person's newest word on a label is the one that
 * stands, and the entries keep the order each was FIRST taken. */
fzn_node_catalog_err_t fzn_node_catalog_take_at(fzn_node_catalog_t *c, const uint8_t issuer[32],
                                                const uint8_t entity[32], uint64_t seq,
                                                uint32_t kind, const uint8_t *body,
                                                size_t body_len, uint64_t when_ms);

/* THE ASSERTIONS about `entity` -- every entity with NULL -- live and dead,
 * as `catalog/` reads them, borrowing from `c`; `cap` of them, in the
 * order they were first taken. `fzn_node_catalog_count_of` says how many
 * there are about one entity. */
size_t fzn_node_catalog_assertions(const fzn_node_catalog_t *c, const uint8_t *entity,
                                   fzn_catalog_assertion_t *out, size_t cap);
size_t fzn_node_catalog_count_of(const fzn_node_catalog_t *c, const uint8_t entity[32]);

/* Entry `i` of `c->count` as an assertion, borrowing from `c`. */
void fzn_node_catalog_assertion_at(const fzn_node_catalog_t *c, size_t i,
                                   fzn_catalog_assertion_t *out);

/* WHETHER `name` IS WHAT A HOST FOUND BY LISTENING to a file or looking at it, sec 2213, and not
 * what a person or the file says: one host does it for the estate, and the others take its word
 * while it is one of them. */
int fzn_node_catalog_measured(const uint8_t *name, size_t name_len);

/* HOW MANY ENTRIES ARE LIVE as they are handed on: `live`, less what a host that is out measured. */
size_t fzn_node_catalog_live(const fzn_node_catalog_t *c);

#endif /* FZN_NODE_CATALOG_H */
