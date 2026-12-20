/*
 * EVERY PROGRAM'S DECLARED SETTINGS, KNOWN TO WHICHEVER ANSWERS, project.md sec 1903.
 *
 * Programs of one user share one node, and one of them answers for it, the face. Each
 * declares the settings it reads (`node/daemon.h`, sec 686), and until this only the face's
 * own were listed and checked: which settings a person was shown hung on which program
 * happened to start first.
 *
 * So each writes what it declares as it starts, face or not, into `schema/PROGRAM` in the
 * core directory, a line a setting: the row `list schema` says of it, then its window in
 * milliseconds. The face reads them all. A program that is not running keeps its file, as its
 * settings are still its own and still worth changing; the next start writes it again.
 *
 * WHAT DOES NOT CROSS is a text's own grammar, which is a function of the program's: such a
 * value is held to its length here, and the program that reads it falls back as it does for
 * a value written elsewhere.
 *
 * ONE PROGRAM BY TWO NAMES writes two files, and the later read finds its cells taken.
 *
 * A FILE IS READ AS A STRANGER'S, though the directory is this user's alone: a line that is
 * no declaration is passed over, and one that claims a cell somebody earlier has is too.
 */
#ifndef FZN_NODE_SCHEMA_FILES_H
#define FZN_NODE_SCHEMA_FILES_H

#include <stddef.h>
#include <stdint.h>

#include "../state/schema.h"

/* A PROGRAM'S NAME as its file's: the last of `path`'s parts, what is not a letter, a digit,
 * `.`, `_` or `-` made `-`, at most 32 long, and never opening with a dot. */
#define FZN_SCHEMA_PROGRAM_MAX 32u
void fzn_schema_files_program(const char *path, char out[FZN_SCHEMA_PROGRAM_MAX + 1u]);

/* WHAT `program` DECLARES WRITTEN, whole or not at all; with none, its file taken away. 1, or
 * 0 with errno. */
int fzn_schema_files_write(const char *core_dir, const char *program, const fzn_schema_entry_t *rows, size_t n);

/* SINCE WHEN THE FILES ARE AS THEY ARE, to be read again when it changes: 0 for none. */
uint64_t fzn_schema_files_stamp(const char *core_dir);

/* `own`, then what every other program but `program` declares, in one table: its size, with
 * `*out` the table and `*room` what it stands on, both to be given to the next call or to
 * `fzn_schema_files_free`. Entries of the last call are gone. With no memory, or no files,
 * `*out` is `own` itself. */
typedef struct fzn_schema_files_room {
	fzn_schema_entry_t *rows;
	char *text;
} fzn_schema_files_room_t;
size_t fzn_schema_files_read(const char *core_dir, const char *program, const fzn_schema_entry_t *own, size_t n_own,
                             const fzn_schema_entry_t **out, fzn_schema_files_room_t *room);
void fzn_schema_files_free(fzn_schema_files_room_t *room);

/* ONE LINE, which is written over and stood on: 1 with `e`, or 0 for one that is none. */
int fzn_schema_files_line(char *line, fzn_schema_entry_t *e);

#endif /* FZN_NODE_SCHEMA_FILES_H */
