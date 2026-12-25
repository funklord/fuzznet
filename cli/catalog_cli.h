/* THE FILE CATALOG'S COMMANDS, project.md sec 2049: catalog-scan,
 * catalog-list, catalog-diff and catalog-restore over `file_catalog/`, run
 * in the calling process against a store it owns -- no node is asked and
 * nothing is sent, as the catalog is read only by the host whose it is.
 * And sec 2056's, which ask the node: catalog-grant and catalog-grants on
 * the host backed up, catalog-pull on the host backing it up; and
 * catalog-watches (sec 2083), the node's watchers of the change journals. */
#ifndef FZN_CLI_CATALOG_CLI_H
#define FZN_CLI_CATALOG_CLI_H

struct fzn_rpc_call;

/* Its exit status -- 0 done, 1 refused or not everything read or set, 2
 * for its options -- or -1 where argv[1] is none of its commands. `node`
 * the node asked by catalog-grant, catalog-grants and catalog-pull (sec
 * 2056), which go through it; the rest ask none. */
int fzn_catalog_cli(int argc, char **argv, const char *program, struct fzn_rpc_call *node);

/* Its lines for --help. */
extern const char fzn_catalog_cli_usage[];

#endif /* FZN_CLI_CATALOG_CLI_H */
