/* THE FILE CATALOG'S COMMANDS, project.md sec 2049: catalog-scan,
 * catalog-list, catalog-diff and catalog-restore over `file_catalog/`, run
 * in the calling process against a store it owns -- no node is asked and
 * nothing is sent, as the catalog is read only by the host whose it is. */
#ifndef FZN_CLI_CATALOG_CLI_H
#define FZN_CLI_CATALOG_CLI_H

/* Its exit status -- 0 done, 1 refused or not everything read or set, 2
 * for its options -- or -1 where argv[1] is none of its commands. */
int fzn_catalog_cli(int argc, char **argv, const char *program);

/* Its lines for --help. */
extern const char fzn_catalog_cli_usage[];

#endif /* FZN_CLI_CATALOG_CLI_H */
