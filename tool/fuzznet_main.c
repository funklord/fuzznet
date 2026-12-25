/* fuzznet: the node's command line under fuzznet's own name (project.md sec
 * 1583) -- the face fuzzypickles' `fzp` puts its name on, with nothing of
 * its own; consumers build theirs over `cli/node_cli.h`. And the file
 * catalog's commands (sec 2049), which ask no node: they read and write a
 * store of the caller's own. */
#include "../cli/node_cli.h"
#include "../version/version.h"

#ifdef FZN_SPOOL_FILE_ON
#include "../cli/catalog_cli.h"

static int catalog(void *ctx, fzn_rpc_t *c, int argc, char **argv)
{
	(void)ctx;
	(void)c;
	return fzn_catalog_cli(argc, argv, "fuzznet");
}
#define CATALOG catalog
#define CATALOG_USAGE fzn_catalog_cli_usage
#else
#define CATALOG NULL
#define CATALOG_USAGE NULL
#endif

int main(int argc, char **argv)
{
	static const fzn_node_cli_face_t face = { "fuzznet", FZN_VERSION_STRING, NULL, "FUZZNET_NODE_SOCKET",
		                                  CATALOG, NULL, CATALOG_USAGE, 0 };

	return fzn_node_cli_main(argc, argv, &face);
}
