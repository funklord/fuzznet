/* fuzznet: the node's command line under fuzznet's own name (project.md sec
 * 1583) -- the face fuzzypickles' `fzp` puts its name on, with nothing of
 * its own; consumers build theirs over `cli/node_cli.h`. */
#include "../cli/node_cli.h"
#include "../version/version.h"

int main(int argc, char **argv)
{
	static const fzn_node_cli_face_t face = { "fuzznet", FZN_VERSION_STRING, NULL, "FUZZNET_NODE_SOCKET",
		                                  NULL, NULL, NULL, 0 };

	return fzn_node_cli_main(argc, argv, &face);
}
