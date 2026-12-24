#!/usr/bin/env python3
"""A host whose log file will not open keeps its kept level on stderr (diskcfgd, 2026-12-24).

    python3 tool/live_log_fallback.py PATH_TO_FUZZNETD

One host started with --log-level=debug and a log directory that is a file: it says it has no
log file, that entries down to debug go to stderr, and a debug entry -- its first round's -- is
there. Before, its debug lines were kept nowhere.

Bounded: the host is run under a 20 s timeout and stopped by it; scratch is removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile


def main(argv):
	if len(argv) != 2:
		print("usage: live_log_fallback.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch:
		store = os.path.join(scratch, "s")
		not_a_dir = os.path.join(scratch, "not-a-dir")
		open(not_a_dir, "w").close()
		made = subprocess.run([fuzznetd, "--fuzznet-dir=" + store, "--new-root"], capture_output=True, timeout=30)
		if made.returncode:
			print("livecheck: FAILED -- the store was not made: %r" % made.stderr[-300:])
			return 1
		# THE FIRST ROUND comes at once and is said at debug; the timeout ends the host.
		ran = subprocess.run(["timeout", "8", fuzznetd, "--fuzznet-dir=" + store,
		                      "--socket=" + os.path.join(scratch, "sock"), "--log-dir=" + not_a_dir,
		                      "--log-level=debug"], capture_output=True, text=True, timeout=20)
		said = ran.stderr
		for want, what in (("no log file", "that it has no log file"),
		                   ("entries down to level D go to stderr", "where its entries go instead"),
		                   ("a round with 0 peer(s)", "a debug entry")):
			if want not in said:
				print("livecheck: FAILED -- the host did not say %s: %r" % (what, said[-600:]))
				return 1
	print("livecheck: a host with no log file kept its debug entries on stderr: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
