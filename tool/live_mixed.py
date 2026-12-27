#!/usr/bin/env python3
"""An older build's live scripts with half the hosts of this one: `make livecheck-mixed`, sec 2147.

    python3 tool/live_mixed.py BUILD_DIR OLD_TREE TURN [JOBS]

People update one device at a time, and the programs of one estate each carry the fuzznet they
were built with, so old hosts and new ones speak to each other for weeks. Every live script runs
hosts of one build alone. Here each is given, in place of fuzznetd, a few lines of shell that
run the old build or the new by the name of the store: one host is the same build however often
it is started. TURN says which half is old: 0 and 1 are each other's opposite and put a user's
hosts, `s` and `s2`, on one build; 2 and 3 are each other's opposite too, and put them on two;
4 is every host old, to know a script that fails here anyway.

OLD_TREE is the older commit's own tree, built: its `fuzznetd`, `faults/fuzznetd` and `fuzznet`.
ITS SCRIPTS ARE WHAT RUN, for they ask only for what the old build has: with this tree's, two in
three failed for want of what was built since. The clients and what else a script starts are
this build's. So a failure is a host of this build that breaks what an older one relies on, or a
script that reads words this build says otherwise.

BOUNDED as tool/live_all.py is, which runs them. The folder of wrappers, OLD_TREE/mixed-TURN,
is made anew each run.

Exit as live_all.py's.
"""

import os
import shutil
import sys

WRAPPER = """#!/bin/sh
# Made by tool/live_mixed.py: the old build or the new, by the store's name.
store=
for a in "$@"; do
	case "$a" in --fuzznet-dir=*) store=${a#--fuzznet-dir=} ;; esac
done
name=${store##*/}
[ %(turn)d -ne 4 ] || exec %(old)s "$@"
sum=%(turn)d
[ %(turn)d -lt 2 ] || sum=$((sum + ${#name}))
while [ -n "$name" ]; do
	rest=${name#?}
	sum=$((sum + $(printf %%d "'${name%%"$rest"}")))
	name=$rest
done
if [ -n "$store" ] && [ $((sum %% 2)) -eq 0 ]; then
	exec %(old)s "$@"
fi
exec %(new)s "$@"
"""


def main(argv):
	if len(argv) not in (4, 5) or argv[1][:1] == "/" or argv[3] not in ("0", "1", "2", "3", "4"):
		print("usage: live_mixed.py BUILD_DIR OLD_TREE 0..4 [JOBS], BUILD_DIR relative", file=sys.stderr)
		return 2
	build, old, turn = os.path.abspath(argv[1]), os.path.abspath(argv[2]), int(argv[3])
	runner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_all.py")
	mixed = os.path.join(old, "mixed-%d" % turn)
	pairs = (("fuzznetd", os.path.join(old, "fuzznetd")), ("faults/fuzznetd", os.path.join(old, "faults/fuzznetd")))
	for name, path in pairs:
		for p in (path, os.path.join(build, name)):
			if not os.access(p, os.X_OK):
				print("live_mixed: no program at %s" % p, file=sys.stderr)
				return 2
	if os.path.isdir(mixed):
		shutil.rmtree(mixed)
	os.makedirs(os.path.join(mixed, "faults"))
	for name, path in pairs:
		at = os.path.join(mixed, name)
		with open(at, "w") as f:
			f.write(WRAPPER % {"turn": turn, "old": path, "new": os.path.abspath(os.path.join(build, name))})
		os.chmod(at, 0o755)
	# THE OTHER PROGRAMS OF A BUILD, the new one's, where its recipes look for them.
	for name in ("fuzznet", "fuzznet-bridge", "fuzznet-duplicates", "node", "device", "tool", "local", "faults/node"):
		p = os.path.abspath(os.path.join(build, name))
		if os.path.exists(p):
			os.symlink(p, os.path.join(mixed, name))
	os.environ["FZN_LIVE_MIXED"] = str(turn)
	os.chdir(old)
	os.execv(sys.executable, [sys.executable, runner, "mixed-%d" % turn] + argv[4:5])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
