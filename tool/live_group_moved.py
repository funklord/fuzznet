#!/usr/bin/env python3
"""A member's host come back at another address, found by a member who is
not its contact: `make livecheck`, sec 2047.

Three stores over loopback, A (cy) the maker, R (rae) and H (hal), each a
contact of A's and of nobody else's.

    A makes crew with R and H in it, and waits until R lists H's host and
    files a line H writes. A and H stop; H starts again on another port and
    says so in its net/address setting, and writes a line. R, which is not
    H's contact, must file that line within 90 s: H's host answers only at
    its new port, and only H can tell R where that is. On a daemon where a
    host says hello to its siblings and its contacts alone, R asks H's old
    port for ever, and H's line never comes while A is off

BOUNDED FROM INSIDE as live_group_newcomer.py is: one deadline, each daemon
in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure, 2 on bad arguments.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import PREKEY_HOST, epoch, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 520.0

# HOW LONG R MAY TAKE TO FILE H'S LINE once H is on at its new port: H's
# first round pairs R and says hello to it, a hello every 20 s after, and
# R's next round -- a news round on H's line, else its timed one, a minute
# -- asks H where it said hello from. A daemon whose hello never reaches R
# never files it.
FILED_WITHIN = 90.0
# HOW LONG ANY STEP OF THE SETTING UP MAY TAKE.
SETTLE = 120.0


def until(what, test, within=SETTLE):
	"""`test()` true within `within` seconds, or failed naming `what`, a
	string or a call that says it as it then stands."""
	end = time.monotonic() + within
	while not test():
		if time.monotonic() > end:
			raise failed("%s, not within %.0f s" % (what() if callable(what) else what, within))
		time.sleep(1.0)
	return within - (end - time.monotonic())


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_moved.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(55200, 4, 200, 4)
	port = {"a": str(base), "r": str(base + 1), "h": str(base + 2)}
	moved = str(base + 3)
	name = {"a": "cy", "r": "rae", "h": "hal"}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		turns = {k: 0 for k in port}

		def up(who, at=None):
			"""`who` started at its port, or at `at`, and saying so."""
			turns[who] += 1
			started[who] = daemon(run, "%s%d" % (who, turns[who]), dirs[who], socks[who],
			                      extra=["--udp-port=" + (at or port[who])])
			expect(socks[who], who, "set setting host net/address 127.0.0.1 " + (at or port[who]), "ok")
			return started[who]

		def down(who):
			if who in started:
				started.pop(who).stop()

		def count(who, group):
			try:
				return len(members(socks[who], who, group))
			except failed:
				return 0

		def held(who, group):
			try:
				return epoch(socks[who], who, group)[1]
			except failed:
				return False

		def lines(who, group):
			return ask(socks[who], "list message @" + group)

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			for who in port:
				up(who)
			# A ASKS R AND H, each by its card; each approves.
			for who in ("r", "h"):
				card = ask(socks[who], "get card " + name[who])
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (who.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name[who], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("A's add contact %s answered %r" % (name[who], got))
				started[who].wait_for(re.compile(r"a contact request from %s, waiting" % keys["a"][:16]),
				                      "%s keeping A's request" % who.upper(), within=60.0)
				expect(socks[who], who, "grant request %s cy" % keys["a"], "ok")

			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("add group crew answered %r" % made)
			expect(socks["a"], "a", "add member crew rae", "ok")
			expect(socks["a"], "a", "add member crew hal", "ok")
			until("R and H never held crew with three members",
			      lambda: count("r", "crew") == 3 and count("h", "crew") == 3
			      and held("r", "crew") and held("h", "crew"))
			until("R never listed H's host", lambda: keys["h"][:16] in ask(socks["r"], "get group crew water"))
			# R REACHES H WHERE IT WAS: a line H writes is filed at R.
			expect(socks["h"], "h", "add message @crew out %s before_hal" % ("4b" * 16), "ok")
			until(lambda: "R never filed H's line before H moved: R lists %r" % lines("r", "crew")[:300],
			      lambda: ",before_hal" in lines("r", "crew"))

			# H MOVES, A OFF: nobody who is H's contact is on to tell R.
			down("a")
			down("h")
			h = up("h", moved)
			expect(socks["h"], "h", "add message @crew out %s moved_hal" % ("5c" * 16), "ok")
			took = until(lambda: "R never filed the line H wrote at its new port %s: R lists %r; R's log%s\n"
			             "H's log%s" % (moved, lines("r", "crew")[:300], tail(started["r"]), tail(h)),
			             lambda: ",moved_hal" in lines("r", "crew"), FILED_WITHIN)
			print("livecheck: R filed the line H wrote at its new port %.0f s after H wrote it" % took)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a member's host that moved was found by a member who is not its contact")
	return 0


def tail(d):
	told = [l[-220:] for l in d.log().splitlines()
	        if ("node/groups" in l or "node/reach" in l or "node/peer" in l) and "asking host" not in l]
	return "".join("\n  " + l for l in told[-30:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
