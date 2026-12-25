#!/usr/bin/env python3
"""A member's host that moved, found by a member outside its turn: `make
livecheck`, sec 2053 (sec 2047's *Not done*).

N + 3 stores over loopback, N others 10 unless a count is given: A (cy) the
maker, R (rae), H (hal) and the others o1..oN, each a contact of A's and of
nobody else's.

    A makes crew with all of them in it, and waits until H's log names every
    other member's host and R files a line H writes. The others and A stop;
    H starts again on another port and writes a line. R, which is not H's
    contact, must file that line within FILED_WITHIN.

H asks its members' hosts in turns, past FZND_GROUP_SHARES_MAX of them (sec
960); here its turn is cut to one (FZN_TUNE_GROUP_SHARES_A_ROUND, the fault
build's), so that N + 2 hosts are many, and its hellos between are stretched
to an hour, so that only the hello a move sends is said. On a daemon where a
host says hello to its turn alone, R is greeted only when its turn comes:
one chance in N + 2 at the start, and R asks H's old port meanwhile.

`--others N --turn 0` measures it as built, 32 a turn: 37 others are a club
of forty.

BOUNDED FROM INSIDE as live_group_moved.py is: one deadline, each daemon in
its own process group, and every daemon checked gone.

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
from live_group_moved import tail, until  # noqa: E402
import live_trim  # noqa: E402

# HOW LONG R MAY TAKE TO FILE H'S LINE once H is on at its new port: the
# hello a move sends, then R's next round, 15 s at the most here: 43 s on
# the ml350 at load 70, H's own first round and the line's way included.
FILED_WITHIN = 75.0
SETTLE = 180.0


def main(argv):
	others, turn = 10, 1
	args = argv[1:]
	try:
		while len(args) > 1 and args[0] in ("--others", "--turn"):
			if args[0] == "--others":
				others = int(args[1])
			else:
				turn = int(args[1])
			args = args[2:]
	except ValueError:
		args = []
	if len(args) != 1 or others < 1 or others > 60 or turn < 0:
		print("usage: live_group_moved_turns.py [--others N] [--turn K] PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	live_trim.DEADLINE = time.monotonic() + 300.0 + 12.0 * others

	class run:
		pass

	run.fuzznetd = os.path.abspath(args[0])
	run.started = []
	who = ["a", "r", "h"] + ["o%d" % i for i in range(1, others + 1)]
	base = free_slot(56100, 64, 90, len(who) + 1)
	port = {k: str(base + i) for i, k in enumerate(who)}
	moved = str(base + len(who))
	name = {"a": "cy", "r": "rae", "h": "hal"}
	name.update({k: k for k in who[3:]})
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}
		turns = {k: 0 for k in who}

		def up(w, at=None, tuned=None):
			"""`w` started at its port, or at `at`, and saying so; `tuned` the
			fault build's figures for it alone."""
			turns[w] += 1
			for k, v in (tuned or {}).items():
				os.environ[k] = v
			try:
				started[w] = daemon(run, "%s%d" % (w, turns[w]), dirs[w], socks[w],
				                    extra=["--udp-port=" + (at or port[w])])
			finally:
				for k in (tuned or {}):
					del os.environ[k]
			expect(socks[w], w, "set setting host net/address 127.0.0.1 " + (at or port[w]), "ok")
			return started[w]

		def down(w):
			if w in started:
				started.pop(w).stop()

		def named(w):
			"""How many other members' hosts `w`'s log names."""
			try:
				words = ask(socks[w], "get group crew water").split()
			except (OSError, failed):
				return -1
			return int(words[1]) if len(words) > 1 and words[0] == "ok" and words[1].isdigit() else -1

		def held(w):
			try:
				return epoch(socks[w], w, "crew")[1]
			except failed:
				return False

		def lines(w):
			return ask(socks[w], "list message @crew")

		try:
			keys = {}
			for w in who:
				os.mkdir(dirs[w])
				command(run, ["--fuzznet-dir=" + dirs[w], "--new-root"], None)
				keys[w] = command(run, ["--fuzznet-dir=" + dirs[w], "--prekey"], None)[PREKEY_HOST]
			# R ROUNDS EVERY 15 S, so its asking after the hello is soon; H's rounds,
			# which move its turn, are left at a minute.
			for w in who:
				up(w, tuned={"FZN_TUNE_PULL_EVERY": "15"} if w == "r" else None)
			# A ASKS EVERY OTHER, each by its card; each approves.
			for w in who[1:]:
				card = ask(socks[w], "get card " + name[w])
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (w.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name[w], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[w]:
					raise failed("A's add contact %s answered %r" % (name[w], got))
				started[w].wait_for(re.compile(r"a contact request from %s, waiting" % keys["a"][:16]),
				                    "%s keeping A's request" % w.upper(), within=60.0)
				expect(socks[w], w, "grant request %s cy" % keys["a"], "ok")

			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("add group crew answered %r" % made)
			for w in who[1:]:
				expect(socks["a"], "a", "add member crew " + name[w], "ok")
			everyone = len(who) - 1
			until(lambda: "H's log never named every other member's host: it names %d of %d" % (named("h"), everyone),
			      lambda: named("h") >= everyone and held("h"), SETTLE + 3.0 * others)
			until("R never held crew", lambda: held("r"))
			until("R never listed H's host", lambda: keys["h"][:16] in ask(socks["r"], "get group crew water"))
			expect(socks["h"], "h", "add message @crew out %s before_hal" % ("4b" * 16), "ok")
			until(lambda: "R never filed H's line before H moved: R lists %r" % lines("r")[:300],
			      lambda: ",before_hal" in lines("r"))
			print("livecheck: crew of %d, H naming every other's host, R filing H's line" % len(who))

			# H MOVES, A AND THE OTHERS OFF: nobody who is H's contact is on to tell R.
			for w in who:
				if w != "r":
					down(w)
			tuned = {"FZN_TUNE_HELLO_EVERY_S": "3600"}
			if turn:
				tuned["FZN_TUNE_GROUP_SHARES_A_ROUND"] = str(turn)
			h = up("h", moved, tuned)
			expect(socks["h"], "h", "add message @crew out %s moved_hal" % ("5c" * 16), "ok")
			took = until(lambda: "R never filed the line H wrote at its new port %s: R lists %r; R's log%s\n"
			             "H's log%s" % (moved, lines("r")[:300], tail(started["r"]), tail(h)),
			             lambda: ",moved_hal" in lines("r"), FILED_WITHIN)
			print("livecheck: R filed the line H wrote at its new port %.0f s after H wrote it, "
			      "%d others, a turn of %s" % (took, others, turn or "32"))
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
	print("livecheck: a member's host that moved was found by a member outside its turn")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
