#!/usr/bin/env python3
"""A program that asks a host switched off every few seconds starts few rounds, sec 2260.

A call to a host the rounds found silent is refused at once and starts a round
to look for it (sec 1763), 15 s apart: a window left open on a machine that is
off held its node at a round every five seconds for days (the ml350's node,
2027-01-01).

    a  C of A, B and C is switched off and asked of at B every second for
       OFF_S s: B goes AT_MOST rounds
       and says what started those before their time
    b  C is back, and is asked in SOON_S s
    c  what held A's loop as it answered is named, a datagram by its request
       and whose it was, with what the store did meanwhile

    live_gone_view.py PATH_TO_FAULTS_FUZZNETD

BOUNDED FROM INSIDE as live_estate.py is: one deadline, each daemon in its own
process group, and every daemon checked gone. Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0
OFF_S = 150.0
AT_MOST = 9
SOON_S = 15.0


def main(argv):
	if len(argv) != 2:
		print("usage: live_gone_view.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(46700, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate("abc")}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		os.environ["FZN_TUNE_ROUNDS_SAID_MS"] = "20000"
		os.environ["FZN_TUNE_LOOP_HELD_MS"] = "1"

		def up(who, name=None, extra=()):
			os.environ["FZN_MACHINE_ID"] = "gone-view-" + who
			started[who] = daemon(run, name or who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]] + list(extra))
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(who, line, test, what, wait=30.0):
			until = time.monotonic() + wait
			while True:
				try:
					got = said(who, line)
				except OSError as e:
					got = str(e)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got[:300], what))
				time.sleep(0.2)

		try:
			os.mkdir(dirs["a"])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			up("a")
			polled("a", "status", lambda g: g.startswith("ok "), "not answering")
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")
			for k in "bc":
				os.mkdir(dirs[k])
				up(k)
				card = said("a", "add peer %s delegable" % said(k, "get prekey").split()[1]).split()
				if len(card) != 2 or card[0] != "ok":
					raise failed("a: add peer answered %r" % card)
				path = os.path.join(scratch, "card-" + k)
				with open(path, "w") as f:
					f.write(card[1] + "\n")
				if not said(k, "add join " + path).startswith("ok"):
					raise failed("%s: add join did not take" % k)
				polled(k, "list capability", lambda g: "member,1,1,0" in g.split()[2:], "not a member", 60.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 " + port[k], "ok")
			expect(socks["a"], "a", "add object lamp on off", "ok")
			polled("c", "get object lamp", lambda g: "on|off" in g, "without the lamp", 60.0)
			expect(socks["c"], "c", "set object lamp on", "ok")
			polled("b", "get object lamp", lambda g: g.startswith("ok on "), "lacking what C set", 60.0)
			key = said("c", "get prekey").split()[1][4:12]

			# a
			asks = "rrpc ask at %s auth none" % said("c", "get prekey").split()[1][4:68]
			# WHERE IT IS HAS REACHED B, or B has no host to find silent.
			polled("b", asks, lambda g: "not one this node reaches" not in g, "without C's address", 60.0)
			started["c"].stop()
			polled("b", asks, lambda g: "did not answer its last rounds" in g, "not gone", 130.0)
			before = started["b"].log().count("a round's end, ")
			until = time.monotonic() + OFF_S
			while time.monotonic() < until:
				said("b", asks)
				time.sleep(1.0)
			rounds = started["b"].log().count("a round's end, ") - before
			print("livecheck: a: C off and asked of each second for %.0f s: %d round(s) at B" % (OFF_S, rounds))
			if rounds > AT_MOST:
				raise failed("a: %d rounds in %.0f s for one that is off" % (rounds, OFF_S))
			if not re.search(r"round\(s\) in \d+ s did not wait for their time: .*a host asked of and gone \d", started["b"].log()):
				raise failed("a: what started B's rounds was not said")

			# b
			up("c", "c2")
			polled("c", "status", lambda g: g.startswith("ok "), "not answering")
			began = time.monotonic()
			polled("b", asks, lambda g: "did not answer" not in g, "still gone", SOON_S)
			print("livecheck: b: C back, and asked of again in %.1f s" % (time.monotonic() - began))

			# c
			held = r"held the loop \d+ ms, `request \d+\.\d+ of [0-9a-f]{8}` the longest.*\d+ row\(s\) read, \d+ written in \d+ ms"
			if not re.search(held, started["a"].log()):
				raise failed("c: no request that held A's loop is named: %r"
				             % [line for line in started["a"].log().splitlines() if "held the loop" in line][-3:])
			print("livecheck: c: what held the loop is named by its request, with what the store did")

		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
