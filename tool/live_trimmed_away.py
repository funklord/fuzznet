#!/usr/bin/env python3
"""A host that comes back to a peer whose rules let most of a bucket go, sec 2253.

A peer lists every item it ever held of a month, what its rules let go of among
them, and a host lacking them asked for each to be told that nothing is behind
it: a backup box back after its sleep asked 5994 times in its two minutes a
peer, every round, and never came to the end (diskcfgd, 2026-12-31).

    R holds LOTS records its rules then let go of, and one kept; A, admitted
    after that, is through R's records in its first round with it, in few asks,
    and holds what R does.

    live_trimmed_away.py PATH_TO_FUZZNETD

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

live_trim.DEADLINE = time.monotonic() + 280.0
LOTS = 1200
# What a first round asks of everything else, and some.
ASKS = 400


def main(argv):
	if len(argv) != 2:
		print("usage: live_trimmed_away.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(46100, 2, 100, 2)
	port = {"r": str(base), "a": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, name=None, extra=()):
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

		def logged(who, what, wait):
			"""The first line of WHO's log holding `what`."""
			until = time.monotonic() + wait
			while True:
				for line in started[who].log().splitlines():
					if what in line:
						return line
				if time.monotonic() > until:
					return ""
				time.sleep(0.3)

		try:
			os.mkdir(dirs["r"])
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			up("r")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering")
			# A KEY EACH: one key's are held to a second apart.
			for k in range(LOTS):
				got = said("r", "add record gauge/load-%d %d" % (k, k))
				if not got.startswith("ok"):
					raise failed("r: record %d was not added: %r" % (k, got[:200]))
				# Past so many keys at once each is kept a moment and then written.
				if got == "ok held":
					time.sleep(1.0)
			if said("r", "add record kept/one here") != "ok":
				raise failed("r: the record kept was not added")
			time.sleep(2.5)
			started["r"].stop()
			up("r", "r2", ["--log-rule=prune records text=gauge/ age 1s"])
			polled("r", "status", lambda g: g.startswith("ok "), "not answering")
			gone = logged("r", "record(s) trimmed by the rules", 30.0)
			if not re.search(r"\b%d record\(s\) trimmed" % (LOTS), gone):
				raise failed("fixture: r let go %r, not of %d records" % (gone[-120:], LOTS))
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			os.mkdir(dirs["a"])
			up("a")
			got = said("a", "get prekey").split()
			card = said("r", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("r: add peer answered %r" % card)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			if not said("a", "add join " + path).startswith("ok"):
				raise failed("a: add join did not take")
			polled("a", "list record", lambda g: ",kept/one," in g,
			       "lacking what r kept", 90.0)
			until = time.monotonic() + 60.0
			every = []
			while not every:
				every = [int(n) for n in re.findall(r" over, \d+ ms into the pass, (\d+) ask\(s\)", started["a"].log())]
				if not every and time.monotonic() > until:
					raise failed("a: no round of a's with r was over in a minute")
				time.sleep(0.3)
			if max(every) > ASKS:
				raise failed("a's rounds with r took %s ask(s), over %d records r let go" % (every, LOTS))
			print("livecheck: %d records r let go of cost a %s ask(s) in its rounds" % (LOTS, every))
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
