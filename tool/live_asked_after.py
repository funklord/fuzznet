#!/usr/bin/env python3
"""A sibling that is off is not asked after every round, sec 2254.

Each host asked up to four others for the way to each sibling that gave no
answer, every round for as long as it was off, and each refusal was a warning
there: half a million in one log (diskcfgd's machines, 2026-12-31).

    a  C of A, B and C is switched off: in OFF_S of rounds of 2 s B asks A the
       way to it AT_MOST times, and A warns of none; B warns once that C is off
    b  C is back where it was, and what is set at B is there in SOON_S

    live_asked_after.py PATH_TO_FAULTS_FUZZNETD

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
OFF_S = 90.0
AT_MOST = 11
SOON_S = 15.0


def main(argv):
	if len(argv) != 2:
		print("usage: live_asked_after.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(46400, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate("abc")}
	os.environ["FZN_TUNE_PULL_EVERY"] = "2"
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, name=None, extra=()):
			os.environ["FZN_MACHINE_ID"] = "asked-after-" + who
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
			before = len(re.findall(r"an introduction by \S+ (?:refused|names)", started["b"].log()))
			started["c"].stop()
			time.sleep(OFF_S)
			asked = len(re.findall(r"an introduction by \S+ (?:refused|names)", started["b"].log())) - before
			warned = len(re.findall(" W node/peer .*an introduction for", started["a"].log()))
			print("livecheck: a: %s off for %.0f s, the way to it asked %d time(s), warned of %d" % (key, OFF_S, asked, warned))
			if not 1 <= asked <= AT_MOST or warned:
				raise failed("a: the way to one that is off was asked %d time(s), and warned of %d" % (asked, warned))

			# AND THAT IT IS OFF is a warning once, of a dozen rounds that found it so (sec 2255).
			off = [line for line in started["b"].log().splitlines() if "did not answer; passed over this round" in line]
			loud = [line for line in off if " W journal " in line]
			if len(loud) != 1 or len(off) < 4:
				raise failed("a: that C is off was warned of %d time(s) at B, of the %d it was said" % (len(loud), len(off)))

			# b
			up("c", "c2")
			polled("c", "status", lambda g: g.startswith("ok "), "not answering")
			began = time.monotonic()
			expect(socks["b"], "b", "set object lamp off", "ok")
			polled("c", "get object lamp", lambda g: g.startswith("ok off "), "lacking what B set", SOON_S)
			print("livecheck: b: what B set was at C, back, in %.1f s" % (time.monotonic() - began))
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
