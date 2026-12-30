#!/usr/bin/env python3
"""A host new to the estate settles who is in charge on the word of the host that let it in:
`make livecheck`, sec 1930.

    a  A is the estate's first device, B is let in and put in charge, and the set is founded;
       N is let in by A. A settles what it has in a few seconds, by FZN_TUNE_TRUSTED_SETTLES_S
       (a month, unbuilt for a test), and nobody else is told to
    b  before A has settled anything, N has settled nothing
    c  A settles, and says so in its own setting; N, which would wait a month, settles on A's
       word, and so does B

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("a", "b", "n")
SETTLES_S = "25"
WORD = "settled on the word of the host that let this one in"


def main(argv):
	if len(argv) != 2:
		print("usage: live_settled.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(28760, 3, 60, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=120.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; A's log ends %s; N's %s" % (
					             what, [l for l in started["a"].log().splitlines() if "settled" in l or "set" in l][-4:],
					             [l for l in started["n"].log().splitlines() if "settled" in l][-4:] if "n" in started else []))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def joins(who):
			code = does("a", "add invite delegable").split()[1]
			until("%s's asking to join was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
			until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
			until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			key[who] = said(who, "get identity").split()[1]

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "settled-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
					os.environ["FZN_TUNE_TRUSTED_SETTLES_S"] = SETTLES_S
					# AND HAVING HEARD THE OTHERS so long, an hour otherwise (sec 2214).
					os.environ["FZN_TUNE_SETTLE_HEARD_MS"] = "5000"
				else:
					os.environ.pop("FZN_TUNE_TRUSTED_SETTLES_S", None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			os.environ.pop("FZN_TUNE_TRUSTED_SETTLES_S", None)
			os.environ.pop("FZN_TUNE_SETTLE_HEARD_MS", None)
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			root = said("a", "get identity").split()[2]
			key["a"] = said("a", "get identity").split()[1]
			joins("b")
			does("a", "add root " + key["b"])
			until("a: the set was never founded", lambda: "trusted set founded with" in started["a"].log(), 120.0)
			joins("n")
			print("livecheck: a: A founded the set, B is in charge, N is let in by A")

			if "settled here" in started["a"].log() or WORD in started["n"].log():
				raise failed("b: something was settled before its time")
			print("livecheck: b: before A has settled anything, N has settled nothing")

			until("c: A never settled", lambda: "are settled here" in started["a"].log(), 180.0)
			until("c: A never said so", lambda: "said that the trusted set is settled here" in started["a"].log(), 60.0)
			until("c: N never took A's word", lambda: WORD in started["n"].log(), 120.0)
			until("c: B never took A's word", lambda: WORD in started["b"].log(), 120.0)
			if "are settled here" in started["n"].log():
				raise failed("c: N settled by its own clock, whose month is not up")
			print("livecheck: c: A settled and said so, and N and B took its word, a month early")
			print("livecheck: a host new to the estate settles on its sponsor's word: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
