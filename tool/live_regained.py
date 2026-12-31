#!/usr/bin/env python3
"""A host reached again that was not: `make livecheck`, sec 1763, both of
netcfgd's (inbox 20261211T0000Z).

    a  P is of A's estate, and is paired with C, then a root of its own, by C's
       invite -- which P, having a root, does not join by. C joins A's estate:
       P asks C and C asks P, and each is answered
    b  C away for 70 s, so that P's rounds have found it silent: asked of
       every two seconds, as a view asks, P looks for it more often than its
       one round a minute, as a host whose network came back says nothing of
       itself. C started again is answered for within 25 s

Against a daemon that keeps serving a peer by a root not the estate's, a
waits for ever; against one that only refuses a host found silent, b has one
round where there should be more.

BOUNDED: one deadline; each daemon in its own process group, stopped on every
path out.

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

live_trim.DEADLINE = time.monotonic() + 420.0
# A host that answers has no such procedure, and says so.
ANSWERED = "error no procedure ask there"


def main(argv):
	if len(argv) != 2:
		print("usage: live_regained.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(42000, 1, 5000, 4)
	ports = {"a": base, "p": base + 1, "c": base + 2}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in ports}
		up, runs = {}, [0]

		def start(who):
			runs[0] += 1
			up[who] = daemon(run, "%s%d" % (who, runs[0]), os.path.join(scratch, who), socks[who],
			                 extra=["--udp-port=%d" % ports[who]])

		def until(what, test, within):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except OSError:
					pass	# starting again in place
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(2.0)

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def reached_at(who):
			until("fixture: %s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 %d" % ports[who]) == "ok", 20.0)

		def join(who, to):
			code = ask(socks[to], "add invite delegable").split()
			if code[:1] != ["ok"] or not ask(socks[who], "add join " + code[1]).startswith("ok"):
				raise failed("fixture: %s did not ask %s: %r" % (who, to, code[:1]))

		def answers(who, of):
			return ask(socks[who], "rrpc ask at %s auth none" % key(of)) == ANSWERED

		try:
			for who in ports:
				os.mkdir(os.path.join(scratch, who))
			for who in "ac":
				command(run, ["--fuzznet-dir=" + os.path.join(scratch, who), "--new-root"], None)
			for who in ports:
				start(who)
				reached_at(who)
			root = key("a", 2)
			join("p", "a")
			until("fixture: P never joined A", lambda: key("p", 2) == root, 60.0)
			reached_at("p")
			join("p", "c")
			time.sleep(6)
			if key("p", 2) != root:
				raise failed("fixture: P left its estate for C's")
			join("c", "a")
			until("fixture: C never joined A", lambda: key("c", 2) == root, 60.0)
			reached_at("c")
			until("a: P never reached C, paired before C joined", lambda: answers("p", "c"), 90.0)
			until("a: C never reached P", lambda: answers("c", "p"), 90.0)
			print("livecheck: a: two paired before one changed estate reach each other in the one they share")

			c = key("c")
			up.pop("c").stop()
			time.sleep(70)
			got = ask(socks["p"], "rrpc ask at %s auth none" % c)
			if "did not answer" not in got:
				raise failed("b: with C away, P was told %r" % got)
			# ONCE NOW, AND AGAIN AFTER HALF AS LONG AS IT HAS BEEN SILENT, sec 2260.
			end = time.monotonic() + 40.0
			while time.monotonic() < end:
				ask(socks["p"], "rrpc ask at %s auth none" % c)
				time.sleep(2.0)
			looks = up["p"].log().count("a round before its time, for a host asked of and gone")
			if not 1 <= looks <= 2:
				raise failed("b: asked of C for 40 s, P looked for it %d time(s)" % looks)
			start("c")
			until("b: C is back, and 25 s later P still says it is gone", lambda: answers("p", "c"), 25.0)
			print("livecheck: b: a host back after a minute away is reached as soon as it is asked of")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in up.values():
				d.stop()
	print("livecheck: a host that was not reached is reached again")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
