#!/usr/bin/env python3
"""A host's first call, just started, to one that does not answer: `make livecheck`, sec 1890.

    a  A and B, one estate; B calls A and is answered
    b  A stopped, B started afresh: its first call to A is said not to be answered within
       four seconds, one 3 s wait, and not two (netcfgd's client waits 8 s for a host it
       has just started, and that was a host's start and 6 s)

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

live_trim.DEADLINE = time.monotonic() + 150.0
WHO = ("a", "b")


def main(argv):
	if len(argv) != 2:
		print("usage: live_call_cold.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43000, 2, 100, 2)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.5)

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "cold-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			said("a", "set setting host net/address 127.0.0.1 " + port["a"])
			code = said("a", "add invite delegable").split()[1]
			said("b", "add join " + code)
			until("B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
			until("B took no address", lambda: said("b", "set setting host net/address 127.0.0.1 " + port["b"]) == "ok")
			a = said("a", "get identity").split()[1]
			until("a: B's call never reached A", lambda: said("b", "rrpc status at " + a).startswith("error no procedure"))
			print("livecheck: a: B calls A and is answered")

			started.pop("a").stop()
			started.pop("b").stop()
			started["b"] = daemon(run, "b-again", dirs["b"], socks["b"], extra=["--udp-port=" + port["b"]])
			began = time.monotonic()
			try:
				got = said("b", "rrpc status at " + a)
			except OSError as why:
				got = "no answer: %s" % why
			took = time.monotonic() - began
			if not got.startswith("error") or took > 4.0:
				raise failed("b: B's first call to A, gone, took %.1f s and said %r" % (took, got[:120]))
			print("livecheck: b: a first call to a host gone is said so in %.1f s" % took)
			print("livecheck: a first call is not held twice: passed")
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
