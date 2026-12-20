#!/usr/bin/env python3
"""Two hosts behind NATs introduced by a phone both can reach: `make livecheck`, sec 1902.

    a  A, the estate's first host, and B, C and P that joined by it; all four know of the rest
    b  A is switched off, and B and C start again on ports nobody was told of, as behind a
       NAT, their addresses saying the old ones; P, the phone, is where it was, and both say
       hello to it. B reaches C, and C B, each introduced by P
    c  P switched off as well, B and C go on reaching each other by themselves

On loopback no NAT stands between them: this shows who introduces, and that what is said of
the address is used. Whether a NAT lets it through is the hellos'.

BOUNDED FROM INSIDE: one deadline; each daemon gone with this script.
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

live_trim.DEADLINE = time.monotonic() + 520.0
WHO = "abcp"


def main(argv):
	if len(argv) != 2:
		print("usage: live_introduce_phone.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(49000, 6, 100, 6)
	port = {w: base + i for i, w in enumerate(WHO)}
	moved = {"b": base + 4, "c": base + 5}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {w: os.path.join(scratch, w) for w in WHO}
		socks = {w: os.path.join(sock_dir, w) for w in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def start(who, at):
			os.environ["FZN_MACHINE_ID"] = "phone-" + who
			started[who] = daemon(run, "%s-%d" % (who, at), dirs[who], socks[who], extra=["--udp-port=%d" % at])

		def reaches(who, other):
			return said(who, "rrpc status at " + key[other]).startswith("error no procedure")

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			os.environ["FZN_MACHINE_ID"] = "phone-a"
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			start("a", port["a"])
			said("a", "set setting host net/address 127.0.0.1 %d" % port["a"])
			key = {"a": said("a", "get identity").split()[1]}
			for who in "bcp":
				start(who, port[who])
				said(who, "add join " + said("a", "add invite delegable").split()[1])
				until("a: %s never joined" % who, lambda: said(who, "get identity").split()[2] == key["a"])
				until("a: %s never said where it is" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 %d" % port[who]) == "ok")
				key[who] = said(who, "get identity").split()[1]
			for who in "bcp":
				for other in "bcp".replace(who, ""):
					until("a: %s never reached %s" % (who, other), lambda: reaches(who, other), 150.0)
			print("livecheck: a: four hosts of one estate, each in reach of the rest")

			for who in "abc":
				started.pop(who).stop()
			for who in "bc":
				start(who, moved[who])
			for who, other in (("b", "c"), ("c", "b")):
				until(lambda: "b: %s never reached %s:\n%s" % (who, other, "\n".join(
				      x[-200:] for x in started[who].log().splitlines() if "sibling" in x or "introduc" in x)[-1800:]),
				      lambda: "a sibling introduced at 127.0.0.1 %d, by 127.0.0.1" % moved[other] in started[who].log()
				      or "a sibling found where it said hello, 127.0.0.1 %d" % moved[other] in started[who].log(), 200.0)
				until("b: %s was told where %s is, and cannot ask it" % (who, other), lambda: reaches(who, other), 90.0)
			logs = started["b"].log() + started["c"].log()
			if ", by 127.0.0.1" not in logs:
				raise failed("b: they found each other, and not by the phone")
			print("livecheck: b: with the first host off, the phone introduced the two to each other")

			started.pop("p").stop()
			time.sleep(70.0)
			for who, other in (("b", "c"), ("c", "b")):
				until("c: with the phone off too %s lost %s" % (who, other), lambda: reaches(who, other), 60.0)
			print("livecheck: c: the phone gone, the two go on by themselves")
			print("livecheck: two hosts introduced by a phone: passed")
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
