#!/usr/bin/env python3
"""A line, and the word that takes it back, reaching two devices: `make livecheck`, sec 2340.

    python3 tool/live_unsend_apart.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

S and S2 are one person's two devices, R a contact of theirs, whose lines go to whichever of the
two answers. S2 is given a line while S is off, and S that R takes it back while S2 is; then the
other way round. Once each has heard from the other, the line is let go on both.

Against a daemon from before this, both devices show the line for good.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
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
WHO = ("s", "s2", "r")


def main(argv):
	if len(argv) != 2:
		print("usage: live_unsend_apart.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(44200, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzu.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.2)

		def start(who, every, again=""):
			os.environ["FZN_MACHINE_ID"] = "unsend-" + who
			os.environ["FZN_TUNE_PULL_EVERY"] = str(every)
			started[who] = daemon(run, who + again, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def stop(who):
			started.pop(who).stop()

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "s2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				start(who, 4)
			for who in ("s", "r"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("r", "get card rory").split(" ", 1)[1])
			key = does("r", "get identity").split()[2]
			stop("r")
			code = does("s", "add invite delegable").split()[1]
			until("S2's asking was not taken", lambda: said("s2", "add join " + code).startswith("ok"))
			until("S2 never joined", lambda: said("s2", "get identity").split()[2] == said("s", "get identity").split()[2])
			until("S2 took no address", lambda: said("s2", "set setting host net/address 127.0.0.1 " + port["s2"]) == "ok")
			for who in WHO:
				if who != "r":
					does(who, "set setting host message/unsend on")
			start("r", 4, "-again")
			does("r", "set setting host message/unsend on")
			mine = os.path.join(scratch, "mine")
			with open(mine, "w") as f:
				f.write(does("s", "get card sam").split(" ", 1)[1])
			does("s", "add contact rory " + card)
			does("r", "add contact sam " + mine)
			until("S2 never had the contact", lambda: "rory" in said("s2", "list contact"))

			def shown(who, whom, word):
				return word in said(who, "list message " + whom)

			def taken_back(first, then, text):
				"""R's line comes to FIRST alone, and R's taking it back to THEN alone."""
				stop(then)
				ident = os.urandom(16).hex()
				does("r", "add message sam out %s %s" % (ident, text))
				until("fixture: %s never had R's line" % first.upper(), lambda: shown(first, "rory", text), 90.0)
				time.sleep(2.0)
				stop(first)
				start(then, 4, "-then-" + text)
				does("r", "remove message sam " + ident)

			for first, then, text in (("s2", "s", "regretted"), ("s", "s2", "mistaken")):
				taken_back(first, then, text)
				time.sleep(12.0)
				start(first, 4, "-back-" + text)
				for who in (first, then):
					until(lambda: "%s shows what its writer took back: %r" % (who.upper(), said(who, "list message rory")),
					      lambda: not shown(who, "rory", text), 40.0)
				print("livecheck: a line %s had, and taken back to %s alone, is let go on both" % (first.upper(), then.upper()), flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a line taken back is let go, whichever device had which half first")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
