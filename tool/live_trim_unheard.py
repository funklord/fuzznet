#!/usr/bin/env python3
"""A rule that lets lines go waits to hear whether it still stands: `make livecheck`, sec 2340.

    python3 tool/live_trim_unheard.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N and L are one person's two devices, and both have a conversation of sixty days ago.

    a  a rule to let lines go after a day is heard by L, which is then off while the person
       takes it back at N. Started with N off, L has the old rule alone, and lets nothing go
    b  N back, L hears that the rule is gone, and both have every line
    c  said again and standing, the rule is gone by once L has heard from N
    d  N started alone, L not heard for longer than it waits (a week, a second here), goes by
       the rules it has: the other may be gone for good

Against a daemon from before this, L lets go of the whole conversation in a.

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
WHO = ("n", "l")
ONE = "c1" * 32
NOW = int(time.time() * 1000)
OLD = NOW - 65 * 86400000


def line_id(k):
	return "%032x" % k


def main(argv):
	if len(argv) != 2:
		print("usage: live_trim_unheard.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_TRIM_EVERY"] = "86400"
	base = free_slot(44500, 2, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzq.", dir="/tmp") as sock_dir:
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

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def listed(who):
			words = does(who, "list message " + ONE).split()
			return [(w.split(",")[2], w.split(",")[8]) for w in words[4:]]

		def start(who, fake=None):
			os.environ["FZN_MACHINE_ID"] = "unheard-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], fake=fake, extra=["--udp-port=" + port[who]])

		def arrive(who):
			os.mkdir(dirs[who])
			if who == "n":
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				# A LINE'S MONTH is the one it was written down in, so the old ones are written then.
				start(who, fake="@" + time.strftime("%Y-%m-%d", time.gmtime(OLD / 1000)) + " 12:00:00")
				for k in range(1, 6):
					does("n", "add message %s in %s at %d oldword%d" % (ONE, line_id(k), OLD + 1000 * k, k))
				started[who].stop()
			start(who)
			if who != "n":
				code = does("n", "add invite delegable").split()[1]
				until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 30.0)
				until("%s never joined" % who,
				      lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)

		try:
			arrive("n")
			arrive("l")
			# EACH KNOWS THE OTHER: a host with no other has nobody to wait for.
			for who in WHO:
				until("fixture: %s lists no other device" % who, lambda: ",paired," in said(who, "list sibling"))
			old = [(line_id(k), "oldword%d" % k) for k in range(5, 0, -1)]
			for who in WHO:
				until("fixture: %s has not the lines with their words: %s" % (who, listed(who)), lambda: listed(who) == old)
			# TRIMMED ONCE, AT ITS START, and then not for a day: a rule said now is for the next.
			does("n", "set setting estate retention/1 prune messages age 1d")
			until("fixture: L never heard the rule", lambda: "prune" in said("l", "get setting estate retention/1"))
			started["l"].stop()
			does("n", "remove setting estate retention/1")
			if listed("n") != old:
				raise failed("fixture: N trimmed by the rule it had for a moment: %s" % listed("n"))
			started["n"].stop()

			start("l")
			end = time.monotonic() + 15.0
			while time.monotonic() < end:
				if listed("l") != old:
					raise failed("a: started alone, L let lines go by a rule taken back while it was off: %s" % listed("l"))
				time.sleep(0.5)
			if "waits for another device to answer" not in started["l"].log():
				raise failed("a: L does not say that it waits")
			print("livecheck: a: a device that has heard nobody since it started lets nothing go by a rule", flush=True)

			start("n")
			until("b: L never heard that the rule is gone", lambda: "prune" not in said("l", "get setting estate retention/1"))
			time.sleep(5.0)
			for who in WHO:
				if listed(who) != old:
					raise failed("b: %s has lost lines: %s" % (who, listed(who)))
			print("livecheck: b: and once it has heard, none: the rule was taken back", flush=True)

			does("n", "set setting estate retention/1 prune messages age 1d")
			until("c: fixture: L never heard the rule", lambda: "prune" in said("l", "get setting estate retention/1"))
			started["l"].stop()
			start("l")
			until(lambda: "c: heard and with the rule standing, L keeps %s" % listed("l"), lambda: not any(t for _, t in listed("l")), 40.0)
			print("livecheck: c: a rule that stands is gone by as soon as another device has answered", flush=True)

			if listed("n") != old:
				raise failed("d: fixture: N has lost lines: %s" % listed("n"))
			for who in WHO:
				started[who].stop()
			os.environ["FZN_TUNE_TRIM_UNHEARD_S"] = "1"
			start("n")
			until(lambda: "d: with nobody heard for longer than it waits, N keeps %s" % listed("n"),
			      lambda: not any(t for _, t in listed("n")), 40.0)
			print("livecheck: d: where no other has been heard for a week, the rules known here are gone by", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a rule that lets lines go waits to hear whether it still stands")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
