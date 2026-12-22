#!/usr/bin/env python3
"""Told who has a say, sec 1874: what another device changes is told on each, and by whom.

    python3 tool/live_power.py FUZZNETD_WITH_FAULTS FUZZNET

A is somebody's first device, B their second, and C one that B lets in.

    a  what A and B find as they start, each other among it, is no news; C let in by B is
       news to A, by B, and none to B, and C is told of neither
    b  B put in charge by A, and a rule B writes: each told to the one that did not
    c  seen at A, it is not at C; C taken out by A is news to B
    d  A started again has forgotten none of it and tells nothing twice
    e  halting by count set to one a day: past it, A says it would have halted, and halts nothing
       (sec 1932)
    f  what gives power waits, sec 1936: a rule B writes gives nothing at A, where A could
       object, for 30 s, and then what it says

Every wait ends: 300 s for the whole, less for each. Daemons are ended by the script and
die with it.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("a", "b", "c")


def main(argv):
	if len(argv) != 3:
		print("usage: live_power.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(27800, 4, 130, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}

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
				time.sleep(0.25)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def key(who, at):
			return does(who, "get identity").split()[at]

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "power-" + who
			# WHAT IS FOUND IN THE FIRST 15 s is no news; C has the time every device has,
			# which as first built was one second (2026-12-17): this test set it for all.
			os.environ.pop("FZN_TUNE_POWER_SETTLE_S", None)
			if who != "c":
				os.environ["FZN_TUNE_POWER_SETTLE_S"] = "15"
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def joins(who, to):
			code = does(to, "add invite delegable").split()[1]
			until("%s never joined %s" % (who, to), lambda: ask(socks[who], "add join " + code).startswith("ok"), 20.0)
			until("%s never joined %s" % (who, to), lambda: key(who, 2) == key("a", 2))
			until("%s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 60.0)

		def told(who):
			"""Each change as KIND KEY there|gone BY seen|new."""
			rows = [r.split(",") for r in does(who, "list power").split()[5:]]
			return [(r[0], r[1], r[2], r[4], r[5]) for r in rows]

		started = {}
		os.environ["FZN_TUNE_POWER_EVERY_MS"] = "1000"
		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			joins("b", "a")
			a, b = key("a", 1), key("b", 1)
			until("a: A never listed B", lambda: b in does("a", "list sibling"))
			# PAST THE FIRST 15 s of both, whatever the machine is doing.
			time.sleep(20.0)
			if told("a") or told("b"):
				raise failed("a: found on starting, and told: %r, %r" % (told("a"), told("b")))
			joins("c", "b")
			c = key("c", 1)
			until("a: A was never told of C: %r" % told("a"), lambda: ("device", c, "there", b, "new") in told("a"), 90.0)
			until("a: B has no word of C", lambda: ("device", c, "there", b, "seen") in told("b"), 30.0)
			if told("c"):
				raise failed("a: C is told what it found: %r" % told("c"))
			print("livecheck: a: a device let in by another is told, by whom, and what was found is not")

			does("a", "add root " + b)
			until("b: B was never told it is in charge", lambda: ("charge", b, "there", a, "new") in told("b"), 90.0)
			until("b: A has it as news", lambda: ("charge", b, "there", a, "seen") in told("a"), 30.0)
			rule = does("b", "add rule look everything all login:al").split()[1]
			until("b: A was never told of B's rule", lambda: ("rule", rule, "there", b, "new") in told("a"), 90.0)
			r = subprocess.run([fuzznet, "power-list", "--node-socket", socks["a"]], capture_output=True, text=True, timeout=30)
			if r.returncode or "NEW " not in r.stdout or " let in %s by %s" % (c, b) not in r.stdout or "look everything all login:al" not in r.stdout:
				raise failed("b: the command says %d %r %r" % (r.returncode, r.stdout, r.stderr))
			print("livecheck: b: one put in charge and a rule written, each told to the one that did not")

			newest = max(int(x.split(",")[3]) for x in does("a", "list power").split()[5:])
			does("a", "set power seen %d" % newest)
			if does("a", "list power").split()[1] != "0" or does("b", "list power").split()[1] == "0":
				raise failed("c: seen at A, or at B too: %r %r" % (told("a"), told("b")))
			does("a", "revoke peer " + c)
			until("c: B was never told that C is out", lambda: ("device", c, "gone", a, "new") in told("b"), 90.0)
			print("livecheck: c: seen on one device is not on the other; one taken out is told, by whom")

			# MARKED LOST BY THE PERSON HERE, nobody's change: not told, nor when found.
			had = told("b")
			does("b", "add lost " + a)
			time.sleep(5.0)
			lost = told("b")
			does("b", "remove lost " + a)
			time.sleep(5.0)
			if lost != had or told("b") != had:
				raise failed("c2: marked lost here and found, B tells %r, then %r" % (lost, told("b")))
			print("livecheck: c2: one marked lost here, and found, is no news here")

			before = told("a")
			started["a"].stop()
			up("a")
			until("d: A says nothing of it", lambda: told("a") == before, 30.0)
			time.sleep(5.0)
			if told("a") != before:
				raise failed("d: A had %r and has %r" % (before, told("a")))
			print("livecheck: d: started again, none forgotten and none told twice")

			# e: HALTING BY COUNT, sec 1932: set to one a day, the changes of the day are past it,
			# and it says what it would have done, and halts nothing.
			does("a", "set setting estate trust/halt-count 1")
			until("e: A says nothing of the count", lambda: "fzn.trust.count" in ask(socks["a"], "list alarm 0"), 90.0)
			if ask(socks["a"], "get halt").startswith("ok halted"):
				raise failed("e: halting by count halted: %r" % ask(socks["a"], "get halt"))
			print("livecheck: e: past the count the estate set, it says it would have halted, and halts nothing")

			# f: A RULE THAT GIVES WAITS ITS 30 s where another in charge could object (sec 1936).
			does("a", "set rule default none")
			until("f: B never heard the estate's rules start from each machine",
			      lambda: does("b", "get rule default") == "ok none", 60.0)
			if not does("a", "get rule login:fw").startswith("ok nothing"):
				raise failed("f: fw may do something already: %r" % does("a", "get rule login:fw"))
			does("b", "add rule manage everything all login:fw")
			began = time.monotonic()
			until("f: A never heard of B's rule", lambda: any(r[0] == "rule" and r[3] == b and r[4] == "new" for r in told("a")), 60.0)
			heard = time.monotonic() - began
			if not does("a", "get rule login:fw").startswith("ok nothing"):
				raise failed("f: B's rule gives at A %.1f s on: %r" % (heard, does("a", "get rule login:fw")))
			until("f: B's rule never gave at A", lambda: does("a", "get rule login:fw").startswith("ok manage"), 75.0)
			took = time.monotonic() - began
			if took < 25.0:
				raise failed("f: B's rule gave at A %.1f s after it was written" % took)
			print("livecheck: f: a rule that gives waited %.0f s at the device that could object" % took)
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: told who has a say: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
