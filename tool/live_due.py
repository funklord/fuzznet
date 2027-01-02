#!/usr/bin/env python3
"""A tick wanted at a time comes at it, whatever a round waits for, sec 1923.

    python3 tool/live_due.py FUZZNETD_WITH_FAULTS EXT_DAEMON_WITH_FAULTS

R, the estate's root, is a program of its own on the node's loop (node/test/ext_daemon.c), and
goes round every two seconds. B, C and D join it, answer, and are killed.

    a  a tick R's program only measures, 1.5 s ahead, comes late by a round's waits: the control,
       without which the next says nothing
    b  one it asks for with `fzn_daemon_due` comes within LATE_MS
    d  what the program reads of its node meanwhile is answered, sec 1925
    c  asked for again and again, the rounds go on

Every wait ends: 330 s for the whole. Daemons are ended by the script and die with it.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 330.0
WHO = ("r", "b", "c", "d")
# WELL UNDER ONE WAIT, 3 s, and over what a loaded machine takes to run a program.
LATE_MS = 700
TRIES = 8
READS_AT_LEAST = float(os.environ.get("FZN_LIVE_READS", "0.95"))


def main(argv):
	if len(argv) != 3:
		print("usage: live_due.py FUZZNETD_WITH_FAULTS EXT_DAEMON_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []

	class other(run):
		fuzznetd = os.path.abspath(argv[2])

	base = free_slot(47000, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = other.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		fifo = os.path.join(sock_dir, "poke")
		os.mkfifo(fifo)
		os.environ["FZN_TUNE_PULL_EVERY"] = "2"

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def until(what, test, within):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.2)

		def ticks(letter):
			"""How late each of TRIES ticks came, `letter` poked for each."""
			late = []
			for _ in range(TRIES):
				n = int(does("r", "get due").split()[1])
				with open(fifo, "w") as f:
					f.write(letter)
				time.sleep(1.6)
				got = []

				def came():
					got[:] = does("r", "get due").split()
					late.append(int(got[2])) if int(got[1]) > n else None
					return int(got[1]) > n

				until("a tick 1.5 s ahead never came", came, 20.0)
			return late

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "due-" + who
				os.mkdir(dirs[who])
				if who == "r":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(other if who == "r" else run, who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]] + (["--poke=" + fifo] if who == "r" else []))
				if who == "r":
					does(who, "set setting host net/address 127.0.0.1 " + port[who])
				else:
					does(who, "add join " + does("r", "add invite delegable").split()[1])
					until("%s never joined" % who, lambda: does(who, "get identity").split()[2] == does("r", "get identity").split()[2], 40.0)
					does(who, "set setting host net/address 127.0.0.1 " + port[who])
			until("R never went round with all three", lambda: "a round with 3 peer(s)" in started["r"].log(), 40.0)

			def gone():
				# KILLED AFRESH for each: a host long silent is passed over, and holds nobody up.
				for who in ("b", "c", "d"):
					if who in started:
						os.kill(started[who].proc.pid, 9)
						started.pop(who).stop()

			def back(n):
				for who in ("b", "c", "d"):
					os.environ["FZN_MACHINE_ID"] = "due-" + who
					started[who] = daemon(run, "%s-%d" % (who, n), dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				at = len(re.findall("a round with", started["r"].log()))
				until("R never heard them again", lambda: len(re.findall("a round with", started["r"].log())) > at + 2, 40.0)

			gone()
			free = ticks("d")
			# WHETHER A TICK FALLS IN A WAIT is chance: one of eight did, or none (2027-01-02).
			for n in (11, 12):
				if max(free) > LATE_MS:
					break
				back(n)
				gone()
				free += ticks("d")
			print("livecheck: a: with nothing said, ticks came %s ms late" % ", ".join(str(t) for t in free))
			back(1)
			gone()
			for _ in range(120):
				with open(fifo, "w") as f:
					f.write("R")
				time.sleep(0.1)
			asked, answered = (int(x) for x in does("r", "get reads").split()[1:3])
			if asked < 100 or answered < asked * READS_AT_LEAST:
				raise failed("d: of %d reads the program made as rounds waited %d were answered" % (asked, answered))
			print("livecheck: d: of %d reads the program made as rounds waited %d were answered" % (asked, answered))
			back(2)
			gone()
			due = ticks("D")
			print("livecheck: b: asked for, %s ms late" % ", ".join(str(t) for t in due))
			if max(due) > LATE_MS:
				raise failed("b: a tick asked for came %d ms late" % max(due))
			if max(free) <= LATE_MS:
				raise failed("a: nothing held a tick here, so b says nothing")
			# TEN SECONDS IS WHAT ONE ROUND IS HELD, so forty hold four or so and no more.
			rounds = len(re.findall("a round with", started["r"].log()))
			end = time.monotonic() + 40.0
			while time.monotonic() < end:
				with open(fifo, "w") as f:
					f.write("D")
				time.sleep(0.5)
			more = len(re.findall("a round with", started["r"].log())) - rounds
			if more < 1:
				raise failed("c: with a tick asked for every half second %d round(s) were begun in 40 s" % more)
			print("livecheck: c: a tick asked for every half second, and %d rounds were begun in 40 s" % more)
			print("livecheck: a tick wanted at a time: passed")
			return 0
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
