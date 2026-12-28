#!/usr/bin/env python3
"""A device's record numbers used twice, and no line lost by it: `make livecheck`, sec 2184.

    python3 tool/live_numbers.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

A and B are two devices of one user, each with every line of two conversations. A line is
named by the device that wrote it and its record's number, and a restored device writes
numbers again that its lost self had used:

    a  A backed up, then five more lines written, which B has; A lost and restored while B is
       off, and it writes three lines of its own, on the numbers of those five
    b  B comes back: A's history is mended, and each device has every line of both
       conversations, each once and with its own words
    c  each writes more, and again every line is on both
    d  the conversation A wrote those three in cleared on A: gone on both, and what A writes in it after is on both

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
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
ONE = "c1" * 32
TWO = "c2" * 32
BASE = int(time.time() * 1000) - 3600000


def main(argv):
	if len(argv) != 2:
		print("usage: live_numbers.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_CATCH_UP_S"] = "5"
	base = free_slot(41600, 4, 100, 2)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in port}
		dirs = {k: os.path.join(scratch, k) for k in ("a", "b", "again")}
		started = {}
		wrote = {ONE: {}, TWO: {}}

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
				time.sleep(0.3)

		def start(who, where, log):
			os.environ["FZN_MACHINE_ID"] = "numbers-" + where
			started[who] = daemon(run, log, dirs[where], socks[who], extra=["--udp-port=" + port[who]])

		def add(who, contact, first, n):
			for k in range(first, first + n):
				does(who, "add message %s in %032x at %d word%d" % (contact, k, BASE + 1000 * k, k))
				wrote[contact][k] = "word%d" % k

		def listed(who, contact):
			got = []
			while True:
				words = does(who, "list message %s %d" % (contact, len(got))).split()
				shown = words[4:4 + int(words[2])]
				got += [(int(w.split(",")[2], 16), w.split(",")[8]) for w in shown]
				if words[3] != "1" or not shown:
					return got

		def short(who):
			"""What WHO lists otherwise than it was written, of both conversations."""
			wrong = []
			for contact, lines in wrote.items():
				got, want = listed(who, contact), sorted(lines.items(), reverse=True)
				if got != want:
					wrong.append("%s: lacks %s, has besides %s" % (contact[:2], [w for w in want if w not in got],
					             [g for i, g in enumerate(got) if g not in want or g in got[:i]] or "none, or another order"))
			return wrong

		def everywhere(what, within=90.0):
			for who in ("a", "b"):
				until(lambda: "%s: at %s, %s" % (what, who, short(who)), lambda: not short(who), within)

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			start("a", "a", "a1")
			start("b", "b", "b1")
			until("A took no address", lambda: said("a", "set setting host net/address 127.0.0.1 " + port["a"]) == "ok", 30.0)
			mine = said("a", "get identity").split()[1]
			code = does("a", "add invite delegable").split()[1]
			until("B's asking was not taken", lambda: said("b", "add join " + code).startswith("ok"), 30.0)
			until("B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
			until("B took no address", lambda: said("b", "set setting host net/address 127.0.0.1 " + port["b"]) == "ok", 30.0)
			add("a", ONE, 1, 20)
			add("a", TWO, 21, 10)
			everywhere("fixture")
			file = os.path.join(scratch, "a.fzb")
			does("a", "put backup-file %s correct%%20horse" % file)
			add("a", ONE, 31, 5)
			everywhere("fixture, after the backup")
			started["b"].stop()
			started["a"].stop()
			start("a", "again", "a2")
			does("a", "put restore %s correct%%20horse" % file)
			until("a: A was not restored", lambda: mine in said("a", "get identity"), 30.0)
			until("a: A alone never takes a line",
			      lambda: said("a", "add message %s in %032x at %d word41" % (TWO, 41, BASE + 41000)).startswith("ok"), 60.0)
			wrote[TWO][41] = "word41"
			add("a", TWO, 42, 2)
			print("livecheck: a: restored with nobody there, it wrote on numbers its lost self had used")

			start("b", "b", "b2")
			everywhere("b")
			until("b: A's history was not mended", lambda: "put aside written again" in started["a"].log())
			everywhere("b, mended")
			print("livecheck: b: the other back, every line of both histories is on both")

			add("a", ONE, 51, 8)
			add("b", TWO, 61, 3)
			everywhere("c")
			time.sleep(5)
			everywhere("c, later")
			print("livecheck: c: and what each writes after")

			does("a", "remove message %s here all" % TWO)
			wrote[TWO].clear()
			everywhere("d, cleared")
			add("a", TWO, 71, 3)
			everywhere("d")
			print("livecheck: d: and a clear lets go what was there, and nothing written after it")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: numbers used again lose no line, sec 2184")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
