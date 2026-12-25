#!/usr/bin/env python3
"""How hard each machine works, in an estate asked in turns and on a machine
visited: `make livecheck`, sec 2053 (sec 1867's *Left*).

    a  A visits V, a machine of no estate of A's person's, by a login: V not
       letting that login see its load, A's view has no row for it
    b  V lets it (`visit/permit/load`): A's view has V's row, its processors and
       its memory, said to be visited
    c  V lets it no more: the row goes
    d  A, B, C and D of one estate, A asking one sibling a round (the fault
       build's FZN_TUNE_SIBLINGS_A_ROUND) and rounding every 30 s: each of B, C
       and D comes to say its load, and between its turns says what it said
       last, with how long ago and that it is asked in turns -- never as one not
       heard from, which is what a machine switched off looks like

On a daemon that kept the last sample and said only its age, a host between
its turns read "(N s ago)" as one gone does, and a visited machine was no row
at all.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0
WHO = ("a", "b", "c", "d", "v")
PASSWORD = "correct%20horse%20battery"
# HOW LONG d LOOKS AT MOST: three turns of 30 s go round, and a host is let go a minute
# after it was last asked.
LOOK_S = 240.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_load_turns.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(62200, 6, 100, len(WHO))
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def until(what, test, within=60.0):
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

		def looks():
			"""What `load-show` prints at A: a machine's name to its lines."""
			r = subprocess.run([fuzznet, "load-show", "--node-socket", socks["a"]],
			                   capture_output=True, text=True, timeout=30)
			if r.returncode:
				raise failed("load-show ended %d: %r" % (r.returncode, r.stderr[:300]))
			rows = {}
			for line in r.stdout.splitlines():
				if not line.startswith(" "):
					name = line.split(" ", 1)[0]
					rows[name] = line
				else:
					rows[name] += "\n" + line
			return rows

		def busy(row):
			return re.search(r"processors \d+%", row) and re.search(r"memory [\d.]+ of", row)

		def a(line, want="ok"):
			got = ask(socks["a"], line).strip()
			if not got.startswith(want):
				raise failed("A answered %r to %r" % (got[:200], line[:60]))
			return got

		def v(line, want="ok"):
			got = ask(socks["v"], line).strip()
			if not got.startswith(want):
				raise failed("V answered %r to %r" % (got[:200], line[:60]))
			return got

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "turns-" + who
				if who == "a":
					os.environ["FZN_TUNE_SIBLINGS_A_ROUND"] = "1"
					os.environ["FZN_TUNE_PULL_EVERY"] = "30"
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				try:
					started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				finally:
					os.environ.pop("FZN_TUNE_SIBLINGS_A_ROUND", None)
					os.environ.pop("FZN_TUNE_PULL_EVERY", None)
			a("set setting host net/address 127.0.0.1 " + port["a"])
			v("set setting host net/address 127.0.0.1 " + port["v"])
			v("set setting host host/name v")

			# a: A IN AT V, V NOT LETTING IT SEE.
			v("set setting host visit/audience config")
			v("set login config login:al")
			v("set login-password login:al " + PASSWORD)
			code = v("get visit-code").split()[1]
			got = a("add visit %s login:al %s" % (code, PASSWORD))
			vkey = got.split()[1]
			until(lambda: "a: A was never let in at V: %r" % a("list visit"), lambda: ",in," in a("list visit"))
			looks()
			time.sleep(6.0)
			if "v" in looks():
				raise failed("a: V, not letting A's person see its load, has a row: %r" % looks()["v"])
			print("livecheck: a: a machine visited that does not let one see its load has no row")

			# b: LET.
			v("set setting host visit/permit/load login:al=r")
			until(lambda: "b: V, letting A's person see its load, never had a row: %r" % looks(),
			      lambda: busy(looks().get("v", "")) and "(visited)" in looks()["v"], 90.0)
			if vkey[:16] in "".join(looks()) or "(this one)" in looks()["v"]:
				raise failed("b: V's row is not V's: %r" % looks())
			print("livecheck: b: a machine visited that lets one see its load is a row, and says it is visited")

			# c: LET NO MORE.
			v("remove setting host visit/permit/load")
			until(lambda: "c: V's row stayed with its load no more to be seen: %r" % looks().get("v"),
			      lambda: "v" not in looks(), 30.0)
			a("remove visit " + vkey)
			print("livecheck: c: let no more, the row goes")

			# d: AN ESTATE IN TURNS.
			root = a("get identity").split()[2]
			for who in ("b", "c", "d"):
				got = a("add invite delegable")
				code = got.split()[1]
				got = ask(socks[who], "add join " + code)
				if not got.startswith("ok"):
					raise failed("add join answered %r" % got)
				until("%s never joined" % who, lambda: root in ask(socks[who], "get identity").split()[2:], 90.0)
				until("%s took no address" % who, lambda: ask(
				      socks[who], "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			for who in ("a", "b", "c", "d"):
				until("%s took no name" % who, lambda: ask(socks[who], "set setting host host/name " + who) == "ok")
			until("the names never reached A", lambda: all(
			      ask(socks["a"], "list sibling").count("," + w) >= 1 for w in "bcd"), 150.0)
			until("A never knew which machine each host is on", lambda: ask(
			      socks["a"], "list machine").startswith("ok 4 "), 150.0)
			heard, between = set(), {}
			end = time.monotonic() + LOOK_S
			while time.monotonic() < end and (heard != set("bcd") or not any(s >= 15 for s in between.values())):
				rows = looks()
				for who in "bcd":
					row = rows.get(who, "")
					if busy(row):
						heard.add(who)
					m = re.search(r"\((\d+) s ago(, asked in turns)?\)", row)
					if m and not m.group(2):
						raise failed("d: %s, on and asked in turns, is shown as one not heard from: %r\nall: %r"
						             % (who, row, rows))
					if m:
						between[who] = max(between.get(who, 0), int(m.group(1)))
				time.sleep(2.0)
			if heard != set("bcd"):
				raise failed("d: not every machine came to say its load: %s did; last %r" % (sorted(heard), looks()))
			if not any(s >= 15 for s in between.values()):
				raise failed("d: no machine was ever seen between its turns: %r" % between)
			print("livecheck: d: in turns, each machine says its load, and between its turns what it said last "
			      "(as long as %d s ago)" % max(between.values()))
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the load of an estate asked in turns, and of a machine visited: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
