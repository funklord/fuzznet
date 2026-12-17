#!/usr/bin/env python3
"""How hard each machine works, watched from another: `make livecheck`, sec 1867.

    a  machines A, B and C of one estate, B running two programs: nobody looks, and no
       host is told that anybody watches it
    b  A looks: a row for itself with its processors, one for B and one for C, each with
       theirs, B's two programs one row
    c  looked at over and over, B is not asked over and over: what it sends arrives
    d  C gone: its row is there and says since when, and the others go on
    e  A looks no more: B is told, and measures nothing for it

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

live_trim.DEADLINE = time.monotonic() + 300.0
WHO = ("a", "b", "b2", "c")


def main(argv):
	if len(argv) != 3:
		print("usage: live_load.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(28400, 4, 60, 4)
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
					raise failed(what)
				time.sleep(0.25)

		def log(who):
			return started[who].log()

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
					if name in rows:
						raise failed("load-show has two rows for %s:\n%s" % (name, r.stdout))
					rows[name] = line
				else:
					rows[name] += "\n" + line
			return rows

		def busy(row):
			return re.search(r"processors \d+%", row) and re.search(r"memory [\d.]+ of", row) \
			       and re.search(r"\n  .*\d%", row)

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "load-" + who[0]
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			ask(socks["a"], "set setting host net/address 127.0.0.1 " + port["a"])
			root = ask(socks["a"], "get identity").split()[2]
			for who in WHO[1:]:
				got = ask(socks["a"], "add invite delegable")
				if not got.startswith("ok FZ"):
					raise failed("add invite answered %r" % got)
				code = got.split()[1]
				got = ask(socks[who], "add join " + code)
				if not got.startswith("ok"):
					raise failed("add join answered %r" % got)
				until("%s never joined: %r" % (who, ask(socks[who], "get identity")), lambda: root in ask(socks[who], "get identity").split()[2:])
				until("%s took no address" % who, lambda: ask(
				      socks[who], "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			for who in WHO:
				until("%s took no name" % who, lambda: ask(socks[who], "set setting host host/name " + who[0]) == "ok")
			until("the names never reached A", lambda: all(
			      ask(socks["a"], "list sibling").count("," + w) >= n for w, n in (("b", 2), ("c", 1))), 120.0)
			# WHICH MACHINE EACH IS, worked out by each once a minute (sec 1816).
			until("A never knew which machine each host is on", lambda: ask(
			      socks["a"], "list machine").startswith("ok 4 "), 150.0)
			if any("this machine's load" in log(who) for who in WHO):
				raise failed("a: a host was watched with nobody looking")
			print("livecheck: a: four hosts on three machines, and nobody's load measured")

			def all_say():
				rows = looks()
				if set(rows) != {"a", "b", "c"}:
					raise failed("b: the rows are %r" % sorted(rows))
				return "(this one)" in rows["a"] and all(busy(rows[w]) for w in "abc")
			until("b: not every machine said how hard it works: %r" % looks(), all_say)
			print("livecheck: b: each machine a row, its processors and its memory with it")

			began = log("b").count("watches this machine's load") + log("b2").count("watches this machine's load")
			for _ in range(4):
				if not all_say():
					raise failed("c: a machine that had said its load says it no more: %r" % looks())
			if not began:
				raise failed("c: neither program of B's was ever watched")
			if log("b").count("watches this machine's load") and log("b2").count("watches this machine's load"):
				raise failed("c: both programs of one machine were asked")
			print("livecheck: c: looked at again and again, one program of each machine is watched")

			started.pop("c").stop()
			time.sleep(11.0)
			rows = {}
			until("d: C, gone, is not said to be away: %r" % rows, lambda: "s ago)" in looks().get("c", ""))
			if not busy(looks()["b"]):
				raise failed("d: B stopped saying its load with C gone")
			print("livecheck: d: a machine gone is shown with how long since")

			until("e: B was never told that nobody looks",
			      lambda: "no longer watches this machine's load" in log("b") + log("b2"), 45.0)
			print("livecheck: e: nobody looking, B is told and measures nothing")
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: every machine's load, watched from one: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
