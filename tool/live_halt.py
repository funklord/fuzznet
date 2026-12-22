#!/usr/bin/env python3
"""A person's button: everything halted, and lifted by two devices: `make livecheck`, sec 1931.

    a  A, B and C, three machines of one person, each in charge
    b  C is in other hands and A halts everything: every device has nobody in charge, the alarm
       says what to do, and what C does after it counts for nothing
    c  A alone takes C out and nothing moves; B takes C out as well, and A and B are in charge
       on every device, the halt gone
    d  pressed by mistake: B halts and takes it back, and A and B are in charge again

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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

live_trim.DEADLINE = time.monotonic() + 420.0
WHO = ("a", "b", "c")


def main(argv):
	if len(argv) != 3:
		print("usage: live_halt.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(28790, 3, 60, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def charge(who):
			"""Who is in charge, as `who` has it, by their letters."""
			listed = {w.split(",")[0] for w in said(who, "list root").split()[3:]}
			return "".join(sorted(k for k in key if key[k] in listed))

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; in charge: %r; halted: %r; A's log ends %s" % (
					             what, {k: charge(k) for k in started}, {k: said(k, "get halt")[:20] for k in started},
					             [l for l in started["a"].log().splitlines() if "halt" in l or "charge" in l][-4:]))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "halt-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			root = said("a", "get identity").split()[2]
			for who in WHO[1:]:
				code = does("a", "add invite delegable").split()[1]
				until("%s's asking to join was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
				until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			does("a", "add root " + key["b"])
			does("a", "add root " + key["c"])
			until("a: the set was never founded", lambda: "trusted set founded with" in started["a"].log(), 120.0)
			for who in WHO:
				until("a: %s never had all three in charge" % who, lambda: charge(who) == "abc")
			print("livecheck: a: three in charge")

			print(cli("a", "estate-halt").strip())
			for who in WHO:
				until("b: %s never heard of the halt" % who, lambda: said(who, "get halt") == "ok halted " + key["a"])
				until("b: %s has somebody in charge through the halt" % who, lambda: charge(who) == "")
			until("b: no device says what to do",
			      lambda: "fzn.trust" in said("b", "list alarm 0") and "halted" in said("b", "list alarm 0").replace("%20", " "), 60.0)
			said("c", "remove root " + key["a"])
			said("c", "remove root " + key["b"])
			time.sleep(5.0)
			for who in "ab":
				if charge(who) or not said(who, "get halt").startswith("ok halted"):
					raise failed("b: what C did after the halt counted at %s: %r" % (who, charge(who)))
			print("livecheck: b: halted on every device, and nothing C did after it counts")

			does("a", "remove root " + key["c"])
			time.sleep(5.0)
			if charge("a") or charge("b"):
				raise failed("c: one device alone lifted the halt: %r, %r" % (charge("a"), charge("b")))
			until("c: B's taking C out was refused", lambda: said("b", "remove root " + key["c"]).startswith("ok"), 30.0)
			for who in "ab":
				until("c: %s does not have A and B in charge" % who, lambda: charge(who) == "ab")
				until("c: %s is halted still" % who, lambda: said(who, "get halt") == "ok none")
			print("livecheck: c: one device could not lift it, two did, and C is out")

			does("b", "add halt")
			until("d: A never heard of B's halt", lambda: said("a", "get halt") == "ok halted " + key["b"])
			if said("a", "remove halt").startswith("ok"):
				raise failed("d: A took back a halt B pressed")
			print(cli("b", "estate-halt-end").strip())
			for who in "ab":
				until("d: %s is not as it was" % who, lambda: charge(who) == "ab" and said(who, "get halt") == "ok none")
			print("livecheck: d: a halt pressed by mistake is taken back by who pressed it, and nobody else")
			print("livecheck: a person's button: passed")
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
