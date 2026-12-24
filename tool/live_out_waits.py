#!/usr/bin/env python3
"""A device taken out where k wants more says that it waits: `make livecheck`, sec 2026.

Three daemons on loopback, rounds cut short (the faults build), each a machine of
its own: A the estate's first device, B and C two more in charge. Two of them
are needed to change who is (trusted k 2).

    a  A, B and C in charge, trusted k 2 on every device
    b  at A, C taken out by its machine -- host-gone, and `revoke machine` as
       the estate window asks it: the answer says it is voted out and waits for
       one more device in charge, and C stays in charge on A and B (it was
       answered `ok 1 0`, "taken out", and nobody was told to do more)
    c  B is told: its alarm fzn.trust.out. says C waits on it
    d  at B, C taken out too: out of charge on A and B, the answer `ok 1 0 0 0`
    e  `remove root B` at A, the two left: answered `ok B waiting 1`, B in charge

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
from live_rejoin import daemon, command, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 360.0
WHO = ("a", "b", "c")


def main(argv):
	if len(argv) != 3:
		print("usage: live_out_waits.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(52800, 3, 60, 3)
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

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; in charge: %r" % (what, {k: charge(k) for k in started}))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def out_alarm(who, whom):
			"""`who`'s alarm that `whom` is asked out and waits, as its row."""
			return [l for l in said(who, "list alarm 0").split()[4:] if (",fzn.trust.out.%s," % key[whom][:16]) in l]

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "out-waits-" + who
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
			for who in WHO:
				until("a: %s never had all three in charge" % who, lambda: charge(who) == "abc")
			does("a", "set trusted-k 2")
			for who in WHO:
				until("a: %s never had trusted k 2" % who, lambda: said(who, "get trusted-k").split()[1] == "2")
			print("livecheck: a: three in charge, trusted k 2")

			# THE ESTATE WINDOW'S TAKE OUT, in binary, as host-gone asks it.
			r = subprocess.run([fuzznet, "host-gone", "--host", key["c"], "--node-socket", socks["a"]], capture_output=True,
			                   text=True, timeout=60)
			if r.returncode == 0 or "still in charge" not in r.stdout or "1 more" not in r.stdout \
			   or "taken out for all" in r.stdout:
				raise failed("b: host-gone of C at A, which k 2 leaves in charge, said %d %r" % (r.returncode, r.stdout + r.stderr))
			got = said("a", "revoke machine " + key["c"])
			if got != "ok 0 0 1 1":
				raise failed("b: `revoke machine` of C at A, which k 2 leaves in charge, answered %r, not ok 0 0 1 1" % got)
			time.sleep(3.0)
			for who in "ab":
				if charge(who) != "abc":
					raise failed("b: C, signed out by A alone at k 2, is out of charge at %s: %r" % (who, charge(who)))
			print("livecheck: b: C taken out at A alone: it waits for one more, and stays in charge")

			until("c: B was never told C waits on it", lambda: out_alarm("b", "c"), 90.0)
			print("livecheck: c: B is told: %s" % out_alarm("b", "c")[0][:120])

			got = said("b", "revoke machine " + key["c"])
			if got != "ok 1 0 0 0":
				raise failed("d: `revoke machine` of C at B, the second, answered %r, not ok 1 0 0 0" % got)
			for who in "ab":
				until("d: C, signed out by two, is in charge at %s still" % who, lambda: charge(who) == "ab", 30.0)
			print("livecheck: d: C taken out at B too: out of charge on both")

			got = said("a", "remove root " + key["b"])
			if got != "ok %s waiting 1" % key["b"]:
				raise failed("e: `remove root` of B at A, which k 2 leaves in charge, answered %r" % got)
			if charge("a") != "ab":
				raise failed("e: B, signed out by A alone at k 2, is out of charge at A: %r" % charge("a"))
			print("livecheck: e: remove root at k 2 says it waits")
			print("livecheck: a device taken out where k wants more: passed")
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
