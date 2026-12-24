#!/usr/bin/env python3
"""A device replaced is taken out with it: `make livecheck`, sec 1980.

Four daemons on loopback, rounds cut short (the faults build), each a machine of
its own: A the estate's first device, B and C two more in charge, D a host joined
and in charge of nothing. Two votes revoke a device (k 2).

    a  A, B and C in charge, k 2, and what B sets A reads
    b  at A, B is replaced by D -- the governance view's Replace, `add succession
       B D`: B is in charge on no device, A and C are, and what B sets nobody
       takes. host-list at A says B is out, not valid
    c  at C the re-key is confirmed: that answers as before, B no root again
    d  host-gone at A of C: host-list says C is out too
    e  D put in charge, then host-revoke at A: D is in charge nowhere, what it sets
       A does not take, and host-list says D is out (fuzzypickles' correction:
       the vote alone answered "revoked" and left it in charge)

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

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("a", "b", "c", "d")


def main(argv):
	if len(argv) != 3:
		print("usage: live_replaced.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(51700, 4, 100, 4)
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
					raise failed("%s; in charge: %r; A's log ends %s" % (
					             what, {k: charge(k) for k in started},
					             [l for l in started["a"].log().splitlines() if "votes" in l or "charge" in l][-6:]))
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

		def host_state(who, whom):
			"""The second word of `whom`'s line in `who`'s host-list."""
			for line in cli(who, "host-list").splitlines():
				if key[whom] in line:
					return line.split()[1]
			raise failed("%s's host-list does not name %s" % (who, whom))

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "replaced-" + who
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
			does("a", "set quorum 2")
			for who in WHO:
				until("a: %s never had k 2" % who, lambda: said(who, "list root").split()[1] == "2")
			does("b", "set setting estate x/before 1")
			until("a: what B sets A does not read", lambda: said("a", "get setting estate x/before").endswith(" 1"))
			if host_state("a", "b") != "valid":
				raise failed("a: host-list at A says B is %r" % host_state("a", "b"))
			print("livecheck: a: three in charge, k 2")

			# THE GOVERNANCE VIEW'S REPLACE, at A alone.
			does("a", "add succession %s %s" % (key["b"], key["d"]))
			for who in "acd":
				until("b: B is in charge at %s still, though replaced" % who, lambda: charge(who) == "ac")
			said("b", "set setting estate x/theirs 1")
			does("a", "set setting estate x/ours 1")
			until("b: A is not heard by D", lambda: said("d", "get setting estate x/ours").endswith(" 1"))
			for who in "acd":
				if "absent" not in said(who, "get setting estate x/theirs"):
					raise failed("b: %s took what B set after it was replaced: %r" % (who, said(who, "get setting estate x/theirs")))
			if host_state("a", "b") == "valid":
				raise failed("b: host-list at A says B, replaced, is valid")
			print("livecheck: b: B replaced by D at A: out of charge everywhere, and not listened to")

			until("c: C never heard of the re-key", lambda: key["b"] in said("c", "list succession"))
			got = does("c", "add succession " + key["b"])
			if "counting" not in got:
				raise failed("c: C's confirmation said %r" % got)
			if charge("c") != "ac":
				raise failed("c: confirmed at C, the roots there are %r" % charge("c"))
			print("livecheck: c: confirmed at C, as before")

			out = cli("a", "host-gone", "--host", key["c"])
			if "taken out for all your devices" not in out:
				raise failed("d: host-gone said %r" % out)
			until("d: host-list at A says C, gone, is valid", lambda: host_state("a", "c") != "valid", 20.0)
			print("livecheck: d: host-gone: host-list says C is %s" % host_state("a", "c"))

			does("a", "add root " + key["d"])
			for who in "ad":
				until("e: %s never had D in charge" % who, lambda: charge(who) == "ad")
			# THE CONTROL: what D sets A takes, and how long that takes.
			began = time.monotonic()
			does("d", "set setting estate x/pre 1")
			until("e: what D sets A does not read", lambda: said("a", "get setting estate x/pre").endswith(" 1"))
			took = time.monotonic() - began
			out = cli("a", "host-revoke", "--host", key["d"])
			if not out.startswith("revoked"):
				raise failed("e: host-revoke said %r" % out)
			until("e: D, revoked, is in charge at A still", lambda: charge("a") == "a", 20.0)
			said("d", "set setting estate x/revoked 1")
			does("a", "set setting estate x/after 1")
			time.sleep(max(5.0, 3.0 * took))
			if "absent" not in said("a", "get setting estate x/revoked"):
				raise failed("e: A took what D set after it was revoked")
			if host_state("a", "d") == "valid":
				raise failed("e: host-list at A says D, revoked, is valid")
			print("livecheck: e: a device in charge revoked: out of charge, and host-list says %s" % host_state("a", "d"))
			print("livecheck: a device replaced: passed")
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
