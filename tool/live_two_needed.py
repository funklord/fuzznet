#!/usr/bin/env python3
"""Where two devices are needed, each act says so and each holds: `make livecheck`, sec 2034.

Three daemons on loopback, rounds cut short (the faults build), each a machine of
its own: A the estate's first device, B and C two more. Two of those in charge
are needed to change who is (trusted k 2).

    a  A and B in charge, trusted k 2
    b  `add root C` at A: answered `ok C waiting 1`, C not in charge; and
       `estate-root-add` says it waits and exits 1. At B too: C in charge on
       all three (it was answered `ok C`, and the window said "is a root")
    c  `estate-halt` at A: says it waits for 1 more and exits 1, nothing halted;
       at B: halted on all three (A and B each wrote a halt of their own, and
       none was ever signed by two: "halted", exit 0, and nothing halted)
    d  the halt taken back at A, which waits for B; at B: lifted, and the alarm
       fzn.trust gone on all three within a pass (it stood on after the lift)
    e  halt pressed at A and B at the same moment: halted on all three, the two
       halts made one (it held once in five)
    f  lifted at both again; `revoke peer C` at A answers that C waits for 1
       more (it said "still in charge: ; take it out", a string copied onto
       itself), and estate-root-remove says so and exits 1 (it said done)
    g  C taken out at B too: out on A and B, and C is told -- it takes the record
       that took it out, has A and B in charge, its alarm says so, and its
       host-list says it is out (it listed the others valid, itself in charge)

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, command, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("a", "b", "c")


def main(argv):
	if len(argv) != 3:
		print("usage: live_two_needed.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(53800, 3, 60, 3)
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
					raise failed("%s; in charge: %r; halt: %r" % (what, {k: charge(k) for k in started},
					                                               {k: said(k, "get halt")[:12] for k in started}))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet] + list(args) + ["--node-socket", socks[who]], capture_output=True, text=True,
			                   timeout=60)
			return r.returncode, (r.stdout + r.stderr).strip()

		def halted(who):
			return said(who, "get halt").startswith("ok halted")

		def alarms(who, subject):
			"""`who`'s own alarms standing whose subject begins `subject`."""
			rows = said(who, "list alarm 0").split()[4:]
			return [r for r in rows if r.startswith(key[who][:16] + ",") and (",%s" % subject) in r]

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "two-needed-" + who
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
			for who in WHO:
				until("a: %s never had A and B in charge" % who, lambda: charge(who) == "ab")
			does("a", "set trusted-k 2")
			for who in WHO:
				until("a: %s never had trusted k 2" % who, lambda: said(who, "get trusted-k").split()[1] == "2")
			print("livecheck: a: A and B in charge, trusted k 2")

			got = said("a", "add root " + key["c"])
			if got != "ok %s waiting 1" % key["c"]:
				raise failed("b: `add root C` at A, which k 2 leaves out, answered %r" % got)
			rc, out = cli("a", "estate-root-add", "--key", key["c"])
			if rc == 0 or "1 more" not in out:
				raise failed("b: estate-root-add of C at A, which k 2 leaves out, said %d %r" % (rc, out))
			time.sleep(2.0)
			if charge("a") != "ab":
				raise failed("b: C, put in by A alone at k 2, is in charge at A: %r" % charge("a"))
			# AT ONCE where B has heard A's; where not yet, B's record is the same as A's, the set's
			# change written alike, and the two signatures meet in it when they do.
			got = said("b", "add root " + key["c"])
			if got not in ("ok " + key["c"], "ok %s waiting 1" % key["c"]):
				raise failed("b: `add root C` at B, the second, answered %r" % got)
			for who in WHO:
				until("b: %s never had C in charge" % who, lambda: charge(who) == "abc")
			print("livecheck: b: add root at k 2 says it waits, and holds at the second")

			rc, out = cli("a", "estate-halt")
			if rc == 0 or "1 more" not in out:
				raise failed("c: estate-halt at A, which k 2 leaves unheld, said %d %r" % (rc, out))
			time.sleep(3.0)
			for who in WHO:
				if halted(who):
					raise failed("c: halted at %s by A alone at k 2" % who)
			# HALTED NOW where B has heard A's halt; where not yet, B's own is made one with A's
			# when it does (a round on), and the answer says it waits.
			rc, out = cli("b", "estate-halt")
			if not (rc == 0 and out.startswith("halted")) and not (rc == 1 and "1 more" in out):
				raise failed("c: estate-halt at B, the second, said %d %r" % (rc, out))
			for who in WHO:
				until("c: %s never halted, pressed at A and B" % who, lambda: halted(who), 60.0)
			print("livecheck: c: a halt at k 2 waits for the second, and holds on all three")

			rc, out = cli("a", "estate-halt-end")
			if rc == 0 or "1 more" not in out:
				raise failed("d: estate-halt-end at A, pressed by A and B, said %d %r" % (rc, out))
			if not halted("a"):
				raise failed("d: the halt is lifted at A by A alone")
			# AS IT HEARS of A's: one taken back before is signed beside it, in a round or two.
			time.sleep(3.0)
			rc, out = cli("b", "estate-halt-end")
			if rc != 0 and "1 more" not in out:
				raise failed("d: estate-halt-end at B, the second, said %d %r" % (rc, out))
			for who in WHO:
				until("d: %s halted still, lifted by both" % who, lambda: not halted(who), 30.0)
			for who in WHO:
				until("d: the alarm fzn.trust stands at %s after the lift: %r" % (who, alarms(who, "fzn.trust,")),
				      lambda: not alarms(who, "fzn.trust,"), 30.0)
			print("livecheck: d: lifted at both, and the alarm cleared")

			outs = {}

			def press(who):
				outs[who] = cli(who, "estate-halt")
			ts = [threading.Thread(target=press, args=(w,)) for w in "ab"]
			for t in ts:
				t.start()
			for t in ts:
				t.join()
			for who in WHO:
				until("e: %s never halted, pressed at A and B at once (%r)" % (who, outs), lambda: halted(who), 60.0)
			print("livecheck: e: pressed at once on both: halted on all three")
			for who in "ab":
				cli(who, "estate-halt-end")
			for who in WHO:
				until("e: %s halted still, lifted by both" % who, lambda: not halted(who), 60.0)

			got = said("a", "revoke peer " + key["c"])
			if not got.startswith("error") or "1 more" not in got:
				raise failed("f: `revoke peer C` at A, which k 2 leaves in charge, answered %r" % got)
			rc, out = cli("a", "estate-root-remove", "--key", key["c"])
			if rc == 0 or "1 more" not in out:
				raise failed("f: estate-root-remove of C at A, which k 2 leaves in charge, said %d %r" % (rc, out))
			print("livecheck: f: revoke peer and estate-root-remove at k 2 say what they wait for")

			# AS IT HEARS of A's: a taking out asked before is signed beside it, now or when B asks
			# its own again -- the answer says which.
			time.sleep(3.0)
			got = said("b", "revoke peer " + key["c"])
			if not got.startswith("ok") and "1 more" not in got:
				raise failed("g: `revoke peer C` at B, the second, answered %r" % got)
			for who in "ab":
				until("g: C, revoked by two, is in charge at %s still" % who, lambda: charge(who) == "ab", 30.0)
			until("g: C was never told it is out: it has %r in charge" % charge("c"), lambda: charge("c") == "ab", 90.0)
			until("g: C has no alarm that it is out", lambda: alarms("c", "fzn.trust.self,"), 60.0)
			rc, out = cli("c", "host-list")
			if "this device is out" not in out:
				raise failed("g: host-list at C, taken out, said %r" % out)
			print("livecheck: g: C taken out by two, and told: %s" % alarms("c", "fzn.trust.self,")[0][:140])
			print("livecheck: where two devices are needed: passed")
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
