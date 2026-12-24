#!/usr/bin/env python3
"""A device stolen, and the owner going to the others: `make livecheck`, sec
1831. The thief holds the estate's first root and moves first.

Four daemons on loopback, rounds cut short (the faults build):
R the estate's first device, S a second program on R's machine let in by it,
A and B two other machines joined by R's cards and made roots by it.

    a  A, B and S stand as roots, and what B sets A reads
    b  the theft: R removes A and B as roots, votes A out and writes a setting,
       which B reads. A stands as no root and may change nothing: no signed record
       of A's could bring it back (sec 1829's second result)
    c  on A, by hand, R's machine is marked lost since just before: R and S
       fall together there, what R did after is undone, and A is a root again.
       The same on B. What A sets now B reads, and B's A
    d  R, still running, sets and asks on: neither A nor B takes it, and R
       reads nothing set since
    e  A started again stands as it did
    f  found, by the command line: the marks taken back, A stands as the records
       say -- no root; and marked with nothing kept, no root is left at all

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, every
daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_lost.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(45500, 4, 400, 4)
	port = {k: str(base + i) for i, k in enumerate("rsab")}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started, runs = {}, [0]
		os.environ["FZN_TUNE_PULL_EVERY"] = "4"

		def up(who):
			runs[0] += 1
			os.environ["FZN_MACHINE_ID"] = "lost-" + {"s": "r"}.get(who, who)
			started[who] = daemon(run, "%s%d" % (who, runs[0]), dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def said(who, line):
			return ask(socks[who], line).strip()

		def cli(who, *args):
			r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]),
			                   capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
				except OSError:
					got = None
				if got:
					return got
				if time.monotonic() > end:
					raise failed("%s; roots %r; lost %r" % (what, {k: said(k, "list root")[:400] for k in started},
					                                        {k: said(k, "list lost")[:400] for k in started}))
				time.sleep(0.3)

		def roots(who):
			return {w.split(",")[0] for w in said(who, "list root").split()[3:]}

		def acts(who):
			return ",acting" in said(who, "list root")

		def reads(who, name, value):
			return lambda: said(who, "get setting estate " + name) == "ok root " + value

		try:
			for who in "rsab":
				os.mkdir(dirs[who])
				up(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			key = {k: said(k, "get identity").split()[1] for k in "rsab"}
			code = said("r", "add invite here").split()
			if code[:1] != ["ok"] or not said("s", "add join " + code[1]).startswith("ok"):
				raise failed("a: S did not join R's machine: %r" % code)
			for who in "ab":
				card = said("r", "add peer %s delegable" % said(who, "get prekey").split()[1]).split()
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card[-1] + "\n")
				if card[0] != "ok" or not said(who, "add join " + path).startswith("ok"):
					raise failed("a: %s did not join by R's card: %r" % (who, card[:1]))
				until("a: %s never came back as R's" % who, lambda: said(who, "status").startswith("ok "), 30.0)
				expect(socks["r"], "r", "add root " + key[who], "ok " + key[who])
			until("a: A or B does not see four roots and itself one",
			      lambda: all(roots(k) == set(key.values()) and acts(k) for k in "ab"))
			until("a: A and B hold no address of each other",
			      lambda: key["b"] in said("a", "list sibling") and key["a"] in said("b", "list sibling"))
			expect(socks["b"], "b", "set setting estate x/ours 1", "ok")
			until("a: what B set never reached A", reads("a", "x/ours", "1"))
			print("livecheck: a: four roots on three machines, and B's setting reads at A")

			# THE THIEF FIRST. `since` is whole seconds, so a moment on each side.
			time.sleep(2.1)
			since = int(time.time())
			time.sleep(1.1)
			for who in "ab":
				expect(socks["r"], "r", "remove root " + key[who], "ok " + key[who])
			until("b: A does not see itself removed", lambda: not acts("a") and key["a"] not in roots("a"))
			until("b: B does not see itself removed", lambda: not acts("b") and key["b"] not in roots("b"))
			# VOTED OUT ONCE IT KNOWS: R tells a device it voted out nothing more.
			if not said("r", "revoke peer " + key["a"]).startswith("ok"):
				raise failed("b: R did not vote A out")
			expect(socks["r"], "r", "set setting estate x/thief 1", "ok")
			until("b: the thief's setting never reached B", reads("b", "x/thief", "1"))
			if said("a", "set setting estate x/ours 2").startswith("ok"):
				raise failed("b: A, removed, still set an estate's setting")
			print("livecheck: b: R removed A and B and wrote on: neither may change the estate")

			for who in "ab":
				got = said(who, "add lost machine %s since=%d" % (key["r"], since))
				if got.split()[:4] != ["ok", "2", "0", "0"] or got.split()[5:] != ["acting"]:
					raise failed("c: %s's mark answered %r; roots %r" % (who, got, said(who, "list root")[:300]))
				if roots(who) != {key["a"], key["b"]}:
					raise failed("c: %s's roots after the mark are %r" % (who, roots(who)))
				if reads(who, "x/thief", "1")():
					raise failed("c: what the thief set still reads on %s" % who)
			expect(socks["a"], "a", "set setting estate x/ours 3", "ok")
			until("c: what A set never reached B", reads("b", "x/ours", "3"))
			expect(socks["b"], "b", "set setting estate x/again 1", "ok")
			until("c: what B set never reached A", reads("a", "x/again", "1"))
			print("livecheck: c: marked lost on A and on B, R and S fell there, and A and B run the estate")

			expect(socks["r"], "r", "set setting estate x/thief 2", "ok")
			time.sleep(25.0)
			for who in "ab":
				for value in "12":
					if reads(who, "x/thief", value)():
						raise failed("d: %s took %s of the thief's" % (who, value))
			for name in ("x/ours", "x/again"):
				if said("r", "get setting estate " + name) not in ("ok absent", "ok root 1"):
					raise failed("d: R was told %s: %r" % (name, said("r", "get setting estate " + name)))
			# NEITHER ASKS IT, NOR PUSHES: what R refuses of them is R's doing.
			for who in "ab":
				if "is asked no more: it was voted out" not in started[who].log():
					raise failed("d: %s goes on pushing what it writes to R" % who)
			print("livecheck: d: R, running on, is heard by neither and told nothing")

			started["a"].stop()
			up("a")
			if roots("a") != {key["a"], key["b"]} or not acts("a") or said("a", "list lost").split()[2] != "2":
				raise failed("e: started again A's roots are %r, its marks %r" % (roots("a"), said("a", "list lost")))
			until("e: A lost what it set", reads("a", "x/ours", "3"))
			print("livecheck: e: A started again stands as it did")

			# BY THE COMMAND LINE: listed, found, and marked again as a person
			# with no idea since when would, then found for good.
			rc, got = cli("a", "host-lost-list")
			if rc or key["r"] not in got or key["s"] not in got:
				raise failed("f: host-lost-list gave %d: %r" % (rc, got))
			rc, got = cli("a", "host-found", "--host", key["r"])
			if rc or "2 key(s) no longer marked" not in got or acts("a"):
				raise failed("f: host-found gave %d: %r" % (rc, got))
			rc, got = cli("a", "host-lost", "--host", key["r"], "--value", "none")
			if rc or "marked lost on this device: 2 key(s)" not in got or "no device in charge stands" not in got:
				raise failed("f: host-lost --value none gave %d: %r" % (rc, got))
			got = said("a", "remove lost machine " + key["r"])
			if got.split()[:2] != ["ok", "2"] or said("a", "list lost").split()[2] != "0":
				raise failed("f: found answered %r; marks %r" % (got, said("a", "list lost")))
			if acts("a") or key["r"] not in roots("a"):
				raise failed("f: found, A's roots are %r" % said("a", "list root"))
			print("livecheck: f: found, A stands as the records say")
		finally:
			for d in started.values():
				d.stop()
	for d in started.values():
		if d.proc.poll() is None:
			raise failed("a daemon outlived the run")
	print("livecheck: lost and stolen: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
