#!/usr/bin/env python3
"""A host out of its estate by one act of its own: `make livecheck`, sec 2256.

A made the estate; B is a member; C, D and E are in charge beside it.

    a  A alone has nobody to leave: told so, at once
    b  B, not in charge, is told that another has everything, and nothing is done until its
       person says yes; then the others list it no more, its keys and all it held are gone,
       and started again it is another host in an estate of its own
    c  C, in charge, has a file nobody else has: it says so and stays; told to go anyway it is
       out, and out of charge
    d  two are to agree before one in charge is taken out: D asks one of them, and its own word
       is the second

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
WHO = ("a", "b", "c", "d", "e")


def main(argv):
	if len(argv) != 3:
		print("usage: live_leave.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(33000, 5, 100, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "leave-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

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
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def leaves(who, *more):
			r = subprocess.run([fuzznet, "host-leave", "--node-socket", socks[who], *more],
			                   capture_output=True, text=True, timeout=240)
			return r.returncode, r.stdout + r.stderr

		def lists(who, whom):
			"""Whether `whom` is one of the estate still, as `who` lists its hosts."""
			r = subprocess.run([fuzznet, "host-list", "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			return any(key[whom] in l and l.split()[1] == "valid" for l in r.stdout.splitlines())

		def in_charge(who, whom):
			return key[whom] in said(who, "list root")

		def ended(who):
			until("%s goes on after it left: %r" % (who, started[who].log()[-400:]),
			      lambda: started[who].proc.poll() is not None, 30.0)

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			up("a")
			key["a"] = me("a")
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			began = time.monotonic()
			rc, words = leaves("a")
			if rc != 1 or "no other device" not in words or time.monotonic() - began > 10.0:
				raise failed("a: alone, it answered %d %r after %.0f s" % (rc, words[-300:], time.monotonic() - began))
			print("livecheck: a: a host alone in its estate is told that there is nobody to leave")

			for who in WHO[1:]:
				up(who)
				code = does("a", "add invite delegable").split()[1]
				until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: me(who, 2) == me("a", 2))
				until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
				key[who] = me(who)
			for who in "cde":
				does("a", "add root " + key[who])
				until("%s never knew it was in charge" % who, lambda: in_charge(who, who))
			does("b", "add note %s written-at-b" % ("0" * 64))
			until("B's note never came to A", lambda: "written-at-b" in said("a", "list note top"))
			until(lambda: "b: B says %r; its log ends %s" % (leaves("b"), [x for x in started["b"].log().splitlines() if "apart" in x][-6:]),
			      lambda: "has everything that is here" in leaves("b")[1], 120.0)
			if said("b", "list note top").count("written-at-b") != 1 or not lists("a", "b"):
				raise failed("b: B left without its person's yes")
			rc, words = leaves("b", "--value", "yes")
			if rc or "is out of your estate" not in words:
				raise failed("b: B's leaving ended %d: %r; %r" % (rc, words[-500:], [x for x in started["b"].log().splitlines() if "apart" in x][-5:]))
			ended("b")
			until("b: A lists B still", lambda: not lists("a", "b"), 30.0)
			until("b: C lists B still", lambda: not lists("c", "b"), 60.0)
			held = [os.path.join(d, n) for d, _, names in os.walk(dirs["b"]) for n in names]
			for path in held:
				with open(path, "rb") as f:
					if b"written-at-b" in f.read():
						raise failed("b: %s has the note still" % path)
			up("b", "b2")
			if me("b") == key["b"] or me("b", 2) == me("a", 2) or "written-at-b" not in said("a", "list note top"):
				raise failed("b: started again B is %r, and A has %r" % (said("b", "get identity"), said("a", "list note top")[:200]))
			print("livecheck: b: a member left by its own word, once its person had said yes, and holds nothing")

			kept = os.path.join(scratch, "only-here")
			with open(kept, "wb") as f:
				f.write(os.urandom(150000))
			does("c", "put file " + kept)
			until("C never said what is only there", lambda: "things here" in leaves("c")[1].replace("thing(s)", "things") or
			      "1 " in leaves("c")[1], 120.0)
			rc, words = leaves("c", "--value", "yes")
			if rc != 1 or "nothing was done" not in words or not in_charge("a", "c") or started["c"].proc.poll() is not None:
				raise failed("c: with a file only there, C answered %d %r" % (rc, words[-400:]))
			rc, words = leaves("c", "--value", "anyway")
			if rc or "is out of your estate" not in words:
				raise failed("c: C's leaving ended %d: %r; %r" % (rc, words[-500:], [x for x in started["c"].log().splitlines() if "apart" in x][-5:]))
			ended("c")
			until("c: A has C in charge or listed still", lambda: not in_charge("a", "c") and not lists("a", "c"), 30.0)
			print("livecheck: c: one in charge said what only it had, and left without it when told to")

			does("a", "set trusted-k 2")
			for who in "de":
				until("%s never knew two are to agree" % who, lambda: said(who, "get trusted-k").split()[1] == "2")
			# WITH E OFF, the word that is wanted beside A's can only be D's own.
			started["e"].stop()
			rc, words = leaves("d", "--value", "yes")
			if rc or "is out of your estate" not in words:
				raise failed("d: D's leaving ended %d: %r; %r" % (rc, words[-500:], [x for x in started["d"].log().splitlines() if "apart" in x][-6:]))
			ended("d")
			up("e")
			for who in "ae":
				until("d: %s has D in charge or listed still" % who, lambda: not in_charge(who, "d") and not lists(who, "d"), 60.0)
			print("livecheck: d: where two are to agree, the one leaving is the second")
		except failed as why:
			print("livecheck: FAILED -- %s" % why, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
