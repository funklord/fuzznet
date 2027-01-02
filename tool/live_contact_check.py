#!/usr/bin/env python3
"""The number two contacts compare, sec 1873: the same at both ends, and not where
somebody put their own card in place of each.

    python3 tool/live_contact_check.py FUZZNETD_WITH_FAULTS FUZZNET

A and B are two people, A2 is A's other device, A3 a phone of A's that writes none of the
estate's settings, and M stands between.

    a  M's key was given to A as bob's and to B as alice's: the numbers they read to each
       other differ, and the command that compares them says so
    b  each given the other's own: one number at A, at A2 and at B, and saying so at A is
       known at A2, and not at B, whose word is B's
    c  bob removed and added anew is to be checked anew, at both of A's
    d  M, added as eve by a swapped card and taken back, and B added as eve: at A2, which knew
       M as eve, eve is B (sec 1879)
    e  A3 says that eve is checked: known at A and A2, and there again once A3 has been
       restarted; taken back at A, at A3 too; said again at A3, and eve removed at A and
       added anew, checked nowhere (sec 2410)

Every wait ends: 560 s for the whole, less for each. Daemons are ended by the script and
die with it.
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

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("a", "a2", "b", "m", "a3")


def main(argv):
	if len(argv) != 3:
		print("usage: live_contact_check.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(27800, 5, 104, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}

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

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def root(who):
			return does(who, "get identity").split()[2]

		def number(who, name):
			return does(who, "get contact-check " + name).split()[1:]

		def known(who):
			"""Since when bob is checked there, or nothing while he is not there yet."""
			said = ask(socks[who], "get contact-check bob").split()
			return said[2] if said[0] == "ok" else ""

		def cli(who, *words):
			r = subprocess.run([fuzznet, "contact-check", "--node-socket", socks[who]] + list(words),
			                   capture_output=True, text=True, timeout=30)
			return r.returncode, r.stdout + r.stderr

		started = {}
		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "check-" + who
				os.mkdir(dirs[who])
				if who not in ("a2", "a3"):
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			code = does("a", "add invite delegable").split()[1]
			until("A2 never joined A", lambda: ask(socks["a2"], "add join " + code).startswith("ok"), 20.0)
			until("A2 never joined A", lambda: root("a2") == root("a"))
			# A3 BY A CARD and no admin, as one let in by `add invite here` would be one.
			card = does("a", "add peer %s delegable" % does("a3", "get prekey").split()[1]).split()[-1]
			with open(os.path.join(scratch, "card"), "w") as f:
				f.write(card + "\n")
			does("a3", "add join " + os.path.join(scratch, "card"))
			until("A3 never joined A", lambda: root("a3") == root("a"))

			does("a", "add contact bob " + root("m"))
			does("b", "add contact alice " + root("m"))
			mine, theirs = number("a", "bob"), number("b", "alice")
			if len(mine[0]) != 60 or mine[0] == theirs[0] or mine[1] != "0":
				raise failed("a: with M between, A reads %r and B %r" % (mine, theirs))
			rc, said = cli("a", "--name", "bob", "--code", "FZK1:" + theirs[0])
			if rc != 2 or "NOT the same" not in said:
				raise failed("a: compared, they are said to be %d %r" % (rc, said))
			print("livecheck: a: with M's card in place of each, the two ends' numbers differ")

			does("a", "remove contact bob")
			does("b", "remove contact alice")
			does("a", "add contact bob " + root("b"))
			does("b", "add contact alice " + root("a"))
			mine, theirs = number("a", "bob"), number("b", "alice")
			if mine != theirs:
				raise failed("b: A reads %r and B %r" % (mine, theirs))
			rc, said = cli("a", "--name", "bob", "--code", " ".join(theirs[0][i:i + 5] for i in range(0, 60, 5)))
			if rc or "the same" not in said:
				raise failed("b: compared, they are said to be %d %r" % (rc, said))
			rc, said = cli("a", "--name", "bob", "--value", "yes")
			if rc or "\nchecked " not in said:
				raise failed("b: bob could not be said to be checked: %d %r" % (rc, said))
			until("b: A2 never heard that bob was checked", lambda: known("a2") not in ("", "0"))
			if number("a2", "bob") != number("a", "bob") or root("b") not in does("a2", "list contact-check"):
				raise failed("b: A2 has %r and A %r" % (number("a2", "bob"), number("a", "bob")))
			if number("b", "alice")[1] != "0":
				raise failed("b: A's word is B's too")
			print("livecheck: b: each with the other's own, one number; checked is known at A2 and not at B")

			does("a", "remove contact bob")
			does("a", "add contact bob " + root("b"))
			if number("a", "bob")[1] != "0":
				raise failed("c: bob added anew is checked")
			until("c: A2 still has bob as checked", lambda: known("a2") == "0")
			print("livecheck: c: removed and added anew, he is to be checked anew")

			# d: A SWAPPED CARD TAKEN BACK, A2 having had it long enough to know it.
			does("a", "remove contact bob")
			does("a", "add contact eve " + root("m"))
			until("d: A2 never had eve", lambda: root("m") in does("a2", "list contact"))
			does("a", "remove contact eve")
			does("a", "add contact eve " + root("b"))
			until("d: A2 never had the other eve", lambda: "eve,%s" % root("b") in does("a2", "list contact").replace("bob,", "eve,"))
			until("d: A2 does not know which eve is meant: %r" % ask(socks["a2"], "get contact-check eve"),
			      lambda: ask(socks["a2"], "get contact-check eve").strip() == does("a", "get contact-check eve"), 90.0)
			print("livecheck: d: one taken back holds no name against the one there is now")

			# e: BY A DEVICE THAT IS NO ADMIN.
			until("e: A3 never had eve", lambda: ask(socks["a3"], "get contact-check eve").split()[:2] == ["ok", number("a", "eve")[0]], 90.0)
			does("a", "set setting estate archive/replicas 1")
			said = ask(socks["a3"], "set setting estate archive/replicas 2").strip()
			if said.startswith(("ok", "malformed")):
				raise failed("e: fixture: A3 writes the estate's settings: %r" % said)

			def is_checked(who):
				return number(who, "eve")[1] != "0"

			def everywhere(on, what):
				for who in ("a", "a2", "a3"):
					until("e: %s at %s" % (what, who), lambda: is_checked(who) == on)

			rc, said = cli("a3", "--name", "eve", "--value", "yes")
			if rc or "\nchecked " not in said:
				raise failed("e: eve could not be said to be checked at A3: %d %r" % (rc, said))
			everywhere(True, "checked at A3, eve is not")
			started["a3"].stop()
			started["a3"] = daemon(run, "a3", dirs["a3"], socks["a3"], extra=["--udp-port=" + port["a3"]])
			until("e: A3 forgot it, restarted", lambda: is_checked("a3"), 20.0)
			does("a", "set contact-check eve no")
			everywhere(False, "taken back at A, eve is checked")
			does("a3", "set contact-check eve yes")
			everywhere(True, "checked again at A3, eve is not")
			does("a", "remove contact eve")
			does("a", "add contact eve " + root("b"))
			for who in ("a", "a2", "a3"):
				until("e: added anew, eve is checked at %s" % who, lambda: ask(socks[who], "get contact-check eve").split()[2] == "0")
			print("livecheck: e: a phone that is no admin says so for all of them, and eve added anew is checked nowhere")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the number two contacts compare: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
