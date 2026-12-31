#!/usr/bin/env python3
"""User, host, machine and estate from what runs today: `make livecheck`, sec 1854.

The trust model (tool/auth_division.py) says whose a host is ought to decide what
it may do. This asks how much of that the daemons do already when the machines
have an estate of their own, HOME, and each person keeps theirs: HOME knows funk
and alex as contacts, each with their own root and devices, and grants each
by that root (sec 430, section 3).

    a  HOME's two machines, funk with two hosts, alex with one: three estates, each
       person a contact of HOME's
    b  funk, granted everything, comes to a machine from either of his hosts with no
       password; alex, granted a look, looks and changes nothing. The machine
       started again, funk goes on with nothing typed (sec 1857)
    c  the second machine: what is granted at the first is nothing there until it
       is said there too, which HOME does from the first
    d  a note of funk's is at funk's hosts and at no machine's and not alex's --
       where in ONE estate, as today, a second person's host reads it
    e  funk revokes a host of his own, and the machines turn it away within 30 s
       (sec 1856), HOME doing nothing; the other goes on
    f  a machine refuses a host of funk's marked lost at it, funk saying nothing,
       and takes it again once found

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

live_trim.DEADLINE = time.monotonic() + 580.0
WHO = ("m1", "m2", "f1", "f2", "a1", "x")


def main(argv):
	if len(argv) != 3:
		print("usage: live_division.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(27000, 6, 130, 6)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, acts = {}, {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "division-" + who
			os.mkdir(dirs[who])
			if who in ("m1", "f1", "a1"):
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def again(who):
			started.pop(who).stop()
			os.environ["FZN_MACHINE_ID"] = "division-" + who
			started[who] = daemon(run, who + "-again", dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return time.monotonic()
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def does(who, line, want="ok"):
			got = ask(socks[who], line).strip()
			if not got.startswith(want):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def act(what, who, line):
			"""Something a person does, counted."""
			acts[what] = acts.get(what, 0) + 1
			return does(who, line)

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def joins(who, to):
			root = key(to, 2)
			code = act("a host added to an estate", to, "add invite delegable").split()[1]
			until("%s never joined %s" % (who, to), lambda: ask(socks[who], "add join " + code).startswith("ok"), 20.0)
			until("%s never joined %s" % (who, to), lambda: key(who, 2) == root)
			until("%s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 60.0)

		def visits(who, code):
			"""By one's own key, again where the door is busy: in, or not let in."""
			end = time.monotonic() + 60.0
			while True:
				r = subprocess.run([fuzznet, "visit", "--node-socket", socks[who], "--code", code],
				                   capture_output=True, text=True, timeout=60)
				if r.returncode != 3 or time.monotonic() > end:
					return r.returncode == 0
				time.sleep(1.0)

		def at(who, host, line):
			return ask(socks[who], "rrpc line at %s %s" % (host, line)).strip()

		try:
			for who in WHO:
				up(who)
			for who in ("m1", "f1", "a1"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			joins("m2", "m1")
			joins("f2", "f1")
			m1, m2, f1, f2, a1 = (key(k) for k in ("m1", "m2", "f1", "f2", "a1"))
			card = does("m1", "get card home").split(" ", 1)[1]
			for who, name, root in (("f1", "funk", f1), ("a1", "alex", a1)):
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card)
				act("a person known to the machines", who, "add contact home " + path)
				until("%s's request never reached HOME" % name, lambda: root in ask(socks["m1"], "list request"))
				act("a person known to the machines", "m1", "grant request %s %s" % (root, name))
			print("livecheck: a: the machines an estate of their own, and each person known to it as a contact")
			# EACH MACHINE SAYS FOR ITSELF, as this measures: not the estate's start of everything allowed
			# to its own (sec 1935).
			does("m1", "set rule default none")
			until("a: M2 never heard each machine says", lambda: ask(socks["m2"], "get rule default") == "ok none", 60.0)

			act("the first machine's door", "m1", "set setting host visit/audience config")
			act("the first machine's door", "m1", "set login config fuzznet:" + f1)
			act("the first machine's door", "m1", "set login config fuzznet:" + a1)
			act("the first machine's door", "m1", "set setting host visit/admin fuzznet:" + f1)
			act("the first machine's door", "m1", "set setting host visit/permit/hostup fuzznet:%s=r" % a1)
			code = does("m1", "get visit-code").split()[1]
			LOOK, CHANGE = "list hostup", "set setting host x/seen 1"
			until("b: M1 never learned that F2 is funk's",
			      lambda: f2 in ask(socks["m1"], "list device funk"))
			for who in ("f1", "f2"):
				if not visits(who, code):
					raise failed("b: funk was not let in from %s" % who)
				if not at(who, m1, LOOK).startswith("ok ok") or not at(who, m1, CHANGE).startswith("ok ok"):
					raise failed("b: funk, at %s, may not: %r, %r" % (who, at(who, m1, LOOK), at(who, m1, CHANGE)))
			if not visits("a1", code):
				raise failed("b: alex was not let in")
			if not at("a1", m1, LOOK).startswith("ok ok") or at("a1", m1, CHANGE).startswith("ok ok"):
				raise failed("b: alex was answered %r and %r" % (at("a1", m1, LOOK), at("a1", m1, CHANGE)))
			print("livecheck: b: funk does everything from either of his hosts, alex looks, no password given")

			# STARTED AGAIN, M1 has forgotten everybody, and funk logs in nowhere: his
			# key is all it took (sec 1857). A line that changes is not asked twice.
			again("m1")
			until("b: M1 never came back", lambda: ask(socks["m1"], "status").startswith("ok "), 20.0)
			if not at("f1", m1, LOOK).startswith("ok ok"):
				raise failed("b: M1 started again, funk was answered %r" % at("f1", m1, LOOK))
			again("m1")
			until("b: M1 never came back", lambda: ask(socks["m1"], "status").startswith("ok "), 20.0)
			got = at("f1", m1, CHANGE)
			if "may have been done" not in got or not at("f1", m1, CHANGE).startswith("ok ok"):
				raise failed("b: a change asked over M1's start was %r, and then %r" % (got, at("f1", m1, CHANGE)))
			does("f1", "remove visit " + m1)
			if at("f1", m1, LOOK).startswith("ok"):
				raise failed("b: funk left M1 and was taken back there by asking")
			if not visits("f1", code):
				raise failed("b: funk could not go back to M1 by a word")
			print("livecheck: b: M1 started again twice, and funk goes on with nothing to type, until he leaves")

			# M2 KNOWS THE LOGINS, the estate's, and has a door and grants of its own.
			until("c: the logins never reached M2", lambda: f1 in ask(socks["m2"], "list login config"))
			does("m2", "get visit-code", "error nobody may visit here")
			until("c: M2 takes no changes from M1", lambda: ask(
			      socks["m1"], "set setting host=%s remote/admin on" % m2) == "ok", 20.0)
			acts["each machine more"] = acts.get("each machine more", 0) + 1
			for line in ("visit/audience config", "visit/admin fuzznet:" + f1, "visit/permit/hostup fuzznet:%s=r" % a1):
				act("each machine more", "m1", "set setting host=%s %s" % (m2, line))
			until("c: M2's door never opened", lambda: ask(socks["m2"], "get visit-code").startswith("ok "))
			code2 = does("m2", "get visit-code").split()[1]
			until("c: M2 never learned that F2 is funk's", lambda: visits("f2", code2), 120.0)
			# THE DOOR OPENS WITH THE FIRST of the three lines M1 wrote, and who may change things is the
			# second: a word asked between them is refused, rightly.
			until("c: funk changes nothing at M2", lambda: at("f2", m2, CHANGE).startswith("ok ok"), 60.0)
			print("livecheck: c: at the second machine the grants were said again, by the first")

			note = does("f1", "add note %s funks-own" % ("0" * 64)).split()[1]
			until("d: funk's note never reached his other host", lambda: "funks-own" in ask(socks["f2"], "list note top"))
			joins("x", "f1")
			until("d: a second person's host in funk's own estate does not read his note",
			      lambda: "funks-own" in ask(socks["x"], "list note top"))
			for who in ("m1", "m2", "a1"):
				if "funks-own" in ask(socks[who], "list note top") or note in ask(socks[who], "list note top"):
					raise failed("d: funk's note is at %s" % who)
			print("livecheck: d: funk's note is at his hosts alone; a second person in ONE estate with him reads it")

			said = time.monotonic()
			act("a host of one's own taken back", "f1", "revoke peer " + f2)
			for who, host, c in (("m1", m1, code), ("m2", m2, code2)):
				heard = until("e: %s goes on letting in a host funk revoked" % who, lambda: not at(
				              "f2", host, LOOK).startswith("ok ok") and not visits("f2", c), 30.0)
				print("livecheck: e: %s turns it away %.0f s after funk revoked it" % (who.upper(), heard - said))
			if not visits("f1", code) or not at("f1", m1, CHANGE).startswith("ok ok"):
				raise failed("e: funk's other host fell with it")
			print("livecheck: e: a host funk took back is turned away at both machines, with nothing done there")
			# THE MACHINES' OWN WORD, where funk cannot give his: F1 marked lost at M1
			# alone, though its key is funk himself and a login names it.
			does("m1", "add lost " + f1)
			until("f: M1 goes on letting in a host marked lost there",
			      lambda: not at("f1", m1, LOOK).startswith("ok ok") and not visits("f1", code), 30.0)
			if not visits("f1", code2):
				raise failed("f: marked at M1, it is refused at M2 too")
			does("m1", "remove lost " + f1)
			if not visits("f1", code):
				raise failed("f: found again, it stays out")
			print("livecheck: f: a machine refuses a host marked lost there, whatever its owner says, until it is found")

			for what, n in acts.items():
				print("livecheck: acts: %s: %d" % (what, n))
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the division, from what runs today: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
