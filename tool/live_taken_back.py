#!/usr/bin/env python3
"""A device taken back, and a host that was not there to hear of it: sec 2331.

    python3 tool/live_taken_back.py FUZZNETD_WITH_FAULTS [FUZZNETD_OF_THE_JOINING_HOST'S_MEMBER]

Over loopback, each daemon a machine of its own. Alice's A1, A3 and A0, Bob's B1 and B2,
the two contacts and in a group that A0 made; A1 is backed up, with a login granted to B2's own key and to
A0's. Then Bob takes B2 back and Alice A0, both stolen and both left running with all
they held, and A1 hears it.

    a  A2 joins: asked from its first answer on, and for a minute, it lets in neither key,
       which A1 refuses too. Until it has heard it says so, for 30 s at most. Asked again
       after a start it refuses both still, and its list of Bob's devices has B1 alone
    b  A2 holds the group, made by a device taken out before A2 was there (sec 2332). B2
       adds A2 by its card, and writes to Alice and into the group, and A2 to Bob and
       into the group. In over two rounds no device of Alice's files the thief's, and B2
       has neither of A2's, which B1 has
    c  Carol, put into the group now, files what Bob writes to it from B1 and nothing of B2's
    d  Another joins through A1, which goes off at once: knowing of nobody yet, it lets
       neither key in while A1 is away, nor once A1 is back
    e  A1 is lost, and its backup of before restored onto another machine: asked from its
       first answer on, for four minutes, that lets in neither key: the stolen A0 is one
       of Alice's devices by that backup, and may answer it before A3 does. What Bob writes
       from B1 meanwhile reaches it

Against a daemon from before, A2 in a lets both in within a fifth of a second, for good, and in b never holds the group.
With a second daemon named, A1 runs that one: an older build, that tells nobody whose a
device taken out was. Of a, only that A2 is done waiting within 30 s is then looked at, and
of A0 that it is refused.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1600.0
WHO = ("a1", "a0", "a2", "b1", "b2", "c", "a3", "again")
# PAST WHAT A JOIN OR A RESTORE STILL DOES, and past two rounds of 60 s.
WATCHED, QUIET = 60.0, 130.0
NOT_HEARD = "has%20not%20heard%20yet"


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_taken_back.py PATH_TO_FUZZNETD_WITH_FAULTS [PATH_TO_AN_OLDER_ONE]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	older = os.path.abspath(argv[2]) if len(argv) == 3 else None
	# ABOVE THE EPHEMERAL RANGE, where no client socket takes one.
	base = free_slot(63700, 8, 60, 8)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		path = os.path.join(scratch, "card")

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=90.0):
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
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def key(who, word=1):
			return said(who, "get identity").split()[word]

		def start(who, root=False):
			os.environ["FZN_MACHINE_ID"] = "taken-" + who
			if not os.path.isdir(dirs[who]):
				os.mkdir(dirs[who])
			if root:
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			new = run.fuzznetd
			run.fuzznetd = older if older and who == "a1" else new
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			run.fuzznetd = new

		def says_where(who):
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 60.0)

		def asked_in(who, to):
			code = does(to, "add invite delegable").split()[1]
			until("%s never asked to join %s" % (who, to), lambda: said(who, "add join " + code).startswith("ok"), 20.0)

		def joins(who, to):
			root = key(to, 2)
			asked_in(who, to)
			until("%s never joined %s" % (who, to), lambda: key(who, 2) == root)
			says_where(who)

		def card_to(who, name, at):
			with open(path, "w") as f:
				f.write(does(at, "get card alice").split(" ", 1)[1])
			return said(who, "add contact %s %s" % (name, path))

		def login(who, which):
			return said(who, "ask login network key " + which)

		def group_of(who):
			"""The group's name at `who`, once it holds it and its epoch's secret."""
			words = said(who, "list group").split()
			if len(words) < 4 or words[0] != "ok":
				return None
			name = words[3].split(",")[0]
			got = said(who, "get epoch " + name).split()
			return name if len(got) == 3 and got[2] == "held" else None

		def has(who, to, text):
			return ("," + text) in said(who, "list message " + to)

		n_lines = [0]

		def writes(who, to, text):
			n_lines[0] += 1
			does(who, "add message %s out %s %s" % (to, ("%02x" % n_lines[0]) * 16, text))

		def watched(phase, who, root, most=30.0, seconds=WATCHED):
			"""Neither key let in at `who`, from its first answer on; and how long it waited to have
			heard, once one of the estate at `root`."""
			begun = time.monotonic()
			heard = first = None
			while time.monotonic() < begun + seconds:
				for name, which in (("B2", b2), ("A0", a0)):
					try:
						got = login(who, which)
					except OSError:
						continue
					if older and name == "B2":
						continue
					if got.startswith("ok admit"):
						raise failed("%s: %s let in %s, stolen and taken back, after %.2f s: %r"
						             % (phase, who, name, time.monotonic() - begun, got[:120]))
				try:
					# ONE OF BOB'S, who nobody took back: what it waits for it says to any key.
					waits = NOT_HEARD in login(who, b1)
					if key(who, 2) == root:
						first = first or time.monotonic()
						heard = heard or (None if waits else time.monotonic())
				except (OSError, IndexError):
					pass
				time.sleep(0.05)
			if first is None or heard is None or heard - first > most:
				raise failed("%s: %s has not heard after %s s" % (phase, who, "?" if heard is None else "%.1f" % (heard - first)))
			if "heard which devices were taken back" not in started[who].log():
				raise failed("%s: %s never said that it had heard" % (phase, who))
			if not older and "nobody's" not in login(who, b2):
				raise failed("%s: %s does not know B2 for one taken back: %r" % (phase, who, login(who, b2)[:120]))
			return heard - first

		try:
			for who in ("a1", "b1", "c"):
				start(who, root=True)
				says_where(who)
			for who in ("a0", "b2"):
				start(who)
			joins("a0", "a1")
			if not older:
				start("a3")
				joins("a3", "a1")
			joins("b2", "b1")
			a0, b1, b2, c = key("a0"), key("b1"), key("b2"), key("c")
			for who, name in (("b1", "bob"), ("c", "carol")):
				with open(path, "w") as f:
					f.write(does(who, "get card " + name).split(" ", 1)[1])
				does("a1", "add contact %s %s" % (name, path))
				until("%s never had alice's request" % who, lambda: key("a1") in said(who, "list request"), 60.0)
				does(who, "grant request %s alice" % key("a1"))
			# AT A0, so that what comes after stands on acts of a device taken out since.
			until("a0 never had Bob's B1", lambda: b1 in said("a0", "list device bob"), 90.0)
			does("a0", "add group family")
			does("a0", "add member family bob")
			for who in ("a1", "a0", "b1", "b2"):
				until("%s never held the group and its secret" % who, lambda: group_of(who), 240.0)
			until("a1 never had Bob's B2", lambda: b2 in said("a1", "list device bob"), 140.0)
			for who in ("b2", "b1"):
				writes(who, "alice", "before_" + who)
				until("a1 never filed a line of %s's, before it was taken back" % who,
				      lambda: has("a1", "bob", "before_" + who), 120.0)
			for which in (b2, a0):
				does("a1", "grant login network " + which)
			if not older:
				until("a1 never had A3 for one of Alice's", lambda: key("a3") in said("a1", "list sibling"), 60.0)
			backup = os.path.join(scratch, "one.fzb")
			does("a1", "put backup-file %s correct%%20horse" % backup)
			until("a1's backup was never made", lambda: os.path.exists(backup), 60.0)

			does("b1", "revoke peer " + b2)
			does("a1", "revoke peer " + a0)
			until("a1 never heard that Bob took B2 back", lambda: b2 not in said("a1", "list device bob"), 140.0)
			if not older:
				for which in (b2, a0):
					if "nobody's" not in login("a1", which):
						raise failed("a: A1, which was there, answers %r" % login("a1", which)[:120])

			start("a2")
			asked_in("a2", "a1")
			took = watched("a", "a2", key("a1", 2))
			says_where("a2")
			if older:
				print("livecheck: a device taken back, heard through an older build: passed, %.1f s" % took)
				return 0
			started["a2"].stop()
			start("a2")
			until("a2 never answered after a start", lambda: said("a2", "get identity").startswith("ok"), 60.0)
			for which in (b2, a0):
				if "nobody's" not in login("a2", which):
					raise failed("a: started again, A2 answers %r" % login("a2", which)[:120])
			until("a: A2 never had Bob's B1", lambda: b1 in said("a2", "list device bob"), 90.0)
			if b2 in said("a2", "list device bob"):
				raise failed("a: A2 has the stolen B2 for a device of Bob's")
			print("livecheck: a: a host that joined since lets in neither device taken back, and had heard after %.1f s" % took)

			until("b: a2 never held the group and its secret", lambda: group_of("a2"), 240.0)
			card_to("b2", "alice2", "a2")
			family = {who: "@" + group_of(who) for who in ("a1", "a2", "b1", "b2")}
			# BY HER KEY, as the card added gave her another name there.
			alice = key("a1", 2)
			writes("b2", alice, "thief_line")
			writes("b2", family["b2"], "thief_group")
			writes("a2", "bob", "for_bob")
			writes("a2", family["a2"], "for_family")
			until("b: B1 never filed what A2 wrote to Bob and to the group",
			      lambda: has("b1", "alice", "for_bob") and has("b1", family["b1"], "for_family"), 150.0)
			does("a1", "add member family carol")
			until("c: carol never held the group and its secret", lambda: group_of("c"), 240.0)
			family["c"] = "@" + group_of("c")
			writes("b1", family["b1"], "bob_group")
			until("c: carol never filed Bob's line", lambda: has("c", family["c"], "bob_group"), 150.0)
			writes("b2", family["b2"], "thief_again")
			end = time.monotonic() + QUIET
			while time.monotonic() < end:
				for who in ("a1", "a2", "c"):
					for text in ("thief_group", "thief_again"):
						if has(who, family[who], text):
							raise failed("b: %s filed the thief's %s" % (who, text))
				for who in ("a1", "a2"):
					if has(who, "bob", "thief_line"):
						raise failed("b: %s filed the thief's line as Bob's" % who)
					if b2 in said(who, "list device bob") or b2 in said(who, "list request"):
						raise failed("b: %s has the stolen B2 for Bob's, or as somebody asking" % who)
				if has("b2", alice, "for_bob") or has("b2", family["b2"], "for_family") \
				   or has("b2", family["b2"], "bob_group"):
					raise failed("b: the stolen B2 filed a line written after it was taken back")
				time.sleep(2.0)
			print("livecheck: b: what the thief wrote reached nobody, and nothing written since reached it")
			print("livecheck: c: nor to one put into the group since")

			port["a4"], dirs["a4"], socks["a4"] = port["again"], os.path.join(scratch, "a4"), os.path.join(sock_dir, "a4")
			start("a4")
			asked_in("a4", "a1")
			# THE MOMENT IT HAS JOINED, which it notes before the start that a join is.
			noted, end = os.path.join(dirs["a4"], ".unheard"), time.monotonic() + 30.0
			while not os.path.exists(noted):
				if time.monotonic() > end:
					raise failed("d: a4 never joined a1")
				time.sleep(0.002)
			started["a1"].stop()

			def refused_still(seconds, until_heard):
				end, waited = time.monotonic() + seconds, False
				while time.monotonic() < end:
					for name, which in (("B2", b2), ("A0", a0)):
						try:
							got = login("a4", which)
						except OSError:
							continue
						if got.startswith("ok admit"):
							raise failed("d: A4, whose A1 went off as it joined, let in %s: %r" % (name, got[:120]))
						waited = waited or NOT_HEARD in got
						if until_heard and "nobody's" in login("a4", b2) and "nobody's" in login("a4", a0):
							return True
					time.sleep(0.05)
				return waited

			# PAST SEVERAL CONTACT PASSES, each of which could end the wait.
			if not refused_still(25.0, False) or NOT_HEARD not in login("a4", b2):
				raise failed("d: A4 does not say that it has not heard: %r" % login("a4", b2)[:120])
			start("a1")
			if not refused_still(150.0, True) or "nobody's" not in login("a4", b2):
				raise failed("d: with A1 back, A4 has not heard after 150 s: %r" % login("a4", b2)[:120])
			print("livecheck: d: nor does one whose only acquaintance went off as it joined")
			started["a4"].stop()

			started["a1"].stop()
			port["again"] = port["a1"]
			start("again")
			until("e: the other machine never answered", lambda: said("again", "get identity").startswith("ok"), 60.0)
			until("e: A3 never heard of what was taken back",
			      lambda: "nobody's" in login("a3", b2) and "nobody's" in login("a3", a0), 90.0)
			writes("b1", "alice", "to_the_restored")
			does("again", "put restore %s correct%%20horse" % backup)
			took = watched("e", "again", alice, 215.0, 230.0)
			if took < 100.0:
				raise failed("e: put back, it took the first to answer at its word after %.1f s" % took)
			if not has("again", "bob", "to_the_restored"):
				raise failed("e: what Bob wrote never reached the one put back")
			print("livecheck: e: nor does one put back from a backup of before, which had heard after %.1f s" % took)
			print("livecheck: a device taken back, and who was not there to hear it: passed")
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
