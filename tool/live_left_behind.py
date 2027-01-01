#!/usr/bin/env python3
"""What stays behind once somebody is gone, or this user is: sec 2286.

    python3 tool/live_left_behind.py PATH_TO_FUZZNETD PATH_TO_FUZZNET

Over loopback, each a person's own host; alice and bob are contacts, and so are carol and alice.

    a  alice asks dora by card, who is off, and removes her: dora, there again, is asked nothing
       for 40 s, and alice reads of nobody asked
    b  alice shares a folder and where she is with a group bob made; bob has both, and takes her
       out. What she writes and where she is since do not reach him in 45 s, which took him
       less before
    c  he puts her back: both reach him again, by the share and the grant she made then
    d  she leaves by herself: no grant of where she is stands at hers, nor does once she is back
    e  a code alice made in charge of the group, before she left: once back in charge, it lets
       nobody in
    f  carol, taken out, refused by a code for that, and put back by hand, reads no more that
       she was taken out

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
from live_groups import PREKEY_HOST  # noqa: E402
from live_member_contact import HOSTS_RE  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0
WHO = ("alice", "bob", "carol", "dora")


def main(argv):
	if len(argv) != 3:
		print("usage: live_left_behind.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(58860, 4, 30, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, keys = {}, {}

		def said(who, line):
			try:
				return ask(socks[who], line).strip()
			except OSError:
				return ""

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within):
			began = time.monotonic()
			while not test():
				if time.monotonic() - began > within:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.5)
			return time.monotonic() - began

		def never(what, test, for_s):
			ends = time.monotonic() + for_s
			while time.monotonic() < ends:
				if test():
					raise failed(what)
				time.sleep(1.0)

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "left-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		def card(who):
			return does(who, "get card " + who).split(" ", 1)[1]

		def has(who):
			return said(who, "get epoch kin").endswith(" held")

		def code(who):
			got = cli(who, "group-code", "--group", "kin").split()
			if not got or not got[0].startswith("FZG1:"):
				raise failed("%s could not make a code: %r" % (who, got))
			return got[0]

		try:
			for k in WHO:
				os.mkdir(dirs[k])
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			hers = card("dora")
			started["dora"].stop()
			does("alice", "add contact dora " + hers)
			if keys["dora"] not in does("alice", "list asked"):
				raise failed("a: alice never asked")
			does("alice", "remove contact dora")
			if keys["dora"] in does("alice", "list asked"):
				raise failed("a: alice reads that dora is asked still")
			up("dora")
			asked_until = time.monotonic() + 40.0

			for who, whom in (("bob", "alice"), ("carol", "alice")):
				does(who, "add contact %s %s" % (whom, card(whom)))
				until("%s never asked %s" % (who, whom),
				      lambda: said(whom, "grant request %s %s" % (keys[who], who)) == "ok", 60.0)
			for k in ("alice", "bob", "carol"):
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			never("a: dora is asked by alice, who removed her", lambda: keys["alice"] in said("dora", "list request"),
			      max(1.0, asked_until - time.monotonic()))
			print("livecheck: a: one removed is asked nothing")

			def notes():
				return said("bob", "list shared alice " + folder) + said("bob", "list shared alice top")

			def where():
				said("bob", "fetch stream location alice")
				time.sleep(2.0)
				return said("bob", "list stream location")

			does("bob", "add group kin")
			does("bob", "add member kin alice")
			until("b: alice never had the group", lambda: has("alice"), 120.0)
			folder = does("alice", "add folder top the-folder").split()[1]
			does("alice", "add note %s first-note" % folder)
			does("alice", "add share %s @kin" % folder)
			does("alice", "grant stream location @kin 0")
			does("alice", "add stream location aa01 bb01 cc01")
			took = until("b: bob never had the note", lambda: "first-note" in notes(), 90.0)
			until("b: bob never had where she is", lambda: "aa01" in where(), 60.0)
			does("bob", "remove member kin alice")
			until("b: alice never heard that she is out", lambda: " kin" not in said("alice", "list group"), 90.0)
			does("alice", "add note %s second-note" % folder)
			does("alice", "add stream location aa02 bb02 cc02")
			never("b: bob is given what alice wrote, or where she is, after he took her out",
			      lambda: "second-note" in notes() or "aa02" in where(), 45.0)
			print("livecheck: b: bob had them in %.0f s, and nothing since she is out" % took)

			does("bob", "add member kin alice")
			until("c: alice never had the group again", lambda: " kin" in said("alice", "list group"), 120.0)
			until("c: bob has not the note, she being in again", lambda: "second-note" in notes(), 90.0)
			until("c: nor where she is", lambda: "aa02" in where(), 60.0)
			print("livecheck: c: both again, once she is in again")

			does("bob", "add admin kin alice")
			made = {}
			until("e: alice is not in charge", lambda: made.update(c=cli("alice", "group-code", "--group", "kin")) or "FZG1:" in made["c"], 60.0)
			old = made["c"].split()[0]
			if "granted" not in said("alice", "get stream location @kin") and said("alice", "list stream location granted") in ("", "ok 0"):
				raise failed("d: nothing was granted, so nothing is shown by its going")
			before = said("alice", "list stream location granted")
			does("alice", "remove group kin")
			after = said("alice", "list stream location granted")
			if before == after:
				raise failed("d: alice left, and where she is stays granted: %r" % after)
			until("d: bob never heard that she left", lambda: "alice" not in said("bob", "get group kin member"), 90.0)
			does("bob", "add member kin alice")
			until("d: alice is not back", lambda: " kin" in said("alice", "list group"), 120.0)
			if said("alice", "list stream location granted") != after:
				raise failed("d: back in the group, where she is is granted again")
			print("livecheck: d: what she granted went with her leaving")

			does("bob", "add admin kin alice")
			until("e: alice is not in charge again",
			      lambda: said("alice", "set group kin backfill 0").startswith("ok"), 60.0)
			cli("carol", "group-join", "--code", old, "--propose-name", "Carol")
			never("e: a code from before alice left lets carol in", lambda: has("carol"), 30.0)
			cli("carol", "group-join", "--code", code("alice"), "--propose-name", "Carol")
			until("e: a new code lets nobody in", lambda: has("carol"), 60.0)
			print("livecheck: e: the old code is dead, and a new one lets her in")

			does("alice", "remove member kin " + keys["carol"])
			until("f: carol never heard that she is out", lambda: " kin" not in said("carol", "list group"), 90.0)
			cli("carol", "group-join", "--code", code("alice"), "--propose-name", "Carol")
			until("f: carol is not told why the code lets her in no more",
			      lambda: "taken out" in cli("carol", "group-join-list"), 60.0)
			does("alice", "add member kin carol")
			until("f: carol is not in again", lambda: " kin" in said("carol", "list group"), 90.0)
			took = until("f: in again, carol reads that she was taken out",
			             lambda: "taken out" not in cli("carol", "group-join-list"), 120.0)
			print("livecheck: f: gone %.0f s after she is in again" % took)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "contact/request" in l or "node/groups" in l or "location" in l]
				print("livecheck: %s said:\n  %s" % (who, "\n  ".join(there[-12:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: what stays behind once somebody is gone: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
