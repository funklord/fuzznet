#!/usr/bin/env python3
"""A group joined by a code, by people who are nobody's contact in it: sec 2270.

Over loopback, each daemon a machine of its own: alice, who made the group kin; bob, her
contact and in it; carol and dan, whom none of them knows, and who say nowhere that they
are reached, as a phone at home does not.

    a  bob, in charge of nothing, gets no code; alice does. carol looks at it: whose group it
       is, and nobody is asked. Asked by with a name, she is in, and has the group within
       60 s; alice and bob read the name she gave, and a line each way arrives
    b  alice off, dan asks by the same code; alice back, he is let in within 90 s: the asking
       outlives both
    c  carol, taken out by alice, asks by the code again and is told that she was taken out
    d  dan leaves, and by the same code is in again; leaves, the code is taken back, and he is
       told that it lets nobody in

Against a build whose asker sends once, b never ends; against one that lets in whomever the
code names, c does.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_member_name import names  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0
WHO = ("alice", "bob", "carol", "dan")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_code.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(59250, 4, 30, 5)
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
				time.sleep(0.1)
			return time.monotonic() - began

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "groupcode-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		def has_group(who):
			return said(who, "get epoch kin").endswith(" held")

		def line_arrives(sender, reader, text):
			does(sender, "add message @kin out %s %s" % (os.urandom(16).hex(), text))
			return until("%s's line never reached %s" % (sender, reader),
			             lambda: text in said(reader, "list message @kin"), 60.0)

		try:
			for k in WHO:
				os.mkdir(dirs[k])
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
			for k in ("alice", "bob"):
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			cli("alice", "name-set", "--name", "Alice A")
			does("bob", "add contact alice " + does("alice", "get card alice").split(" ", 1)[1])
			until("alice never kept bob's request",
			      lambda: said("alice", "grant request %s bob" % keys["bob"]) == "ok", 60.0)
			for k in ("alice", "bob"):
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			does("alice", "add group kin")
			does("alice", "add member kin bob")
			until("setup: bob has not the group", lambda: has_group("bob"), 100.0)
			print("livecheck: setup: alice and bob are in the group")

			got = cli("bob", "group-code", "--group", "kin")
			if "in charge of the group" not in got or "FZG1:" in got:
				raise failed("a: bob, in charge of nothing, was told %r" % got)
			made = cli("alice", "group-code", "--group", "kin")
			code = made.split()[0] if made.startswith("FZG1:") else ""
			if not code:
				raise failed("a: alice got no code: %r" % made)
			print("livecheck: a: a code of %d letters" % len(code))
			got = cli("carol", "group-join-check", "--code", code)
			if "kin  by Alice A  not asked" not in got:
				raise failed("a: carol, looking at the code, read %r" % got)
			if "(no group is asked to join)" not in cli("carol", "group-join-list"):
				raise failed("a: looking at a code asked by it")
			if "not a group's code" not in cli("carol", "group-join", "--code", code[:-9], "--propose-name", "Carol C"):
				raise failed("a: half a code was asked by")
			if "what you call yourself" not in cli("carol", "group-join", "--code", code):
				raise failed("a: carol asked with no name")
			got = cli("carol", "group-join", "--code", code, "--propose-name", "Carol C")
			if "asking" not in got:
				raise failed("a: carol's asking answered %r" % got)
			took = until("a: carol has not the group", lambda: has_group("carol"), 60.0)
			print("livecheck: a: carol has the group %.1f s after asking" % took)
			for k in ("alice", "bob"):
				took = until("a: %s does not read carol's name" % k, lambda: names(socks[k]).get(keys["carol"]) == "Carol C", 60.0)
				print("livecheck: a: %s reads her name after %.1f s" % (k, took))
			print("livecheck: a: a line to bob after %.1f s, and back after %.1f s"
			      % (line_arrives("carol", "bob", "hello-from-carol"), line_arrives("bob", "carol", "hello-from-bob")))
			until("a: the asking is not over", lambda: "(no group is asked to join)" in cli("carol", "group-join-list"), 90.0)
			if "1 came in by it" not in cli("alice", "group-code", "--group", "kin"):
				raise failed("a: alice reads %r" % cli("alice", "group-code", "--group", "kin"))

			started["alice"].stop()
			if "asking" not in cli("dan", "group-join", "--code", code, "--propose-name", "Dan D"):
				raise failed("b: dan could not ask")
			time.sleep(6.0)
			if "asking" not in cli("dan", "group-join-list"):
				raise failed("b: dan asks no more, and nobody answered: %r" % cli("dan", "group-join-list"))
			up("alice")
			took = until("b: dan has not the group", lambda: has_group("dan"), 90.0)
			print("livecheck: b: dan has the group %.1f s after alice was back" % took)

			def asks_again(who):
				"""Asked by the code again, once this host knows that it is in the group no more."""
				heard = [""]

				def asks():
					heard[0] = cli(who, "group-join", "--code", code, "--propose-name", who.capitalize())
					return "asking" in heard[0]

				try:
					until("", asks, 90.0)
				except failed:
					raise failed("%s could not ask again: %r" % (who, heard[0]))

			does("alice", "remove member kin " + keys["carol"])
			asks_again("carol")
			until("c: carol is not told why", lambda: "you were taken out" in cli("carol", "group-join-list"), 60.0)
			if "not asked any more" not in cli("carol", "group-join-end", "--group",
			                                   re.search(r"id ([0-9a-f]{64})", cli("carol", "group-join-list")).group(1)) \
			   or "(no group is asked to join)" not in cli("carol", "group-join-list"):
				raise failed("c: the refusal would not be let go of")
			print("livecheck: c: carol, taken out, is told so")

			cli("dan", "group-delete", "--group", "kin")
			asks_again("dan")
			took = until("d: dan, who left, is not let in again", lambda: has_group("dan"), 60.0)
			print("livecheck: d: dan, who left, is in again after %.1f s" % took)
			cli("dan", "group-delete", "--group", "kin")
			if "nobody more" not in cli("alice", "group-code-end", "--group", "kin"):
				raise failed("d: the code would not be taken back")
			asks_again("dan")
			until("d: dan is not told that the code is none now", lambda: "lets nobody in" in cli("dan", "group-join-list"), 60.0)
			print("livecheck: d: a code taken back lets nobody in, and says so")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "by a code" in l or "its code" in l or "group's code" in l]
				print("livecheck: %s said of codes:\n  %s" % (who, "\n  ".join(there[-10:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a group joined by a code: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
