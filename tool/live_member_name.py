#!/usr/bin/env python3
"""What the people in a group call themselves, read by those who know them not: sec 2267.

Over loopback, each daemon a machine of its own: alice, whose contacts bob, carol and
dan are in her group and are no contacts of each other's; and carol's tablet, which
joined by her phone's code.

    a  bob calls himself something: within 60 s it is read at carol's phone and tablet,
       at dan's and at alice's, and at his own as his
    b  carol says hers on the tablet: her phone has it as hers, and bob reads it; and a
       contact request of bob's that gives no name carries his
    c  dan off, bob changes his and is off himself: dan, back, has the new one of the
       others within 90 s, though he never met bob since
    d  bob back takes his name away: nobody has one for him, and carol's stays
    e  dan taken out of the group: carol, who looks each ten seconds here and hourly
       otherwise, lets go of what he called himself

Needs the daemon built with faults (`FZN_TUNE_NAMES_EVERY_S`, carol's alone). Against a
daemon that asks nobody for names, a never ends; against one that passes on no other's,
c never does.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 780.0
WHO = ("alice", "bob", "carol", "tablet", "dan")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")

def binary(sock, msg):
	"""One request in binary: the answers before the STATUS, its code and its words."""
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(min(15.0, live_trim.left()))
	try:
		c.connect(sock)
		c.sendall(len(msg).to_bytes(2, "big") + msg)
		got, rows = b"", []
		while True:
			more = c.recv(65536)
			if not more:
				raise failed("a binary answer was cut short after %d row(s)" % len(rows))
			got += more
			while len(got) >= 2 and len(got) >= 2 + int.from_bytes(got[:2], "big"):
				n = int.from_bytes(got[:2], "big")
				one, got = got[2:2 + n], got[2 + n:]
				if one[0] == 0x13:
					return rows, one[1], one[3:].decode(errors="replace")
				rows.append(one)
	finally:
		c.close()


def names(sock):
	"""What people are called there by their own word, by key, this person's under "own"."""
	rows, code, why = binary(sock, b"\x0b\x9f")
	if code:
		raise failed("the names were refused: %s" % why)
	return {"own" if r[2:34] == bytes(32) else r[2:34].hex(): r[35:35 + r[34]].decode() for r in rows}


def main(argv):
	if len(argv) != 3:
		print("usage: live_member_name.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(59050, 5, 30, 5)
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
			os.environ["FZN_MACHINE_ID"] = "memname-" + who
			os.environ["FZN_TUNE_NAMES_EVERY_S"] = "10" if who == "carol" else "3600"
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		def reads(who, whose, name):
			return names(socks[who]).get(whose if whose == "own" else keys[whose]) == name

		def has_group(who):
			return said(who, "get epoch kin").endswith(" held")

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			for k in ("alice", "bob", "carol", "dan"):
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			up("tablet")
			does("tablet", "add join " + does("carol", "add invite here").split()[1])
			until("the tablet never joined", lambda: said("tablet", "get identity").split()[2:3] == [keys["carol"]], 60.0)
			does("tablet", "set setting host net/address 127.0.0.1 " + port["tablet"])
			for k in ("bob", "carol", "dan"):
				card = does("alice", "get card alice").split(" ", 1)[1]
				does(k, "add contact alice " + card)
				until("alice never kept %s's request" % k,
				      lambda: said("alice", "grant request %s %s" % (keys[k], k)) == "ok", 60.0)
			for k in WHO:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			does("alice", "add group kin")
			for k in ("bob", "carol", "dan"):
				does("alice", "add member kin " + k)
			for k in ("bob", "carol", "tablet", "dan"):
				until("setup: %s has not the group" % k, lambda: has_group(k), 100.0)
			print("livecheck: setup: the group is at all of them")

			if any(names(socks[k]) for k in WHO):
				raise failed("somebody has a name nobody said")
			said_there = cli("bob", "name-set", "--name", "Bob B")
			if "you are called that now" not in said_there:
				raise failed("a: bob could not say his name: %r" % said_there)
			for k in ("carol", "tablet", "dan", "alice"):
				took = until("a: %s does not read bob's name" % k, lambda: reads(k, "bob", "Bob B"), 60.0)
				print("livecheck: a: at %s after %.1f s" % (k, took))
			if names(socks["bob"]) != {"own": "Bob B"} or "Bob B" not in cli("carol", "name-list"):
				raise failed("a: bob has %r, carol's command %r" % (names(socks["bob"]), cli("carol", "name-list")))

			does("bob", "add message @kin out %s hello" % ("5b" * 16))
			until("a: carol's command does not say whose bob's line is: %r" % cli("carol", "group-lines", "--group", "kin"),
			      lambda: "~Bob B: hello" in cli("carol", "group-lines", "--group", "kin"), 60.0)

			cli("tablet", "name-set", "--name", "Carol C")
			until("b: her phone does not have it", lambda: reads("carol", "own", "Carol C"), 60.0)
			took = until("b: bob does not read carol's name", lambda: reads("bob", "carol", "Carol C"), 60.0)
			print("livecheck: b: said on the tablet, on her phone and at bob's after %.1f s more" % took)

			does("bob", "add contact carol " + does("carol", "get card").split(" ", 1)[1])
			until("b: bob's request, sent with no name, does not say his", lambda: "Bob%20B" in said("carol", "list request"), 60.0)

			started["dan"].stop()
			cli("bob", "name-set", "--name", "Robert")
			for k in ("carol", "alice"):
				until("c: %s does not read the new name" % k, lambda: reads(k, "bob", "Robert"), 60.0)
			started["bob"].stop()
			up("dan")
			took = until("c: dan has not bob's new name of the others", lambda: reads("dan", "bob", "Robert"), 90.0)
			print("livecheck: c: at dan, bob off, after %.1f s" % took)

			up("bob")
			if not reads("bob", "own", "Robert"):
				raise failed("d: bob started again is %r" % names(socks["bob"]))
			cli("bob", "name-clear")
			for k in ("carol", "tablet", "dan", "alice"):
				until("d: %s still has a name for bob" % k, lambda: keys["bob"] not in names(socks[k]), 60.0)
				if k not in ("carol", "tablet") and not reads(k, "carol", "Carol C"):
					raise failed("d: carol's name went with bob's at %s" % k)
			print("livecheck: d: taken away everywhere, and carol's stays")

			cli("dan", "name-set", "--name", "Dan D")
			until("e: carol does not read dan's name", lambda: reads("carol", "dan", "Dan D"), 60.0)
			does("alice", "remove member kin dan")
			until("e: carol keeps the name of one who is in no group with her", lambda: keys["dan"] not in names(socks["carol"]), 90.0)
			print("livecheck: e: let go of with the group")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "call themselves" in l or "calls themselves" in l]
				print("livecheck: %s said of names:\n  %s" % (who, "\n  ".join(there[-10:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: what people call themselves: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
