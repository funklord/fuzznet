#!/usr/bin/env python3
"""A device taken out by its person, acting in a group as them, sec 2051.

    python3 tool/live_taken_out_group.py FUZZNETD_WITH_FAULTS FUZZNET

F1 is funk's first host and F2 his phone; B is bob, a contact of funk's and of dave's; D is
dave, who is no contact of funk's. bob's group family holds all three people.

    a  the group carries a line of F2's to B and D
    b  a night: B is off, F2 is stolen, and at F1 funk marks it lost and takes it out; then
       F1 is off too
    c  the thief makes funk leave family from F2, and B starts: with nobody to tell it F2 is
       out, it asks F2 as funk's device still, and may take the leave
    d  F1 starts, and B hears from it that F2 is out and forgets it as funk's device: what
       F2 did past its cut goes from B's log, and funk is a member at B and at F1 for good,
       while a line of F1's reaches B

Every wait ends: 900 s for the whole, less for each. Daemons are ended by the script and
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

live_trim.DEADLINE = time.monotonic() + 900.0
WHO = ("f1", "f2", "b", "d")
# HOW LONG AN ACT THAT MUST NOT BE TAKEN IS WATCHED FOR: past two rounds of 60 s.
QUIET = 150.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_taken_out_group.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(54400, 4, 60, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		names = {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "tog-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def down(who):
			started.pop(who).stop()

		def said(who, line):
			return ask(socks[who], line).strip()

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

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def key(who, word=1):
			return said(who, "get identity").split()[word]

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		def group_name(who):
			"""The group's name at `who`, once it holds it and its epoch's secret."""
			words = said(who, "list group").split()
			if len(words) < 4 or words[0] != "ok":
				return None
			name = words[3].split(",")[0]
			got = said(who, "get epoch " + name).split()
			return name if len(got) == 3 and got[2] == "held" else None

		def members(who):
			"""The members of family at `who`, as words: a contact's name, or a key in hex."""
			words = said(who, "get group " + names[who]).split()
			if len(words) < 2 or words[0] != "ok":
				raise failed("%s: get group answered %r" % (who, words[:6]))
			return [w.lstrip("*") for w in words[2:]]

		def has(who, text):
			return ("," + text) in said(who, "list message @" + names[who])

		def write(who, text, n):
			does(who, "add message @%s out %s %s" % (names[who], ("%02x" % n) * 16, text))

		def befriend(asker, asked, name, as_name):
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does(asked, "get card " + name).split(" ", 1)[1])
			does(asker, "add contact %s %s" % (name, path))
			me = key(asker)
			until("%s never had %s's request" % (asked, asker), lambda: me in said(asked, "list request"), 60.0)
			does(asked, "grant request %s %s" % (me, as_name))

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "tog-" + who
				os.mkdir(dirs[who])
				if who != "f2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("f1", "b", "d"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			root = key("f1", 2)
			code = does("f1", "add invite delegable").split()[1]
			until("f2 never joined f1", lambda: said("f2", "add join " + code).startswith("ok"), 20.0)
			until("f2 never joined f1", lambda: key("f2", 2) == root)
			until("f2 took no address", lambda: said("f2", "set setting host net/address 127.0.0.1 " + port["f2"]) == "ok", 60.0)
			f1, f2 = key("f1"), key("f2")
			befriend("f1", "b", "bob", "funk")
			befriend("b", "d", "dave", "bob")
			until("a: B never kept F1 and F2 as funk's devices",
			      lambda: f1 in said("b", "list device funk") and f2 in said("b", "list device funk"), 120.0)
			does("b", "add group family")
			does("b", "add member family funk")
			does("b", "add member family dave")
			for who in WHO:
				until("a: %s never held the group and its secret" % who, lambda: group_name(who), 240.0)
				names[who] = group_name(who)
			write("f2", "from_f2", 1)
			for who in ("b", "d"):
				until("a: %s never filed F2's line" % who, lambda: has(who, "from_f2"), 150.0)
			for who in ("f1", "b"):
				if "funk" not in members(who) and root not in members(who):
					raise failed("a: funk is no member of family at %s: %r" % (who, members(who)))
			print("livecheck: a: the group carries F2's line to B and D")

			# PAST THE SECONDS MARKED LOST, or what F2 did before it was stolen goes too.
			time.sleep(10.0)
			down("b")
			cli("f1", "host-lost", "--host", f2, "--seconds", "5")
			out = cli("f1", "host-gone", "--host", f2)
			if "taken out for all your devices" not in out:
				raise failed("b: host-gone said %r" % out)
			down("f1")
			print("livecheck: b: B off, F2 taken out at F1, and F1 off")

			does("f2", "remove group " + names["f2"])
			up("b")
			try:
				until("c: B never took the thief's leave", lambda: "funk" not in members("b"), 150.0)
				took = "took"
			except failed:
				took = "did not take"
			print("livecheck: c: the thief left family as funk from F2, and B %s it" % took)

			up("f1")
			until("d: B lists F2 among funk's devices still", lambda: f2 not in said("b", "list device funk"), 240.0)
			until("d: funk is no member of family at B once B heard F2 was out: %r" % members("b"),
			      lambda: "funk" in members("b"), 150.0)
			write("f1", "from_f1_after", 2)
			until("d: B never filed F1's line", lambda: has("b", "from_f1_after"), 150.0)
			end = time.monotonic() + QUIET
			while time.monotonic() < end:
				if "funk" not in members("b"):
					raise failed("d: B took the thief's leave as funk's again: family is %r at B, %r at D"
					             % (members("b"), members("d")))
				if root not in members("f1"):
					raise failed("d: F1 took the thief's leave as funk's: family is %r at F1" % members("f1"))
				time.sleep(2.0)
			print("livecheck: d: what F2 did past its cut went from B's log, and F1 never took it "
			      "(D has %s)" % ("taken it" if root not in members("d") else "not taken it"))
			print("livecheck: a device taken out, acting in a group: passed")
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
