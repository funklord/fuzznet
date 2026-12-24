#!/usr/bin/env python3
"""A person's FIRST host taken back by their others, as the groups they are in see it,
sec 1977: fuzzypickles' scenario, a phone stolen that was the first device its owner had.

    python3 tool/live_first_host_group.py FUZZNETD_WITH_FAULTS FUZZNET

F1 is funk's first host, whose key is funk's own, and F2 the next; B and C are funk's
contacts and do not know each other. funk's group family holds all three.

    a  a line of F1's reaches B and C, as funk's, and one of B's reaches F1
    b  F1 is stolen: F2 is put in charge, and marks it lost and takes it out for all
       funk's devices. B and C refuse it as a contact (sec 1864), and forget it as a
       device of funk's, so no round of theirs pairs or asks it
    c  the thief writes to the group from F1: neither B nor C files the line, as funk's
       or at all, while a line from F2 reaches both, as funk's
    d  B and C write to the group: F2 files both, and F1 neither

Every wait ends: 600 s for the whole, less for each. Daemons are ended by the script and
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

live_trim.DEADLINE = time.monotonic() + 600.0
WHO = ("f1", "f2", "b", "c")
# HOW LONG A LINE NOT TO ARRIVE IS WAITED FOR: past two rounds of 60 s, fuzzypickles' thief
# having its second line through two minutes after the first.
QUIET = 130.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_first_host_group.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(26800, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		names = {}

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

		def has(who, text):
			return ("," + text) in said(who, "list message @" + names[who])

		def write(who, text, n):
			does(who, "add message @%s out %s %s" % (names[who], ("%02x" % n) * 16, text))

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "fhg-" + who
				os.mkdir(dirs[who])
				if who != "f2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for who in ("f1", "b", "c"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			root = key("f1", 2)
			code = does("f1", "add invite delegable").split()[1]
			until("f2 never joined f1", lambda: said("f2", "add join " + code).startswith("ok"), 20.0)
			until("f2 never joined f1", lambda: key("f2", 2) == root)
			until("f2 took no address", lambda: said("f2", "set setting host net/address 127.0.0.1 " + port["f2"]) == "ok", 60.0)
			f1, f2 = key("f1"), key("f2")
			path = os.path.join(scratch, "card")
			for who, name in (("b", "bob"), ("c", "carol")):
				with open(path, "w") as f:
					f.write(does(who, "get card " + name).split(" ", 1)[1])
				does("f1", "add contact %s %s" % (name, path))
				until("%s never had funk's request" % who, lambda: f1 in said(who, "list request"), 60.0)
				does(who, "grant request %s funk" % f1)
			does("f1", "add group family")
			does("f1", "add member family bob")
			does("f1", "add member family carol")
			for who in WHO:
				until("a: %s never held the group and its secret" % who, lambda: group_name(who), 240.0)
				names[who] = group_name(who)
			write("f1", "from_f1", 1)
			write("b", "from_b", 2)
			for who, text in (("b", "from_f1"), ("c", "from_f1"), ("f1", "from_b"), ("f2", "from_b")):
				until("a: %s never filed %s" % (who, text), lambda: has(who, text), 150.0)
			for who in ("b", "c"):
				until("a: %s never kept F1 and F2 as funk's devices" % who,
				      lambda: f1 in said(who, "list device funk") and f2 in said(who, "list device funk"), 120.0)
			print("livecheck: a: the group carries funk's lines from F1 and B's to him")

			does("f1", "add root " + f2)
			until("b: F2 never came to be in charge", lambda: "acting" in said("f2", "list root"), 90.0)
			# PAST THE SECONDS MARKED LOST, or F1's putting F2 in charge goes with them.
			time.sleep(10.0)
			cli("f2", "host-lost", "--host", f1, "--seconds", "5")
			out = cli("f2", "host-gone", "--host", f1)
			if "taken out for all your devices" not in out:
				raise failed("b: host-gone said %r" % out)
			for who in ("b", "c"):
				until("b: %s never refused funk's first host" % who,
				      lambda: "first host was taken back by their others" in started[who].log(), 150.0)
			# NOT ASKED OR PAIRED as a member's host either: forgotten as funk's device.
			for who in ("b", "c"):
				until("b: %s lists F1 among funk's devices still" % who,
				      lambda: f1 not in said(who, "list device funk"), 90.0)
			print("livecheck: b: F1 taken out, and funk's contacts refuse it and forget it as his device")

			write("f1", "thief_line", 3)
			write("f2", "from_f2", 4)
			for who in ("b", "c"):
				until("c: %s never filed F2's line" % who, lambda: has(who, "from_f2"), 150.0)
			write("b", "from_b_after", 5)
			write("c", "from_c_after", 6)
			until("d: F2 never filed B's and C's lines",
			      lambda: has("f2", "from_b_after") and has("f2", "from_c_after"), 150.0)
			end = time.monotonic() + QUIET
			while time.monotonic() < end:
				for who in ("b", "c"):
					if has(who, "thief_line"):
						raise failed("c: %s filed the thief's line from F1 as funk's: %r"
						             % (who, said(who, "list message @" + names[who])[:400]))
				for text in ("from_b_after", "from_c_after"):
					if has("f1", text):
						raise failed("d: the stolen F1 filed %s" % text)
				time.sleep(2.0)
			print("livecheck: c: the thief's line reached nobody, and F2's reached both")
			print("livecheck: d: B's and C's lines reached F2 and not the thief")
			print("livecheck: a first host taken back, in a group: passed")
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
