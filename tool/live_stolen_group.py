#!/usr/bin/env python3
"""What a stolen device sealed into a group in its person's name, told back to them: sec 2062.

    python3 tool/live_stolen_group.py FUZZNETD_WITH_FAULTS FUZZNET

F1 is funk's first host, in charge; F3 his phone, a device of his; B is bob, a friend of
funk's, who makes the group family and puts funk in it.

    a  all three hold the group and its secret
    b  a night: F1 is off, F3 is stolen, and the thief writes into the group as funk from it;
       B files the line as funk's -- its store would not take it at first, and it was marked
       filed all the same and shown nowhere (sec 2420)
    c  the thief's phone goes off; F1 starts, and funk marks F3 lost and takes it out; B
       drops F3. F3 off first, as a thief keeps it: F1 started beside it takes its journal in
       before it is out, the line with it, as funk's own -- 41f9f598 listed it `out,delivered`
    d  the thief's line is at F1 too, in the group's conversation, marked as sent from a
       device taken out -- never as funk's own -- and readable, and B holds it still. In a
       group B has left since, the first it tells of, its line is refused, and that one is
       told after it all the same (sec 2420)
    e  funk says it was not his, at F1: B marks it as not funk's and keeps its text

No fight over who is in charge, as live_stolen_friend's: F3 never takes F1 out. Every wait
ends: 900 s for the whole, less for each. Daemons are ended by the script and die with it.
"""

import os
import shutil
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
WHO = ("f1", "f3", "b")


def main(argv):
	if len(argv) != 3:
		print("usage: live_stolen_group.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(62900, 4, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key, names = {}, {}, {}
		refusals = os.path.join(scratch, "refusals")

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "stolen-group-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def down(who):
			started.pop(who).stop()

		def said(who, line):
			return ask(socks[who], line).strip()

		def devices():
			"""funk's devices as B keeps them, by their names."""
			listed = said("b", "list device funk")
			return "".join(sorted(k for k in ("f1", "f3") if key[k] in listed))

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; funk's devices at B: %r; B's log ends %s" % (
					             what, devices() if "b" in started else "-",
					             [l[-200:] for l in started["b"].log().splitlines() if "messages/taken-out" in l][-4:]))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		def group_name(who, called="family"):
			"""The name at `who` of the group B calls `called`, once it is held with its epoch's secret."""
			for row in said(who, "list group").split()[3:]:
				name = row.split(",")[0]
				if called in name:
					got = said(who, "get epoch " + name).split()
					return name if len(got) == 3 and got[2] == "held" else None
			return None

		def line_state(who, text):
			"""DIRECTION,STATE of the line saying `text` in the group's conversation at `who`: its
			id there is a hash of its host's and its own, so it is found by its words."""
			for row in said(who, "list message @" + names[who]).split(" "):
				fields = row.split(",")
				if len(fields) >= 9 and fields[8] == text:
					return fields[3] + "," + fields[4]
			return None

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who in ("f1", "b"):
					os.environ["FZN_MACHINE_ID"] = "stolen-group-" + who
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				if who == "b":
					os.environ["FZN_FAULT_REFUSE_FILE"] = refusals
				up(who)
				os.environ.pop("FZN_FAULT_REFUSE_FILE", None)
			for who in ("f1", "b"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			root = said("f1", "get identity").split()[2]
			code = does("f1", "add invite delegable").split()[1]
			until("a: F3's asking to join was not taken", lambda: said("f3", "add join " + code).startswith("ok"), 20.0)
			until("a: F3 never joined", lambda: said("f3", "get identity").split()[2] == root)
			until("a: F3 took no address", lambda: said("f3", "set setting host net/address 127.0.0.1 " + port["f3"]) == "ok")
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			funk = key["f1"]
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b", "get card bob").split(" ", 1)[1])
			does("f1", "add contact bob " + path)
			until("a: funk's request never reached B", lambda: funk in said("b", "list request"), 60.0)
			does("b", "grant request %s funk" % funk)
			until("a: B never kept F1 and F3 as funk's", lambda: devices() == "f1f3", 180.0)
			# THE GROUP BOB LEAVES is to be told before family is: as B lists them, by ids drawn
			# at random, so two are made and the first of them is named for it.
			left = "left"
			does("b", "add group one")
			does("b", "add group two")
			for row, name in zip(said("b", "list group").split()[3:5], (left, "family")):
				does("b", "set group %s name %s" % (row.split(",")[0], name))
			if [row.split(",")[0] for row in said("b", "list group").split()[3:5]] != [left, "family"]:
				raise failed("a: the two groups are not as named: %r" % said("b", "list group")[:300])
			does("b", "add member family funk")
			does("b", "add member %s funk" % left)
			for who in ("f1", "f3"):
				until("a: %s never held the other group and its secret" % who, lambda: group_name(who, left), 240.0)
			for who in WHO:
				until("a: %s never held the group and its secret" % who, lambda: group_name(who), 240.0)
				names[who] = group_name(who)
			print("livecheck: a: B keeps F1 and F3 as funk's, and all three hold bob's group")

			# b: THE NIGHT. F1 off; the thief at F3 writes into the group as funk.
			down("f1")
			time.sleep(2.0)
			stolen = time.time()
			time.sleep(2.0)
			with open(refusals, "w") as f:
				f.write("group.import\n")
			does("f3", "add message @%s out %s night_group" % (names["f3"], "05" * 16))
			does("f3", "add message @%s out %s night_left" % (group_name("f3", left), "06" * 16))
			until("b: B was never refused by its store", lambda: "; tried again" in started["b"].log(), 180.0)
			if line_state("b", "night_group"):
				raise failed("b: the thief's line is at B, whose store refused it")
			os.unlink(refusals)
			until("b: the thief's line in the other group never reached B",
			      lambda: "night_left" in said("b", "list message @" + left), 180.0)
			until("b: the thief's group line never reached B", lambda: (line_state("b", "night_group") or "").startswith("in,"),
			      180.0)
			print("livecheck: b: the thief wrote into the group from F3, and B has the line as funk's")

			# c: THE MORNING. The thief's phone is off; F1 starts; funk takes F3 out; B drops it.
			down("f3")
			up("f1")
			there = group_name("f1", left)
			does("b", "add admin %s funk" % left)
			does("b", "remove group " + left)
			until("c: F1 never heard that bob left the other group",
			      lambda: key["b"] not in said("f1", "list member " + there), 180.0)
			cli("f1", "host-lost", "--host", key["f3"], "--seconds", str(int(time.time() - stolen) + 1))
			out = cli("f1", "host-gone", "--host", key["f3"])
			if "taken out for all your devices" not in out:
				raise failed("c: host-gone at F1 said %r" % out)
			until("c: B never dropped F3", lambda: devices() == "f1", 240.0)
			dropped = time.monotonic()
			print("livecheck: c: funk took F3 out, and B dropped it")

			# d: THE THIEF'S LINE TOLD BACK through the group, marked so.
			until("d: F1 never had the thief's group line, marked as from a device taken out; it has %r" % (
			      line_state("f1", "night_group"),), lambda: line_state("f1", "night_group") == "out,taken-out", 240.0)
			if not (line_state("b", "night_group") or "in,disowned").startswith("in,") \
			   or line_state("b", "night_group") == "in,disowned":
				raise failed("d: B has the thief's group line as %r" % line_state("b", "night_group"))
			if "told of a line in group" not in started["f1"].log():
				raise failed("d: F1 refused nothing of the group bob left: the one after it was not put to the test")
			print("livecheck: d: the thief's line is at F1 in the group's conversation, marked, %.0f s after B dropped F3"
			      % (time.monotonic() - dropped))

			# e: NOT FROM FUNK, he says at F1: B marks it so and keeps it.
			cli("f1", "message-disown", "--to-group", names["f1"], "--id", "05" * 16)
			until("e: B never marked the thief's group line as not funk's; it has %r" % (line_state("b", "night_group"),),
			      lambda: line_state("b", "night_group") == "in,disowned", 180.0)
			if "night_group" not in said("b", "list message @" + names["b"]):
				raise failed("e: B let the thief's text go")
			print("livecheck: e: funk said it was not his, and B marks it so and keeps it")
			print("livecheck: a stolen device's group line, told back: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()
			if os.environ.get("FZN_LIVE_KEEP"):
				shutil.copytree(scratch, os.environ["FZN_LIVE_KEEP"], dirs_exist_ok=True, ignore_dangling_symlinks=True)


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
