#!/usr/bin/env python3
"""A member's device taken out by its person, as the groups it was a host of see it: sec 2052.

    python3 tool/live_group_host_out.py FUZZNETD_WITH_FAULTS FUZZNET

F1 is funk's first host and F2 his next; C1 is carol's first host and C2 her next; B
(bob) is a contact of both. Two groups: `funks`, made at F1 with bob in it, so funk is
its admin; and `bobs`, made at B with carol in it, whose only admin is bob. Carol's
hosts leave her devices to the group's admins (FZN_TUNE_GROUP_OWN_HOST_KEPT), as hosts
of a build before this, or all off, would.

    a  both groups list their members' hosts, and each holds its epoch's secret
    b  F2 and C2 are stolen: funk takes F2 out at F1, carol C2 at C1, and B forgets both
    c  in `funks` F1, an admin and F2's own person's host, takes F2 out of the group at
       once: B and F1 list it out, and a new epoch began that B holds
    d  in `bobs` B is told -- an alarm naming the group and the device -- and, before it
       acts, a member added there begins an epoch that is sealed to every host but C2
    e  B takes C2 out of `bobs` in one act, by the CLI: the alarm goes, C2 is listed out at
       B and C1, and over two rounds neither F2 nor C2 comes back by naming itself again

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
WHO = ("f1", "f2", "b", "c1", "c2")
# TWO ROUNDS OF 60 S AND SOME: how long F2 is watched for not coming back.
QUIET = 130.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_host_out.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(27400, 5, 100, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return time.monotonic()
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what)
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

		def epoch(who, group):
			"""(EPOCH, held) of `group` at `who`."""
			got = said(who, "get epoch " + group).split()
			return (int(got[1]), got[2] == "held") if len(got) == 3 and got[0] == "ok" else (0, False)

		def holds(who, group):
			return epoch(who, group)[1]

		def water(who, group):
			"""The other hosts `group` lists at `who`, by key."""
			got = said(who, "get group %s water" % group).split()
			return {row.split(",")[1] for row in got[4:]} if got and got[0] == "ok" else set()

		def hosts(who, group):
			"""HOST -> (KEYED, STATE) for every host `group` names at `who`, out ones too."""
			got = said(who, "get group %s host" % group).split()
			if not got or got[0] != "ok":
				raise failed("%s answered %r to get group %s host" % (who, " ".join(got)[:200], group))
			rows = {}
			for row in got[3:]:
				f = row.split(",")
				rows[f[1]] = (int(f[2]), f[3])
			return rows

		def alarms(who):
			got, at = "", 0
			for _ in range(50):
				head = said(who, "list alarm %d" % at)
				words = head.split(" ", 4)
				got += head
				if len(words) < 4 or words[0] != "ok" or words[3] != "1" or int(words[2]) == 0:
					break
				at = int(words[1]) + int(words[2])
			return got

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "gho-" + who
				# CAROL'S HOSTS LEAVE HER DEVICES TO THE GROUPS' ADMINS.
				if who in ("c1", "c2"):
					os.environ["FZN_TUNE_GROUP_OWN_HOST_KEPT"] = "1"
				else:
					os.environ.pop("FZN_TUNE_GROUP_OWN_HOST_KEPT", None)
				os.mkdir(dirs[who])
				if who not in ("f2", "c2"):
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			os.environ.pop("FZN_TUNE_GROUP_OWN_HOST_KEPT", None)
			for who in ("f1", "b", "c1"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			for first, next_ in (("f1", "f2"), ("c1", "c2")):
				root = said(first, "get identity").split()[2]
				code = does(first, "add invite delegable").split()[1]
				until("%s never joined %s" % (next_, first), lambda: said(next_, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined %s" % (next_, first), lambda: said(next_, "get identity").split()[2] == root)
				until("%s took no address" % next_,
				      lambda: said(next_, "set setting host net/address 127.0.0.1 " + port[next_]) == "ok", 60.0)
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			path = os.path.join(scratch, "card")
			for asker, granter, name, as_name in (("f1", "b", "bob", "funk"), ("b", "c1", "carol", "bob")):
				with open(path, "w") as f:
					f.write(does(granter, "get card " + name).split(" ", 1)[1])
				does(asker, "add contact %s %s" % (name, path))
				until("%s never had %s's request" % (granter, asker), lambda: key[asker] in said(granter, "list request"), 60.0)
				does(granter, "grant request %s %s" % (key[asker], as_name))
			for person, hosts_of in (("funk", ("f1", "f2")), ("carol", ("c1", "c2"))):
				until("a: B never kept %s's devices" % person,
				      lambda: all(key[h] in said("b", "list device " + person) for h in hosts_of), 180.0)
			does("f1", "add group funks")
			does("f1", "add member funks bob")
			does("b", "add group bobs")
			does("b", "add member bobs carol")
			ids = {}
			for who, group in (("f1", "funks"), ("b", "bobs")):
				ids[group] = does(who, "get group %s id" % group).split()[1]
			for group, members in (("funks", ("f1", "f2", "b")), ("bobs", ("b", "c1", "c2"))):
				for who in members:
					until("a: %s never held %s and its secret" % (who, group), lambda: holds(who, ids[group]), 240.0)
				until("a: %s at B never listed %s" % (group, members),
				      lambda: all(key[o] in water("b", ids[group]) for o in members if o != "b"), 120.0)
			print("livecheck: a: both groups list their members' hosts, and each holds its secret")

			for first, gone, person in (("f1", "f2", "funk"), ("c1", "c2", "carol")):
				out = cli(first, "host-gone", "--host", key[gone])
				if "taken out" not in out:
					raise failed("b: host-gone at %s said %r" % (first, out))
			for gone, person in (("f2", "funk"), ("c2", "carol")):
				until("b: B lists %s among %s's devices still" % (gone, person),
				      lambda: key[gone] not in said("b", "list device " + person), 180.0)
			print("livecheck: b: F2 and C2 taken out by their persons, and B forgets them")

			before = epoch("b", ids["funks"])[0]
			until("c: funks at B still lists F2 among its hosts, its own person having taken it out: %r"
			      % (water("b", ids["funks"]),), lambda: key["f2"] not in water("b", ids["funks"]), 180.0)
			for who in ("b", "f1"):
				until("c: %s does not list F2 out of funks" % who, lambda: hosts(who, ids["funks"])[key["f2"]][1] == "out", 60.0)
			until("c: B never held funks' epoch after F2 went",
			      lambda: epoch("b", ids["funks"])[0] > before and holds("b", ids["funks"]), 120.0)
			print("livecheck: c: F1 took F2 out of funk's own group at once, and a new epoch began")

			try:
				until("d: B was never told that C2 is still in bobs",
				      lambda: "fzn.group.host-out." in alarms("b") and key["c2"][:16] in alarms("b"), 150.0)
			except failed as why:
				raise failed("%s: %r; B's hosts %r; B said %r" % (why, alarms("b")[:300], hosts("b", ids["bobs"]),
				             [l[60:240] for l in started["b"].log().splitlines() if "node/groups" in l][-8:]))
			if key["c2"] not in water("b", ids["bobs"]):
				raise failed("d: bobs at B let C2 go without its admin")
			does("b", "add member bobs funk")
			now = epoch("b", ids["bobs"])[0]
			until("d: F1 never held bobs' new epoch", lambda: epoch("f1", ids["bobs"]) == (now, True), 240.0)
			until("d: C1 never held bobs' new epoch", lambda: epoch("c1", ids["bobs"]) == (now, True), 180.0)
			row = hosts("b", ids["bobs"])[key["c2"]]
			if row[0] >= now or row[1] != "taken-out":
				raise failed("d: bobs' new epoch %d was sealed to C2, or it is not said taken out: %r" % (now, row))
			print("livecheck: d: B was told, and bobs' new epoch was sealed to every host but C2")

			out = cli("b", "group-host-out", "--group", "bobs", "--host", key["c2"][:16])
			if "taken out of the group" not in out:
				raise failed("e: group-host-out said %r" % out)
			for who in ("b", "c1"):
				until("e: %s does not list C2 out of bobs" % who, lambda: hosts(who, ids["bobs"])[key["c2"]][1] == "out", 120.0)
			until("e: B's alarm stood", lambda: "fzn.group.host-out." not in alarms("b"), 120.0)
			end = time.monotonic() + QUIET
			while time.monotonic() < end:
				for group, gone in (("funks", "f2"), ("bobs", "c2")):
					if key[gone] in water("b", ids[group]):
						raise failed("e: %s is back among %s's hosts at B" % (gone, group))
				time.sleep(2.0)
			print("livecheck: e: B took C2 out of bobs in one act, and neither came back")
			print("livecheck: a group's host taken out by its person: passed")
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
