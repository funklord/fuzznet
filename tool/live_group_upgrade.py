#!/usr/bin/env python3
"""A member added while another host is on a build before sec 2040, and that
host updated: `make livecheck-upgrade OLD_BUILD=DIR`, sec 2076 (fuzzypickles,
before their 0.10-015).

Three stores over loopback: D (dee) on the faults build under test, A (ada) and B
(bo) on an OLD one, a build before sec 2040's ADD named the member's hosts
(1f1cd534 or older). A makes club with B in it and is updated, as
fuzzypickles' ada was, and adds D, the ADD naming D's host, which the old B
takes without listing it. D writes a line, which the old B passes over and
marks filed, its host not listed -- or, where the old B's own KEYS act won
the new epoch at B, cannot open. Then B is stopped and started again on the
daemon under test, over the same store, as a person updating does. B must
list D's host within 120 s, and file both D's line written while B was old
and one written after, within 180 s.

On a daemon that keeps the group as the old build left it and never reads
the ADD again, B never lists D's host, refuses every KEYS act sealed to it,
and every line of D's waits there for good, said `waits for its host to be
listed`.

BOUNDED FROM INSIDE as live_group_newcomer.py is: one deadline, each daemon
in its own process group, and every daemon checked gone.

Usage: live_group_upgrade.py FAULTS_FUZZNETD OLD_FUZZNETD. Exit 0 on a pass, 1 on a
failure, 2 on bad arguments, no OLD_FUZZNETD, or one that lists D's host by A's
ADD: a build of sec 2040 or later, which leaves the update nothing to mend. The
Makefile's UPGRADE_OLD_REV names one that is old enough.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import PREKEY_HOST, epoch, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0

# HOW LONG B MAY TAKE TO LIST D'S HOST once started on the new daemon: its
# first groups pass, seconds.
LISTED_WITHIN = 120.0
# HOW LONG B MAY TAKE TO FILE D'S LINES once it lists D's host: the KEYS acts
# it refused fetched, the epoch's secret opened, a lines pass or two.
FILED_WITHIN = 180.0
# HOW LONG THE OLD B MAY TAKE TO TAKE D'S ADD: a pull or two, 60 s apart.
OLD_TAKES = 240.0
KEYER_WAITS = "FZN_TUNE_GROUP_KEYER_WAITS"
# HOW LONG THE OLD B IS GIVEN TO TAKE D'S LINE AND PASS IT OVER: a lines
# pass or two after a pull.
OLD_LOOK = 180.0
SETTLE = 120.0
ACTS_RE = re.compile(r"group act\(s\) made tending|group pass: \d+ act\(s\) taken|lost a fork")
PASSED_RE = re.compile(r"passed over: its sender or host is not the group's")
OLD_RE = re.compile(r"passed over: its sender or host is not the group's|would not open under")
REREAD_RE = re.compile(r"group \w+ read anew from its acts")


def until(what, test, within=SETTLE):
	end = time.monotonic() + within
	while not test():
		if time.monotonic() > end:
			raise failed("%s, not within %.0f s" % (what() if callable(what) else what, within))
		time.sleep(1.0)
	return within - (end - time.monotonic())


def tail(d):
	told = [l[-220:] for l in d.log().splitlines()
	        if ("node/groups" in l or "denied" in l or " refused:" in l) and "asking host" not in l]
	return "".join("\n  " + l for l in told[-30:])


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_upgrade.py FAULTS_FUZZNETD OLD_FUZZNETD", file=sys.stderr)
		return 2
	new_bin, old_bin = os.path.abspath(argv[1]), os.path.abspath(argv[2])
	if not os.access(old_bin, os.X_OK):
		print("livecheck: no old fuzznetd at %s; the Makefile's livecheck-upgrade says how to build one" % old_bin,
		      file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = new_bin
	run.started = []
	base = free_slot(54600, 4, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "d": str(base + 2)}
	name = {"a": "ada", "b": "bo", "d": "dee"}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		turns = {k: 0 for k in port}

		def up(who, binary, keyer_waits=False):
			"""`who` started on `binary`, with `keyer_waits` keying an epoch its
			own act began only after the wait every other host keeps."""
			turns[who] += 1
			run.fuzznetd = binary
			if keyer_waits:
				os.environ[KEYER_WAITS] = "1"
			try:
				started[who] = daemon(run, "%s%d" % (who, turns[who]), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				run.fuzznetd = new_bin
				os.environ.pop(KEYER_WAITS, None)
			return started[who]

		def down(who):
			if who in started:
				started.pop(who).stop()

		def count(who, group):
			try:
				return len(members(socks[who], who, group))
			except failed:
				return 0

		def at(who, group):
			try:
				return epoch(socks[who], who, group)
			except failed:
				return (0, False)

		def water(who, group):
			return ask(socks[who], "get group %s water" % group)

		def lines(who, group):
			return ask(socks[who], "list message @" + group)

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				run.fuzznetd = new_bin if who == "d" else old_bin
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			run.fuzznetd = new_bin
			for who in port:
				up(who, new_bin if who == "d" else old_bin)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			# A ASKS B AND D, each by its card; each approves.
			for who in ("b", "d"):
				card = ask(socks[who], "get card " + name[who])
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (who.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name[who], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("A's add contact %s answered %r" % (name[who], got))
				started[who].wait_for(re.compile(r"a contact request from %s, waiting" % keys["a"][:16]),
				                      "%s keeping A's request" % who.upper(), within=60.0)
				expect(socks[who], who, "grant request %s ada" % keys["a"], "ok")

			made = ask(socks["a"], "add group club").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("add group club answered %r" % made)
			expect(socks["a"], "a", "add member club bo", "ok")
			until(lambda: "the old B never held club's secret: B at %r; its log%s" % (at("b", "club"), tail(started["b"])),
			      lambda: count("b", "club") == 2 and at("b", "club")[1] and at("b", "club")[0] == at("a", "club")[0])
			# SETTLED UNDER THE OLD RULES, every act of each at the other, before A
			# is updated: an act one lacks forks the two logs apart at A's first
			# act on the new build, which is another question than this one.
			until("the old A never listed B's host", lambda: keys["b"][:16] in water("a", "club"))
			until("the old B never listed A's host", lambda: keys["a"][:16] in water("b", "club"))
			quiet(started["a"])
			quiet(started["b"])
			# A UPDATED FIRST, as fuzzypickles' ada was -- keying D's epoch only
			# after its wait, so the old B's KEYS act, made at once as every
			# holder's was before sec 2040, is the epoch's, as in their walk.
			# Where A's won by its hash instead, the old B could open nothing of
			# D's, and a fork judged after the update read the ADD anew by
			# chance: one run of two at 4f6c9e16 passed so.
			down("a")
			up("a", new_bin, keyer_waits=True)
			# D ADDED WHILE B IS OLD: the ADD names D's host (sec 2040), which
			# the old B takes without listing.
			expect(socks["a"], "a", "add member club dee", "ok")
			until("D never held club with three members",
			      lambda: count("d", "club") == 3 and at("d", "club")[1])
			until(lambda: "the old B never took D's ADD: B has %d members; its log%s\nA's log%s"
			      % (count("b", "club"), tail(started["b"]), tail(started["a"])), lambda: count("b", "club") == 3,
			      OLD_TAKES)
			expect(socks["d"], "d", "add message @club out %s while_old" % ("4d" * 16), "ok")
			end = time.monotonic() + OLD_LOOK
			while time.monotonic() < end and not OLD_RE.search(started["b"].log()):
				# A BUILD THAT IS NOT OLD ENOUGH, told from a fault of the one under
				# test: any worktree at hand was once named here, and read as one.
				if keys["d"][:16] in water("b", "club"):
					print("livecheck: %s lists D's host by A's ADD, so it is of sec 2040 or later: build the Makefile's "
					      "UPGRADE_OLD_REV and name that" % old_bin, file=sys.stderr)
					return 2
				time.sleep(1.0)
			# EITHER WAY THE OLD BUILD GOES, by which KEYS act won the fork at
			# the new epoch: A's, which the old B took the secret of where A
			# sealed the epoch apart from D's host, and the line PASSED OVER and
			# marked filed, its host not listed (fuzzypickles' bo) -- or the old
			# B's own, drawn as every holder did, and the line WOULD NOT OPEN under
			# it. Both wait at B for good once updated, on a daemon that never
			# reads the ADD again.
			met = OLD_RE.search(started["b"].log())
			if not met:
				raise failed("the old B never took D's line, so the update has nothing to mend: B lists %r; "
				             "its log%s" % (lines("b", "club")[:300], tail(started["b"])))
			passed = bool(PASSED_RE.search(started["b"].log()))
			print("livecheck: the old B %s D's line" % ("passed over" if passed else "could not open"))
			# THE LINE MARKED FILED is what the update must look at again, and
			# what A keying after its wait is for: the other way says nothing of it.
			if not passed:
				raise failed("the old B could not open D's line, A's KEYS act having won the epoch although A "
				             "was told to wait: the line looked at again is not tested; B's log%s" % tail(started["b"]))

			# B UPDATED: the same store, the daemon under test.
			down("b")
			b = up("b", new_bin)
			try:
				took = until("B, updated, never listed D's host, which A's ADD named",
				             lambda: keys["d"][:16] in water("b", "club"), LISTED_WITHIN)
			except failed as e:
				raise failed("%s: B lists %r; its log%s" % (e, water("b", "club"), tail(b)))
			expect(socks["d"], "d", "add message @club out %s after_update" % ("5d" * 16), "ok")
			filed = until(lambda: "B, updated, listed D's host and never filed D's lines: B lists %r; its log%s"
			              % (lines("b", "club")[:400], tail(b)),
			              lambda: ",while_old" in lines("b", "club") and ",after_update" in lines("b", "club"),
			              FILED_WITHIN)
			print("livecheck: B, updated, listed D's host in %.0f s (%s) and filed both of D's lines %.0f s after, "
			      "the old B having %s the first"
			      % (took, "read anew" if REREAD_RE.search(b.log()) else "not read anew", filed,
			         "passed over" if passed else "not opened"))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			# THE STORES AND LOGS KEPT, where FZN_LIVE_KEEP names a directory.
			keep = os.environ.get("FZN_LIVE_KEEP")
			if keep:
				shutil.copytree(scratch, keep, dirs_exist_ok=True, ignore_dangling_symlinks=True)
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							cmd = f.read()
							alive = new_bin.encode() in cmd or old_bin.encode() in cmd
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a member added while a host was old was read by that host once updated")
	return 0


def quiet(d, gap=12.0, within=SETTLE):
	"""`d` making and taking no group act for `gap` seconds: what it made has
	had a round to reach the hosts that ask it."""
	end = time.monotonic() + within
	while time.monotonic() < end:
		before = len(ACTS_RE.findall(d.log()))
		time.sleep(gap)
		if len(ACTS_RE.findall(d.log())) == before:
			return
	raise failed("%s never stopped making or taking group acts" % d.tag)


if __name__ == "__main__":
	sys.exit(main(sys.argv))
