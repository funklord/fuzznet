#!/usr/bin/env python3
"""A newcomer keyed without its adder, and a member's line waiting for its
host: `make livecheck-faults`, sec 2039 (fuzzypickles' thirty, 2026-12-25,
items 1 and 2).

Three stores over loopback on the faults build, A (cy) the maker, R (rae)
and H (hal), each a contact of A's and of nobody else's.

    a  A makes crew with R in it. H, started with FZN_TUNE_GROUP_HOST_UNSAID=2,
       tells nobody a HOST act of its own -- as one added and switched off
       before anybody took it -- and A adds H, the ADD naming H's host (sec
       2040), which R must list. Then A and H stop and H starts again. R,
       which holds the epoch's secret and is H's contact nowhere, must hold
       H keyed within 120 s, and H file a line R writes then within 240 s.
       On a daemon where only a HOST act says where a member's host is,
       nobody on knows H's host, nothing H asks is answered, and H reads
       nothing until A is on again
    b  A makes club with R in it, R stops, and A, started with
       FZN_TUNE_GROUP_ADD_NO_HOSTS=1, adds H by an ADD naming none of H's
       hosts, so H names itself by a HOST act; A keys it, and H writes a line
       A files. R starts again beside A started with
       FZN_TUNE_GROUP_HOST_UNSAID=1, which tells no HOST act of the newest
       member's -- as though a fork had dropped H's here -- so R takes H's
       line from A while no act of R's log lists H's host. A starts again
       telling it, and R must file the line within 60 s of listing H's host.
       On a daemon that marks such a line filed and passes it over, it never
       comes

Both phases run whatever the other did, so a run against an old daemon
shows each fault.

BOUNDED FROM INSIDE as live_group_holding.py is: one deadline, each daemon
in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure, 2 on bad arguments.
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
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import PREKEY_HOST, epoch, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0

# HOW LONG R MAY TAKE TO KEY H, A off: a round or two once H is on and asks,
# 3 to 10 s apart at load; a daemon that cannot reach H never does.
KEYED_WITHIN = 120.0
# HOW LONG H MAY TAKE TO FILE R'S LINE once it holds a secret: one H drew
# itself before it heard R's forks away, two timed rounds, a minute each --
# 119 s measured once at load 150. A daemon that cannot key H never does.
READ_WITHIN = 240.0
# HOW LONG R MAY TAKE TO FILE H'S LINE once it lists H's host: the next lines
# pass, seconds.
FILED_WITHIN = 60.0
# HOW LONG ANY STEP OF THE SETTING UP MAY TAKE.
SETTLE = 120.0
UNSAID = "FZN_TUNE_GROUP_HOST_UNSAID"
NO_HOSTS = "FZN_TUNE_GROUP_ADD_NO_HOSTS"
ACTS_RE = re.compile(r"group act\(s\) made tending|group pass: \d+ act\(s\) taken|lost a fork")
SEEN_RE = re.compile(r"waits for its host to be listed for its sender|passed over: its sender or host is not the group's")


def until(what, test, within=SETTLE):
	"""`test()` true within `within` seconds, or failed naming `what`, a
	string or a call that says it as it then stands."""
	end = time.monotonic() + within
	while not test():
		if time.monotonic() > end:
			raise failed("%s, not within %.0f s" % (what() if callable(what) else what, within))
		time.sleep(1.0)
	return within - (end - time.monotonic())


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_newcomer.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(54400, 4, 200, 3)
	port = {"a": str(base), "r": str(base + 1), "h": str(base + 2)}
	name = {"a": "cy", "r": "rae", "h": "hal"}
	faults = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		turns = {k: 0 for k in port}

		def up(who, unsaid=None, no_hosts=False):
			"""`who` started, telling no HOST act of the kind `unsaid` names, and
			with `no_hosts` naming no host in an ADD it makes."""
			turns[who] += 1
			if unsaid:
				os.environ[UNSAID] = unsaid
			if no_hosts:
				os.environ[NO_HOSTS] = "1"
			try:
				started[who] = daemon(run, "%s%d" % (who, turns[who]), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				os.environ.pop(UNSAID, None)
				os.environ.pop(NO_HOSTS, None)
			return started[who]

		def down(who):
			if who in started:
				started.pop(who).stop()

		def count(who, group):
			"""`who`'s members of `group`, 0 while it holds no such group."""
			try:
				return len(members(socks[who], who, group))
			except failed:
				return 0

		def at(who, group):
			"""`who`'s epoch of `group` and whether it holds its secret, (0, False)
			while it holds no such group."""
			try:
				return epoch(socks[who], who, group)
			except failed:
				return (0, False)

		def held(who, group):
			got = at(who, group)
			return got[1] and got[0] == at("a", group)[0] if "a" in started else got[1]

		def water(who, group):
			return ask(socks[who], "get group %s water" % group)

		def lines(who, group):
			return ask(socks[who], "list message @" + group)

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			for who in port:
				up(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			# A ASKS R AND H, each by its card; each approves.
			for who in ("r", "h"):
				card = ask(socks[who], "get card " + name[who])
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (who.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name[who], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("A's add contact %s answered %r" % (name[who], got))
				started[who].wait_for(re.compile(r"a contact request from %s, waiting" % keys["a"][:16]),
				                      "%s keeping A's request" % who.upper(), within=60.0)
				expect(socks[who], who, "grant request %s cy" % keys["a"], "ok")

			# a: H ADDED, ITS HOST ACT TOLD NOBODY; KEYED BY R WITH A OFF.
			try:
				made = ask(socks["a"], "add group crew").split()
				if len(made) != 2 or made[0] != "ok":
					raise failed("a: add group crew answered %r" % made)
				expect(socks["a"], "a", "add member crew rae", "ok")
				until("a: R never held crew's secret", lambda: count("r", "crew") == 2
				      and held("r", "crew"))
				down("h")
				h = up("h", "2")
				expect(socks["a"], "a", "add member crew hal", "ok")
				until("a: R and H never held crew with three members",
				      lambda: count("r", "crew") == 3
				      and count("h", "crew") == 3 and held("r", "crew"))
				# THE ADD NAMES H'S HOST, sec 2040: R lists it with no act of H's.
				until(lambda: "a: R never listed H's host, which A's ADD named: R lists %r; H's log%s"
				      % (water("r", "crew"), tail(h)), lambda: keys["h"][:16] in water("r", "crew"))
				down("a")
				down("h")
				up("h")
				took = until(lambda: "a: with A off, R and H on, H never held crew's secret: H at %r, R at %r; "
				             "R's log%s\nH's log%s" % (at("h", "crew"), at("r", "crew"), tail(started["r"]),
				                                      tail(started["h"])),
				             lambda: held("h", "crew")
				             and at("h", "crew")[0] == at("r", "crew")[0],
				             KEYED_WITHIN)
				# HELD IS NOT READ: a secret H drew itself on a fork's losing side
				# reads as held too. What R writes, H must file.
				expect(socks["r"], "r", "add message @crew out %s from_rae" % ("5c" * 16), "ok")
				read = until(lambda: "a: H held crew's secret and never filed R's line: H lists %r"
				             % lines("h", "crew")[:300], lambda: ",from_rae" in lines("h", "crew"),
				             READ_WITHIN)
				print("livecheck: a: H, added and gone before anybody took its HOST act, was keyed "
				      "by R with A off in %.0f s, and filed R's line %.0f s after" % (took, read))
			except failed as e:
				faults.append(str(e))

			# b: H'S LINE AT R BEFORE ANY ACT THERE LISTS H'S HOST.
			try:
				for who in ("a", "r", "h"):
					down(who)
				up("a", no_hosts=True)
				r0 = up("r")
				made = ask(socks["a"], "add group club").split()
				if len(made) != 2 or made[0] != "ok":
					raise failed("b: add group club answered %r" % made)
				expect(socks["a"], "a", "add member club rae", "ok")
				until("b: R never held club's secret", lambda: count("r", "club") == 2
				      and held("r", "club"))
				# EVERY ACT OF R'S AT A before R stops: one A lacks forks R's log
				# from A's when R starts again, and R's host is keyed afresh.
				until("b: A never listed R's host", lambda: keys["r"][:16] in water("a", "club"))
				quiet(r0)
				down("r")
				before = at("a", "club")[0]
				expect(socks["a"], "a", "add member club hal", "ok")
				until("b: A never drew club's next epoch",
				      lambda: at("a", "club") == (before + 1, True))
				up("h")
				until("b: H never held club's secret", lambda: count("h", "club") == 3
				      and held("h", "club"))
				expect(socks["h"], "h", "add message @club out %s from_hal" % ("4b" * 16), "ok")
				until("b: A never filed H's line", lambda: ",from_hal" in lines("a", "club"))
				down("h")
				down("a")
				up("a", "1")
				r = up("r")
				until(lambda: "b: R never held club's epoch %d with three members: R at %r with %d, its log%s"
				      % (before + 1, at("r", "club"), count("r", "club"), tail(r)),
				      lambda: count("r", "club") == 3
				      and at("r", "club") == (before + 1, True))
				if keys["h"][:16] in water("r", "club"):
					raise failed("b: R lists H's host although A told no HOST act: %r" % water("r", "club"))
				until(lambda: "b: R never took H's line; its log%s" % tail(r), lambda: SEEN_RE.search(r.log()))
				down("a")
				up("a")
				until("b: R never listed H's host", lambda: keys["h"][:16] in water("r", "club"))
				took = until("b: R listed H's host and never filed H's line: R lists %r"
				             % lines("r", "club")[:300], lambda: ",from_hal" in lines("r", "club"),
				             FILED_WITHIN)
				print("livecheck: b: H's line, taken at R before R listed H's host, was filed %.0f s "
				      "after it did" % took)
			except failed as e:
				faults.append(str(e))
			if faults:
				for f in faults:
					print("livecheck: FAILED -- %s" % f)
				return 1
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a newcomer was keyed without its adder, and a line waited for its host")
	return 0


def quiet(d, gap=12.0, within=SETTLE):
	"""`d` making and taking no group act for `gap` seconds: what it made
	has had a round to reach the hosts that ask it."""
	end = time.monotonic() + within
	while time.monotonic() < end:
		before = len(ACTS_RE.findall(d.log()))
		time.sleep(gap)
		if len(ACTS_RE.findall(d.log())) == before:
			return
	raise failed("%s never stopped making or taking group acts" % d.tag)


def tail(d):
	told = [l[-220:] for l in d.log().splitlines()
	        if ("node/groups" in l or "node/reach" in l or "denied" in l or "refus" in l) and "asking host" not in l]
	return "".join("\n  " + l for l in told[-30:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
