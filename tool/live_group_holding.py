#!/usr/bin/env python3
"""A member's holding told as it moves, and a removal undone not told: `make
livecheck`, sec 2010 (fuzzypickles, 2026-12-24, items 1 and 2).

Two stores over loopback, A (cy) and D (dan), each the other's contact. A
makes the group crew and adds D.

    a  A writes a line into crew while both run, a subscriber at each: D
       files it within 30 s (`event message ID`), A hears `event holding ID`
       naming the group within a second of that, and `get group crew water`
       then says D's host holds it. On a daemon that tells no event when a
       member's holding moves, a view going by events says "has not all your
       lines yet" beside D until its timed look; on one whose member says
       what it holds only when it next asks (sec 2018), A hears it a news
       round later at best, and in most runs a minute later, at D's timed
       round
    b  D stopped, A takes D out and puts D back. D, started again, takes both
       acts in one answer and must not say `event removed ID`, nor log that
       its user was taken out: its user is in crew, and its next line goes.
       On a daemon that tells a removal as each act is taken, D says "you
       were taken out" of a group its user is in

Both phases run whatever the other did, so a run against an old daemon
shows each fault.

BOUNDED FROM INSIDE as live_group_roster.py is: one deadline, each daemon in
its own process group, and every daemon checked gone.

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
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST, members  # noqa: E402
from live_group_roster import subscriber  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 440.0

ROUNDS = 6
# HOW LONG D MAY TAKE TO FILE A'S LINE: A's line starts a round there, whose
# asking starts one at D (sec 1004) -- 3 to 4 s at load 80, well inside a
# timed round.
FILED_WITHIN = 30.0
# HOW LONG AFTER D FILED IT A MAY HEAR D'S HOLDING MOVE (sec 2018): D asks
# A's page again as soon as an answer brought lines, before it files them,
# so A hears it first or with it. A daemon that waits for D's next asking
# tells it a news round later at best -- the round gap's 3 s counted in
# whole seconds, so 2 s at the least -- and at D's timed round, a minute,
# three runs in four. A second is the poll's slack.
MOVED_AFTER = 1.0
MOVED_WITHIN = FILED_WITHIN + MOVED_AFTER
# WHAT D'S LOG SAYS on taking the two acts: the note of a removal told, or
# (sec 2010) the line saying its user is in the group again.
TOLD_OUT_RE = re.compile(r"this user was taken out of group [0-9a-f]{16} by [0-9a-f]{16}, told to clients")
BACK_IN_RE = re.compile(r"this user was taken out of group [0-9a-f]{16} by [0-9a-f]{16} and is in it again")


def water_of(sock, host):
	"""What `get group crew water` says `host` holds of this host's lines: an
	int, or None while it has said nothing."""
	for w in ask(sock, "get group crew water").split()[4:]:
		parts = w.split(",")
		if len(parts) == 4 and parts[1] == host:
			return None if parts[2] == "-" else int(parts[2])
	return None


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_holding.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(53000, 3, 200, 2)
	port = {"a": str(base), "d": str(base + 1)}
	subs = []
	faults = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def turn(who, tag):
			if who in started:
				started.pop(who).stop()
			d = up(who, tag)
			d.wait_for(ROUND_DONE_RE, "%s's round" % who.upper())
			return d

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				up(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			card = ask(socks["d"], "get card dan")
			if not card.startswith("ok FZC1:"):
				raise failed("get card at D answered %r" % card)
			got = ask(socks["a"], "add contact dan %s" % card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["d"]:
				raise failed("A's add contact dan answered %r" % got)
			started["d"].wait_for(KEPT_RE, "D keeping A's request", within=30.0)
			expect(socks["d"], "d", "grant request %s cy" % keys["a"], "ok")

			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("add group crew answered %r" % made)
			gid = made[1]
			expect(socks["a"], "a", "add member crew dan", "ok")
			for rnd in range(ROUNDS):
				for who in ("a", "d"):
					turn(who, "%s-s%d" % (who, rnd))
				if len(members(socks["d"], "d", "crew")) == 2:
					break
			else:
				raise failed("D never held crew: %r" % ask(socks["d"], "list group"))
			# D'S HOST HAS SAID WHAT IT HOLDS at A, so what follows is a move.
			until = time.monotonic() + 90.0
			while water_of(socks["a"], keys["d"]) is None:
				if time.monotonic() > until:
					raise failed("D's host never said what it holds at A: %r"
					             % ask(socks["a"], "get group crew water"))
				time.sleep(1.0)
			print("livecheck: A made crew with D in it, and D's host has said what it holds")

			# a: A WRITES A LINE, and hears D's holding of it move.
			try:
				before = water_of(socks["a"], keys["d"])
				heard = subscriber(socks["a"], "A")
				subs.append(heard)
				filed_d = subscriber(socks["d"], "D")
				subs.append(filed_d)
				want = "event holding " + gid
				filed = "event message " + gid
				began = time.monotonic()
				expect(socks["a"], "a", "add message @crew out %s holding" % ("a1" * 16), "ok")
				# BOTH SUBSCRIBERS READ IN ONE LOOP, so each event's moment is
				# known to the poll's slack.
				took = took_d = None
				while time.monotonic() - began < MOVED_WITHIN and (took is None or took_d is None):
					if took is None and want in heard.lines():
						took = time.monotonic() - began
					if took_d is None and filed in filed_d.lines():
						took_d = time.monotonic() - began
					time.sleep(0.1)
				after = water_of(socks["a"], keys["d"])
				if took_d is None or took_d > FILED_WITHIN:
					raise failed("a: D filed A's line in %s s, not within %.0f s: D heard %r"
					             % (took_d and "%.1f" % took_d, FILED_WITHIN, filed_d.lines()[-8:]))
				if took is None:
					raise failed("a: D filed A's line in %.1f s, D's holding went %r to %r and A heard %r, "
					             "not %r" % (took_d, before, after, heard.lines()[-8:], want))
				# THE EVENT IS THE MOVE: read once it is heard, D holds more.
				if after is None or after <= before:
					raise failed("a: A heard %r and D's holding went %r to %r" % (want, before, after))
				if took > took_d + MOVED_AFTER:
					raise failed("a: D filed A's line in %.1f s and A heard its holding move only in %.1f s, "
					             "not within %.0f s of it: D said what it holds at its next asking"
					             % (took_d, took, MOVED_AFTER))
				print("livecheck: a: D filed A's line in %.1f s, A heard D's holding move in %.1f s, %d to %d"
				      % (took_d, took, before, after))
			except failed as e:
				faults.append(str(e))

			# b: D ASLEEP, taken out and put back; told nothing of a removal.
			try:
				started.pop("d").stop()
				expect(socks["a"], "a", "remove member crew dan", "ok")
				expect(socks["a"], "a", "add member crew dan", "ok")
				if len(members(socks["a"], "a", "crew")) != 2:
					raise failed("b: A put D back and holds %r" % members(socks["a"], "a", "crew"))
				d = up("d", "d-b")
				heard_d = subscriber(socks["d"], "D")
				subs.append(heard_d)
				until = time.monotonic() + 90.0
				while not (TOLD_OUT_RE.search(d.log()) or BACK_IN_RE.search(d.log())):
					if time.monotonic() > until:
						raise failed("b: D never took the removal and the adding back: %s" % tail(d))
					time.sleep(0.5)
				time.sleep(2.0)
				said = [l for l in heard_d.lines() if l.startswith("event removed")]
				if TOLD_OUT_RE.search(d.log()) or said:
					raise failed("b: D, taken out and put back while asleep, said it was taken out: "
					             "events %r, log%s" % (said, tail(d)))
				if len(members(socks["d"], "d", "crew")) != 2:
					raise failed("b: D holds crew as %r" % members(socks["d"], "d", "crew"))
				got = ask(socks["d"], "add message @crew out %s back" % ("d1" * 16))
				if got.strip() != "ok":
					raise failed("b: D's line after being put back answered %r" % got)
				print("livecheck: b: D took its removal and its adding back, and said no removal")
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
			for s in subs:
				s.close()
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
	print("livecheck: a member's holding was told as it moved, and a removal undone was not told")
	return 0


def tail(d):
	told = [l[-220:] for l in d.log().splitlines() if "taken out" in l or "group" in l and "act" in l]
	return "".join("\n  " + l for l in told[-10:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
