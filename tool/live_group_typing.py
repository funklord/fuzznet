#!/usr/bin/env python3
"""A member typing in a group, told the group's other members: sec 1796.

Three stores over loopback, each host running throughout. B is a contact of
A and of C; A and C are not each other's. B makes a group and adds both, and
each reads the other's line in it, so the members' hosts have talked. Then A's
client says `add typing @GROUP` as a window does while its user types there.

    a  A types: C lists A typing (`list typing @GROUP`) within TYPING_S, and
       B too, and C's subscriber is told `event typing ID`; A's own list
       does not name A
    b  A stops short of sending: C lists nobody within TYPING_S
    c  A types and says nothing more: C forgets it some 15 s after it first
       listed it (FZN_GROUP_TYPING_HEARD_MS), not before 12 s
    d  A types, then says the line: C reads it within LINE_D_S, inside a timed
       round -- typing's rounds spend none of news's follow-ups -- and lists
       nobody typing once it is in
    e  A turns message/typing off: `add typing @GROUP` answers `ok off`, and C
       lists nobody over 6 s
    f  A restarted with the bound tuned to 2 (FZN_TUNE_GROUP_TYPING_MEMBERS,
       a faults build): a group of three answers `ok large`, and nothing is
       told

The words ride the line rounds (sec 1004's follow-ups, a few seconds a hop):
against a daemon that carries no word, a never lists A; against one that keeps
a word forever, c never forgets.

BOUNDED FROM INSIDE as live_soon.py is: one deadline, each daemon in its own
process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_events import subscriber  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0

# A HOP IS A FOLLOW-UP ROUND, at least 3 s apart (FZND_NEWS_ROUND_GAP_S); two
# hops and their talks, with room for a loaded machine.
TYPING_S = 20.0
JOIN_S = 60.0
LINE_S = 60.0
LINE_D_S = 30.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


def until(what, test, wait):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return time.monotonic() - began
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.25)


def typing(sock):
	"""The keys `list typing @chat` names, or None for an answer that is not one."""
	got = ask(sock, "list typing @chat").split()
	if got[:1] != ["ok"] or len(got) < 3:
		return None
	return got[3:]


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_typing.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50800, 4, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				started[who] = daemon(run, who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			card = ask(socks["b"], "get card bea")
			if not card.startswith("ok FZC1:"):
				raise failed("setup: get card answered %r" % card)
			for who, name in (("a", "ada"), ("c", "cyd")):
				got = ask(socks[who], "add contact bea " + card.split(" ", 1)[1].strip())
				if got.strip() != "ok " + keys["b"]:
					raise failed("setup: %s's add contact answered %r" % (who, got))
				until("setup: B never kept %s's request" % who.upper(),
				      lambda: ask(socks["b"], "grant request %s %s" % (keys[who], name)) == "ok", 30.0)
			for who in port:
				started[who].wait_for(HOSTS_RE, "%s holding a contact's host" % who.upper(),
				                      within=HOSTS_S)
			made = ask(socks["b"], "add group chat").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("setup: add group answered %r" % made)
			group = made[1]
			expect(socks["b"], "b", "add member chat ada", "ok")
			expect(socks["b"], "b", "add member chat cyd", "ok")
			for who in ("a", "c"):
				until("setup: %s never held the group" % who.upper(),
				      lambda: "chat," in ask(socks[who], "list group"), JOIN_S)
			# THE MEMBERS' HOSTS HAVE TALKED: each of A and C reads the other's line.
			expect(socks["a"], "a", "add message @chat out %s from_a" % ("a1" * 16), "ok")
			expect(socks["c"], "c", "add message @chat out %s from_c" % ("c1" * 16), "ok")
			until("setup: C never read A's line",
			      lambda: "from_a" in ask(socks["c"], "list message @chat"), LINE_S)
			until("setup: A never read C's line",
			      lambda: "from_c" in ask(socks["a"], "list message @chat"), LINE_S)
			# A's ROOT, which names it as a member: a fresh user's one host.
			a = keys["a"]
			heard_c = subscriber(socks["c"], "c's events")
			if heard_c.first != "ok events":
				raise failed("setup: get events answered %r" % heard_c.first)

			def say(state=""):
				got = ask(socks["a"], ("add typing @chat %s" % state).strip())
				if got not in ("ok said", "ok off", "ok large"):
					raise failed("A's add typing @chat answered %r" % got)
				return got

			# a: A TYPES.
			if say() != "ok said":
				raise failed("a: typing was not said")
			took = until("a: C never listed A typing", lambda: typing(socks["c"]) == [a], TYPING_S)
			print("livecheck: a: C lists A typing %.1f s after A said so" % took)
			try:
				until("a: B never listed A typing", lambda: typing(socks["b"]) == [a], TYPING_S)
			except failed as e:
				raise failed("%s; B's list is %r" % (e, ask(socks["b"], "list typing @chat")))
			if typing(socks["a"]) != []:
				raise failed("a: A's own list named A")
			want = "event typing %s" % group
			if want not in heard_c.lines_within(2.0):
				raise failed("a: C's subscriber was not told %r" % want)
			print("livecheck: a: B lists A too, C's subscriber is told, A's own list is empty")

			# b: STOPPED SHORT OF SENDING.
			if say("stopped") != "ok said":
				raise failed("b: stopped was not said")
			took = until("b: C still listed A typing after A stopped",
			             lambda: typing(socks["c"]) == [], TYPING_S)
			print("livecheck: b: A stopped, and C lists nobody %.1f s after" % took)

			# c: SAID ONCE AND NOT AGAIN: forgotten some 15 s after.
			if say() != "ok said":
				raise failed("c: typing was not said")
			until("c: C never listed A typing", lambda: typing(socks["c"]) == [a], TYPING_S)
			took = until("c: C still listed A typing 30 s on", lambda: typing(socks["c"]) == [], 30.0)
			if took < 12.0:
				raise failed("c: C forgot A typing after %.1f s, before the 15 s" % took)
			print("livecheck: c: C forgot A typing %.1f s after it first listed it" % took)

			# d: THE LINE COMES, and the typing is over with it.
			if say() != "ok said":
				raise failed("d: typing was not said")
			until("d: C never listed A typing", lambda: typing(socks["c"]) == [a], TYPING_S)
			expect(socks["a"], "a", "add message @chat out %s typed_line" % ("d1" * 16), "ok")
			# WELL INSIDE A TIMED ROUND: typing's rounds leave news its own
			# follow-ups, so the line is not held to the minute.
			took = until("d: C never read A's line",
			             lambda: "typed_line" in ask(socks["c"], "list message @chat"), LINE_D_S)
			if typing(socks["c"]) != []:
				raise failed("d: C still listed A typing once A's line was in")
			print("livecheck: d: A's line in at C after %.1f s, and A typing no more" % took)

			# e: A'S OWN CHOICE.
			expect(socks["a"], "a", "set setting host message/typing off", "ok")
			if say() != "ok off":
				raise failed("e: with message/typing off, add typing @chat did not answer ok off")
			time.sleep(6.0)
			if typing(socks["c"]) != []:
				raise failed("e: C listed A typing with A's message/typing off")
			expect(socks["a"], "a", "remove setting host message/typing", "ok")
			print("livecheck: e: off sends nothing to the group")

			# f: PAST THE BOUND, tuned down to 2 at A.
			started["a"].stop()
			os.environ["FZN_TUNE_GROUP_TYPING_MEMBERS"] = "2"
			try:
				started["a"] = daemon(run, "a-f", dirs["a"], socks["a"],
				                      extra=["--udp-port=" + port["a"]])
			finally:
				del os.environ["FZN_TUNE_GROUP_TYPING_MEMBERS"]
			if say() != "ok large":
				raise failed("f: a group of three past a bound of 2 was told")
			print("livecheck: f: a group past the bound answers ok large")
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			# WHO ASKED WHOM, AND WHO ANSWERED: the failure is one run in
			# several, so it says enough to chase.
			for who in sorted(started):
				lines = [l.rstrip()[:230] for l in started[who].log().splitlines()
				         if re.search(r"node/groups|node/round|did not answer|a round|contact pass", l)]
				print("livecheck: --- %s\n%s" % (who, "\n".join(lines[-160:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a member's typing reaches the group's other members, and ends")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
