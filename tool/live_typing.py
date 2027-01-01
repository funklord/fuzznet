#!/usr/bin/env python3
"""A contact told this user is typing, and only what this user chose to send: sec 1785.

Two stores over loopback, two users who are contacts, each host running throughout,
as live_call.py's. A's client says `add typing KEY` as a window does while its user
types to B.

    -  as the two become contacts, A, who asked, is told `event contact KEY`
       once B says yes (sec 2208)
    a  A types to B, said once though no session stands yet: B lists A typing
       within 3 s (`list typing`) and B's subscriber is told
       `event typing KEY`; A's own subscriber is told nothing of A's own saying
    b  A stops short of sending: B lists nobody typing within 3 s, and is told
    c  A types and says nothing more: B forgets it 15 s after the last it heard
       (FZN_NODE_MESSAGES_TYPING_HEARD_S), not before 13 s, and is told
    d  A types, then sends the line: B lists nobody typing once the line is in,
       without waiting out the 15 s
    e  A turns message/typing off: `add typing` answers `ok off` and B hears nothing
       over 4 s; B's conversation pinned on over it is told again; pinned off with
       the default back on, not
    f  B turns its own message/typing off, and still sees A typing: the setting
       is what B sends, not what B is shown (the holder, 2026-12-12)
    g  B is started again while A types, three times: B lists A within 8 s, with no
       session of its own left and A holding the old one (sec 2299)

Against a daemon that says nothing of a request answered, A is never told of
B's yes; against one that drops the typing word, a never lists A; against one that
keeps it forever, c never forgets; against one that reads its own off as the
other's, f fails.

BOUNDED FROM INSIDE as live_call.py is: one deadline, each daemon in its own process
group, and every daemon checked gone.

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

live_trim.DEADLINE = time.monotonic() + 300.0

WAIT = 20.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


def until(what, test, wait=WAIT):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.2)


def typing(sock):
	"""The keys `list typing` names, or None for an answer that is not one."""
	got = ask(sock, "list typing").split()
	if got[:1] != ["ok"] or len(got) < 3:
		return None
	return got[3:]


def told(sub, key, seconds):
	return "event typing " + key in sub.lines_within(seconds)


def main(argv):
	if len(argv) != 2:
		print("usage: live_typing.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50400, 4, 200, 2)
	port = {"a": str(base), "b": str(base + 1)}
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
			got = ask(socks["a"], "add contact bea " + card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["b"]:
				raise failed("setup: add contact answered %r" % got)
			# THE ASKER IS TOLD OF THE YES, sec 2208: A's window reads its contacts
			# again on `event contact KEY`, and said "waiting for them to answer" on.
			heard_a = subscriber(socks["a"], "a's events")
			if heard_a.first != "ok events":
				raise failed("setup: get events answered %r" % heard_a.first)
			until("setup: B never kept A's request",
			      lambda: ask(socks["b"], "grant request %s ada" % keys["a"]) == "ok", 30.0)
			for who in ("a", "b"):
				started[who].wait_for(HOSTS_RE, "%s holding the other's host" % who.upper(),
				                      within=HOSTS_S)
			a, b = keys["a"], keys["b"]
			yes = heard_a.lines_within(3.0).count("event contact " + b)
			if yes != 1:
				raise failed("setup: A's subscriber was told %d time(s) that B said yes" % yes)
			print("livecheck: setup: A's subscriber was told once that B said yes")
			heard_b = subscriber(socks["b"], "b's events")
			if heard_b.first != "ok events":
				raise failed("setup: get events answered %r" % heard_b.first)

			def say(state=""):
				got = ask(socks["a"], ("add typing %s %s" % (b, state)).strip())
				if got not in ("ok said", "ok asked", "ok off"):
					raise failed("A's add typing answered %r" % got)
				return got

			# a: A TYPES TO B, SAID ONCE. The first saying finds no session yet
			# and asks one; the node says the word once it stands, so B hears it
			# without A's client saying it again (fuzzypickles' 20261212T1357Z).
			began = time.monotonic()
			first = say()
			until("a: B never listed A typing, said once (%s)" % first, lambda: typing(socks["b"]) == [a], 3.0)
			print("livecheck: a: B lists A typing %.1f s after A said so once (%s)"
			      % (time.monotonic() - began, first))
			if not told(heard_b, a, 3.0):
				raise failed("a: B's subscriber was not told `event typing %s`" % a)
			if [ln for ln in heard_a.lines_within(1.0) if ln.startswith("event typing")]:
				raise failed("a: A's own subscriber was told of A's own typing")
			print("livecheck: a: B's subscriber told; A's own told nothing of its own saying")

			# b: STOPPED SHORT OF SENDING.
			if say("stopped") != "ok said":
				raise failed("b: stopped was not said")
			until("b: B still listed A typing 3 s after A stopped", lambda: typing(socks["b"]) == [], 3.0)
			if not told(heard_b, a, 2.0):
				raise failed("b: B's subscriber was not told A stopped")
			print("livecheck: b: A stopped, and B lists nobody typing")

			# c: SAID ONCE AND NOT AGAIN: forgotten 15 s after.
			if say() != "ok said":
				raise failed("c: typing was not said")
			began = time.monotonic()
			until("c: B never listed A typing", lambda: typing(socks["b"]) == [a], 3.0)
			until("c: B still listed A typing 20 s after the last it heard",
			      lambda: typing(socks["b"]) == [], 20.0)
			took = time.monotonic() - began
			if took < 13.0:
				raise failed("c: B forgot A typing after %.1f s, before the 15 s" % took)
			print("livecheck: c: B forgot A typing %.1f s after the last it heard" % took)
			heard_b.lines_within(0.5)

			# d: THE LINE COMES, and the typing is over with it.
			if say() != "ok said":
				raise failed("d: typing was not said")
			until("d: B never listed A typing", lambda: typing(socks["b"]) == [a], 3.0)
			began = time.monotonic()
			expect(socks["a"], "a", "add message %s out %s typed%%20line" % (b, "d1" * 16), "ok")
			until("d: B never held A's line",
			      lambda: ("d1" * 16) in ask(socks["b"], "list message " + a), 12.0)
			if typing(socks["b"]) != []:
				raise failed("d: B still listed A typing once A's line was in")
			print("livecheck: d: A's line in at B after %.1f s, and A typing no more"
			      % (time.monotonic() - began))

			# e: A'S OWN CHOICE, three ways (sec 1269's shape).
			expect(socks["a"], "a", "set setting host message/typing off", "ok")
			if say() != "ok off":
				raise failed("e: with message/typing off, add typing did not answer ok off")
			time.sleep(4.0)
			if typing(socks["b"]) != []:
				raise failed("e: B listed A typing with A's message/typing off")
			pin = "message/typing/" + b[:48]
			expect(socks["a"], "a", "set setting host %s on" % pin, "ok")
			if say() != "ok said":
				raise failed("e: B's conversation pinned on was not told")
			until("e: B never listed A typing, pinned on", lambda: typing(socks["b"]) == [a], 3.0)
			say("stopped")
			until("e: B still listed A typing after it stopped", lambda: typing(socks["b"]) == [], 3.0)
			expect(socks["a"], "a", "remove setting host message/typing", "ok")
			expect(socks["a"], "a", "set setting host %s off" % pin, "ok")
			if say() != "ok off":
				raise failed("e: B's conversation pinned off was told with the default on")
			expect(socks["a"], "a", "remove setting host %s" % pin, "ok")
			print("livecheck: e: off sends nothing; one conversation pinned on over it, or off "
			      "under the default, holds")

			# f: B'S OWN OFF IS WHAT B SENDS: B still sees A.
			expect(socks["b"], "b", "set setting host message/typing off", "ok")
			if say() != "ok said":
				raise failed("f: typing was not said")
			until("f: B with its own typing off never listed A typing",
			      lambda: typing(socks["b"]) == [a], 3.0)
			if ask(socks["b"], "add typing %s" % a) != "ok off":
				raise failed("f: B with message/typing off sent its own typing")
			print("livecheck: f: B sends nothing of its own and still sees A typing")

			# g: B STARTED AGAIN holds no session, sec 2299, and hears A all the same. THE
			# SESSION SPOKEN IN JUST BEFORE, so that A has no cause of its own to doubt it.
			took = []
			for _ in range(3):
				say()
				started["b"].stop()
				started["b"] = daemon(run, "b", dirs["b"], socks["b"], extra=["--udp-port=" + port["b"]])
				until("g: B never answered", lambda: ask(socks["b"], "status").startswith("ok "), 30.0)
				began, said_at = time.monotonic(), 0.0
				while typing(socks["b"]) != [a]:
					if time.monotonic() - began > 8.0:
						raise failed("g: B, started again, did not see A typing in 8 s, said each second")
					if time.monotonic() - said_at >= 1.0:
						said_at = time.monotonic()
						say()
					time.sleep(0.05)
				took.append(time.monotonic() - began)
			print("livecheck: g: B started again sees A typing after %s s" % ", ".join("%.1f" % t for t in took))
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in ("a", "b"):
				if who in started:
					started[who].stop()
	print("livecheck: typing told to a contact, forgotten, and sent only as this user chose")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
