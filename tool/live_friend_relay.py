#!/usr/bin/env python3
"""Two friends who cannot reach each other, carried between by a friend of both, sec 1905.

    python3 tool/live_friend_relay.py FUZZNETD_WITH_FAULTS

A and B have a device each and nothing more, and no datagram passes between the two. C knows
them both, has a machine each of them reaches, and relays.

    a  what A writes to B arrives, and what B writes to A
    b  A calls B, who answers, and each hears the other; and B calls A
    c  D, a friend of A's who relays as well and does not know B, was asked, and is told
       nothing of whom: what it was asked names no key of B's
    e  a group of A and B alone, and a line each way in it, by C, who learns of no group
    d  C told to carry nothing between its contacts, a line no longer arrives; let again, it
       does
    f  while a call it carries is on, C is told so, or has A for no contact, or A and B let no
       friend carry or have C for no contact: the call is carried no longer, sec 2460

Every wait ends: 880 s for the whole, less for each. Daemons are ended by the script and
die with it.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 880.0
WHO = ("a", "b", "c", "d")


def main(argv):
	if len(argv) != 2:
		print("usage: live_friend_relay.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50000, 4, 130, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		mute = {k: os.path.join(scratch, "mute-" + k) for k in WHO}
		started = {}

		def until(what, test, within=60.0, every=0.25):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def key(who, at):
			return does(who, "get identity").split()[at]

		seq = {"a": 0, "b": 0}

		def frames(who, call):
			"""How many this end has had of the other's: `ok TOTAL ...`."""
			said = ask(socks[who], "list frame " + call).split()
			return int(said[1]) if said[0] == "ok" else 0

		def speak(call):
			"""Each end a fiftieth of a second of sound, ten times a second or so."""
			for who in ("a", "b"):
				seq[who] += 1
				ask(socks[who], "add frame %s 1 %d %d 0 1 c0ffee" % (call, seq[who], 20 * seq[who]))

		def heard_anew(call, within, what):
			"""Until both have had ten more frames, speaking all the while; how long it took."""
			had = {w: frames(w, call) for w in ("a", "b")}
			began = time.monotonic()

			def more():
				speak(call)
				return all(frames(w, call) >= had[w] + 10 for w in had)

			until(what + " (A has had %d, B %d)" % (had["a"], had["b"]), more, within, 0.1)
			return time.monotonic() - began

		def called(by, to, name):
			call = does(by, "add call %s audio" % name).split()[1]
			until("%s never rang" % to, lambda: call in ask(socks[to], "list call"), 45.0)
			until("%s could not answer" % to, lambda: ask(socks[to], "set call %s answer" % call).startswith("ok"), 15.0)
			until("%s never heard it was answered" % by, lambda: re.search(call + r"\S* ?\S*up", ask(socks[by], "list call")), 20.0)
			return call

		try:
			os.environ["FZN_TUNE_FRIEND_AGAIN_S"] = "20"
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "friend-" + who
				os.environ["FZN_FAULT_MUTE_FILE"] = mute[who]
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			for who in "cd":
				does(who, "set setting host relay/enabled 1")

			def friends(one, other):
				path = os.path.join(scratch, "card-" + other)
				with open(path, "w") as f:
					f.write(does(other, "get card " + other).split(" ", 1)[1])
				does(one, "add contact %s %s" % (other, path))
				mine = key(one, 1)
				until("%s's request never reached %s" % (one, other), lambda: mine in ask(socks[other], "list request"))
				does(other, "grant request %s %s" % (mine, one))
				until("%s never learned of %s's device" % (one, other), lambda: key(other, 1) in ask(socks[one], "list device " + other), 90.0)

			for one, other in (("a", "b"), ("a", "c"), ("b", "c"), ("a", "d")):
				friends(one, other)
			ids = iter("%032x" % (0xabc000 + i) for i in range(50))

			def writes(one, other, word, within=150.0):
				does(one, "add message %s out %s %s" % (other, next(ids), word))
				until("%s's %s never came to %s:\n%s" % (one, word, other, "\n".join(
				      x[-200:] for x in started[one].log().splitlines() if "relay" in x or "friend" in x)[-1500:]),
				      lambda: word in ask(socks[other], "list message " + one), within)

			writes("a", "b", "while-it-works", 60.0)
			for who, to in (("a", "b"), ("b", "a")):
				with open(mute[who], "w") as f:
					f.write(port[to])
			writes("a", "b", "by-a-friend")
			writes("b", "a", "and-back")
			for who in "ab":
				if "is carried to by a friend's host, " + key("c", 1)[:8] not in started[who].log():
					raise failed("a: %s's line arrived, and not by C" % who)
			print("livecheck: a: no datagram between them, a line each way by a friend of both")

			for by, to in (("a", "b"), ("b", "a")):
				call = called(by, to, to)
				heard_anew(call, 40.0, "b: no sound both ways when %s calls" % by)
				does(by, "set call %s hangup" % call)
				time.sleep(3.0)
			print("livecheck: b: a call each way, and each heard the other")

			until("c: D was never asked", lambda: "friend(s) asked whether they carry" in started["a"].log(), 30.0)
			if key("b", 1)[:8] in started["d"].log() or key("b", 1) in started["d"].log():
				raise failed("c: D, who does not know B, was told of B")
			print("livecheck: c: a friend who does not know B was told nothing of B")

			does("c", "set setting host relay/between-contacts off")
			time.sleep(2.0)
			does("a", "add message b out %s held-back" % next(ids))
			time.sleep(75.0)
			if "held-back" in ask(socks["b"], "list message a"):
				raise failed("d: C carries nothing between its contacts, and did")
			if "carries nothing between its user's contacts" not in started["c"].log():
				raise failed("d: the line waits, and not by C's word")
			does("c", "set setting host relay/between-contacts on")
			until("d: C let it again and it never came", lambda: "held-back" in ask(socks["b"], "list message a"), 150.0)
			print("livecheck: d: C carries between its contacts only while its user lets it")

			# WHAT A ROUND ASKS goes by C as well, sec 1908: a group C knows nothing of.
			does("b", "add group ours")
			does("b", "add member ours a")
			began = time.monotonic()
			until("e: A never held the group B put it in", lambda: "ours," in ask(socks["a"], "list group"), 200.0)
			for one, other in (("b", "a"), ("a", "b")):
				does(one, "add message @ours out %s %s-to-all" % (next(ids), one))
				until("e: %s's line in the group never came to %s" % (one, other),
				      lambda: one + "-to-all" in ask(socks[other], "list message @ours"), 150.0)
			if "ours," in ask(socks["c"], "list group"):
				raise failed("e: C, who is not in the group, holds it")
			print("livecheck: e: a group of the two alone and a line each way, by C, in %.0f s" % (time.monotonic() - began))

			def stops(call, why):
				"""Until neither end has had a frame for ten seconds, both speaking all the while."""
				had, since = {}, time.monotonic()
				end = since + 60.0
				while time.monotonic() - since < 10.0:
					if time.monotonic() > end:
						raise failed("f: %s, and the call is carried still" % why)
					speak(call)
					now = {w: frames(w, call) for w in ("a", "b")}
					if now != had:
						had, since = now, time.monotonic()
					time.sleep(0.1)

			with open(os.path.join(scratch, "card-a"), "w") as f:
				f.write(does("a", "get card a").split(" ", 1)[1])
			for who, order, back, why in (
			                ("c", "set setting host relay/between-contacts off", "set setting host relay/between-contacts on",
			                 "C was told to carry nothing between its contacts"),
			                ("ab", "set setting host relay/by-friends off", "set setting host relay/by-friends on",
			                 "A and B let no friend carry"),
			                ("c", "remove contact a", "add contact a " + os.path.join(scratch, "card-a"), "C has A for no contact"),
			                ("ab", "remove contact c", None, "A and B have C for no contact")):
				call = called("a", "b", "b")
				heard_anew(call, 60.0, "f: no sound both ways before C's word")
				for k in who:
					does(k, order)
				stops(call, why)
				ask(socks["a"], "set call %s hangup" % call)
				ask(socks["b"], "set call %s hangup" % call)
				until("f: the call never ended", lambda: call not in ask(socks["a"], "list call") + ask(socks["b"], "list call"), 60.0)
				if back:
					for k in who:
						does(k, back)
					writes("a", "b", "let-again-" + who)
				print("livecheck: f: %s: the call it carried stopped" % why)
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who in ("a", "b", "c"):
				if who in started:
					print("\n".join(x for x in started[who].log().splitlines() if "session" in x or "call" in x or "relay" in x)[-2500:], file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: carried between by a friend of both: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
