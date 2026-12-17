#!/usr/bin/env python3
"""A call whose direct way goes while two people speak, sec 1875.

    python3 tool/live_call_path.py FUZZNETD_WITH_FAULTS

A is one person's device. B1 and B2 are another's, B1 relaying for its own.

    a  A calls B, who answers on B2; sound goes both ways, directly
    b  the way between A and B2 is cut, both directions, and nothing else is: the sound goes
       on through B1 within 15 s, both ways, in the same call
    c  a call where nobody makes a sound goes on, and is not taken for one cut off
    d  a seventh of it lost on every way: the relay is tried, is no better, and the call goes
       back to the direct way (sec 1880)
    e  a third of it lost on the direct way alone: the relay is tried and kept, and what is
       said comes through it whole

Every wait ends: 560 s for the whole, less for each. Daemons are ended by the script and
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

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("a", "b1", "b2")


def main(argv):
	if len(argv) != 2:
		print("usage: live_call_path.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(27800, 4, 130, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		mute = {k: os.path.join(scratch, "mute-" + k) for k in WHO}
		started = {}
		# THE DIRECT WAY ASKED AGAIN after this long by a relay, and not five minutes.
		os.environ["FZN_TUNE_SESSION_RELAY_S"] = "40"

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

		seq = {"a": 0, "b2": 0}

		def frames(who, call):
			"""How many this end has had of the other's: `ok TOTAL ...`."""
			said = ask(socks[who], "list frame " + call).split()
			return int(said[1]) if said[0] == "ok" else 0

		def speak(call):
			"""Each end a fiftieth of a second of sound, ten times a second or so."""
			for who in ("a", "b2"):
				seq[who] += 1
				ask(socks[who], "add frame %s 1 %d %d 0 1 c0ffee" % (call, seq[who], 20 * seq[who]))

		def heard_anew(call, within, what):
			"""Until both have had ten more frames, speaking all the while; how long it took."""
			had = {w: frames(w, call) for w in ("a", "b2")}
			began = time.monotonic()

			def more():
				speak(call)
				return all(frames(w, call) >= had[w] + 10 for w in had)

			until(what + " (A has had %d, B2 %d)" % (had["a"], had["b2"]), more, within, 0.1)
			return time.monotonic() - began

		def called():
			call = does("a", "add call bee audio").split()[1]
			until("B2 never rang", lambda: call in ask(socks["b2"], "list call"), 30.0)
			until("B2 could not answer", lambda: ask(socks["b2"], "set call %s answer" % call).startswith("ok"), 15.0)
			until("A never heard it was answered", lambda: re.search(call + r"\S* ?\S*up", ask(socks["a"], "list call")), 15.0)
			return call

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "path-" + who
				os.environ["FZN_FAULT_MUTE_FILE"] = mute[who]
				os.mkdir(dirs[who])
				if who != "b2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for who in ("a", "b1"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			does("b1", "set setting host relay/enabled 1")
			does("b1", "set setting estate routing/advertise 1")
			code = does("b1", "add invite delegable").split()[1]
			until("B2 never joined", lambda: ask(socks["b2"], "add join " + code).startswith("ok"), 20.0)
			until("B2 never joined", lambda: key("b2", 2) == key("b1", 2))
			until("B2 took no address", lambda: ask(socks["b2"], "set setting host net/address 127.0.0.1 " + port["b2"]) == "ok")
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b1", "get card bee").split(" ", 1)[1])
			does("a", "add contact bee " + path)
			a, b2 = key("a", 1), key("b2", 1)
			until("A's request never reached B1", lambda: a in ask(socks["b1"], "list request"))
			does("b1", "grant request %s ada" % a)
			until("A never learned of B2", lambda: b2 in ask(socks["a"], "list device bee"), 90.0)
			until("A never held both of B's to deliver to", lambda: re.search(
			      r"contact pass: .* 2 host\(s\) to deliver to", started["a"].log()), 130.0)
			until("B2 never knew A", lambda: a in ask(socks["b2"], "list contact"), 90.0)

			call = called()
			heard_anew(call, 20.0, "a: no sound both ways")
			print("livecheck: a: a call answered, its sound going both ways directly")

			with open(mute["a"], "w") as f:
				f.write(port["b2"])
			with open(mute["b2"], "w") as f:
				f.write(port["a"])
			took = heard_anew(call, 25.0, "b: with the direct way cut the sound did not go on")
			if "another way is looked for" not in started["a"].log() + started["b2"].log():
				raise failed("b: the sound went on, and neither says by another way")
			print("livecheck: b: the direct way cut, the sound went on through B1 after %.1f s" % took)
			does("a", "set call %s hangup" % call)

			for who in ("a", "b2"):
				os.unlink(mute[who])
			call = called()
			heard_anew(call, 25.0, "c: no sound both ways")
			time.sleep(20.0)
			for who in ("a", "b2"):
				if call not in ask(socks[who], "list call"):
					raise failed("c: twenty silent seconds ended the call at " + who)
			heard_anew(call, 10.0, "c: after twenty silent seconds nothing is heard")
			print("livecheck: c: twenty seconds with nobody speaking, and the call goes on")
			does("a", "set call %s hangup" % call)

			def lossy(percent, *ways):
				"""So much of what goes these ways, each WHO to WHOM, and of nothing else."""
				for who in WHO:
					to = ["%s:%d" % (port[b], percent) for a_, b in ways if a_ == who]
					with open(mute[who] + ".new", "w") as f:
						f.write(" ".join(to) or "1")
					os.rename(mute[who] + ".new", mute[who])

			def speaks_until(call, what, word, within):
				"""Twenty frames a second each way until A says `word`, said since now."""
				words = (word,) if isinstance(word, str) else word
				had = sum(started["a"].log().count(x) for x in words)
				until(what + ":\n" + "\n".join(x for x in started["a"].log().splitlines() if "a call with" in x)[-800:],
				      lambda: speak(call) or sum(started["a"].log().count(x) for x in words) > had, within, 0.04)

			# b LEFT THE SESSION BY THE RELAY, and c went by it: the direct way is asked in its time.
			until("d: the direct way was never asked again", lambda: "asked directly again" in started["a"].log() + started["b2"].log(), 90.0)
			time.sleep(5.0)
			lossy(15, ("a", "b2"), ("b2", "a"), ("a", "b1"), ("b1", "a"), ("b1", "b2"), ("b2", "b1"))
			call = called()
			# THE ASKS THEMSELVES MAY BE LOST, three of them one time in ten.
			speaks_until(call, "d: no relay was tried", "a relay is tried", 60.0)
			speaks_until(call, "d: a relay as bad was kept", ("goes back from its relay", "no relay took it"), 60.0)
			print("livecheck: d: a relay that loses as much is tried and left")
			does("a", "set call %s hangup" % call)

			lossy(34, ("a", "b2"), ("b2", "a"))
			call = called()
			speaks_until(call, "e: no relay was tried", "a relay is tried", 60.0)
			speaks_until(call, "e: a relay that loses nothing was not kept", "stays with its relay", 60.0)
			had = frames("b2", call)
			for _ in range(40):
				speak(call)
				time.sleep(0.04)
			time.sleep(0.5)
			if frames("b2", call) < had + 38:
				raise failed("e: by the relay B2 had %d of 40" % (frames("b2", call) - had))
			print("livecheck: e: one that loses nothing is kept, and what is said comes whole")
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who in ("a", "b2"):
				if who in started:
					print("\n".join(x for x in started[who].log().splitlines() if "session" in x)[-1500:], file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a call whose direct way goes: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
