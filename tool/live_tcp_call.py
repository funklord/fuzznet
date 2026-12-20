#!/usr/bin/env python3
"""A call with a device whose network lets no UDP out, sec 1898.

    python3 tool/live_tcp_call.py FUZZNETD_WITH_FAULTS

A is one person's device. B1 and B2 are another's, B1 at home with a `net/tcp`, relaying for
its own; B2 the phone, on a network that lets no UDP out: what it sends to either's UDP port
is dropped, and theirs to its.

    a  B2 reaches B1 over TCP by itself, though no round between them is answered over UDP
    b  a line B2 writes to A arrives, and one of A's arrives at B2
    c  A calls B, B2 rings and answers, and sound goes both ways, through B1
    d  B2 calls A, the same

Every wait ends: 400 s for the whole, less for each. Daemons are ended by the script and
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

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("a", "b1", "b2")


def main(argv):
	if len(argv) != 2:
		print("usage: live_tcp_call.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(48000, 4, 130, 4)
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

		def called(by, to, name):
			call = does(by, "add call %s audio" % name).split()[1]
			until("%s never rang" % to, lambda: call in ask(socks[to], "list call"), 45.0)
			until("%s could not answer" % to, lambda: ask(socks[to], "set call %s answer" % call).startswith("ok"), 15.0)
			until("%s never heard it was answered" % by, lambda: re.search(call + r"\S* ?\S*up", ask(socks[by], "list call")), 20.0)
			return call

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "tcpcall-" + who
				os.environ["FZN_FAULT_MUTE_FILE"] = mute[who]
				os.mkdir(dirs[who])
				if who != "b2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for who in ("a", "b1"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			does("b1", "set setting host relay/enabled 1")
			does("b1", "set setting estate routing/advertise 1")
			does("b1", "set setting host net/tcp %d" % (base + 3))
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

			until("B2 never learned B1's TCP port",
			      lambda: ask(socks["b2"], "get setting host=%s net/tcp" % key("b1", 1)).strip().endswith(str(base + 3)), 60.0)
			# NO UDP IN OR OUT OF B2'S NETWORK. What goes by B1's TCP port is none.
			for who, to in (("b2", ("a", "b1")), ("a", ("b2",)), ("b1", ("b2",))):
				with open(mute[who], "w") as f:
					f.write(" ".join(port[t] for t in to))
			until("a: B2 never took to TCP", lambda: "is reached over TCP at 127.0.0.1 %d" % (base + 3) in started["b2"].log(), 150.0)
			print("livecheck: a: with no UDP let out, B2 reaches B1 over TCP")

			does("b2", "add message ada out %s from-the-hotel" % ("b7" * 16))
			until("b: what B2 wrote never came to A", lambda: "from-the-hotel" in ask(socks["a"], "list message bee"), 150.0)
			does("a", "add message bee out %s how-is-it" % ("a7" * 16))
			until("b: what A wrote never came to B2", lambda: "how-is-it" in ask(socks["b2"], "list message ada"), 150.0)
			print("livecheck: b: a line each way, through B1")

			call = called("a", "b2", "bee")
			heard_anew(call, 30.0, "c: no sound both ways")
			print("livecheck: c: A called, B2 answered, and each heard the other")
			does("a", "set call %s hangup" % call)
			time.sleep(3.0)
			call = called("b2", "a", "ada")
			heard_anew(call, 30.0, "d: no sound both ways")
			print("livecheck: d: B2 called, A answered, and each heard the other")
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who in ("a", "b2"):
				if who in started:
					print("\n".join(x for x in started[who].log().splitlines() if "session" in x or "call" in x or "node/tcp" in x)[-2500:], file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a call with a device whose network lets no UDP out: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
