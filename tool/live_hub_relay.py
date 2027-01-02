#!/usr/bin/env python3
"""Two friends who cannot reach each other, by a machine of neither that both are paired to.

    python3 tool/live_hub_relay.py FUZZNETD_WITH_FAULTS

A and B have a device each, and no datagram passes between the two. C is a host of another
estate, a rented one say, that each of them took a card of (`--accept`, without `--join`) and
asks each round (`--pull-from`). It is nobody's contact, and it relays.

    a  A calls B by C, and it goes on by C for longer than who carries is judged again: nothing
       of it is let go of, and each hears the other all the while, sec 2460

Every wait ends: 240 s for the whole, less for each. Daemons are ended by the script and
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

live_trim.DEADLINE = time.monotonic() + 240.0
WHO = ("a", "b", "c")
NO_LONGER = re.compile(r"goes through [0-9a-f]{8} no longer: .*")


def main(argv):
	if len(argv) != 2:
		print("usage: live_hub_relay.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50600, 3, 130, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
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

		def frames(who, call):
			said = ask(socks[who], "list frame " + call).split()
			return int(said[1]) if said[0] == "ok" else 0

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			extra = {"c": []}
			for who in "ab":
				prekey = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["c"], "--pair=" + prekey], None)
				hub = command(run, ["--fuzznet-dir=" + dirs[who], "--accept=" + card], None)
				extra[who] = ["--pull-from", hub, "127.0.0.1", port["c"]]
			mute = {k: os.path.join(scratch, "mute-" + k) for k in WHO}
			for who in "cab":
				os.environ["FZN_MACHINE_ID"] = "hub-" + who
				os.environ["FZN_FAULT_MUTE_FILE"] = mute[who]
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]] + extra[who])
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			does("c", "set setting host relay/enabled 1")
			key = {k: does(k, "get identity").split()[1] for k in WHO}

			path = os.path.join(scratch, "card-b")
			with open(path, "w") as f:
				f.write(does("b", "get card b").split(" ", 1)[1])
			does("a", "add contact b " + path)
			until("A's request never reached B", lambda: key["a"] in ask(socks["b"], "list request"))
			does("b", "grant request %s a" % key["a"])
			until("A never learned of B's device", lambda: key["b"] in ask(socks["a"], "list device b"), 90.0)
			for who, to in (("a", "b"), ("b", "a")):
				with open(mute[who], "w") as f:
					f.write(port[to])

			call = does("a", "add call b audio").split()[1]
			until("a: B never rang", lambda: call in ask(socks["b"], "list call"), 60.0)
			until("a: B could not answer", lambda: ask(socks["b"], "set call %s answer" % call).startswith("ok"), 15.0)
			until("a: A never heard it was answered", lambda: re.search(call + r"\S* ?\S*up", ask(socks["a"], "list call")), 20.0)
			seq = [0]

			def speak():
				seq[0] += 1
				for who in "ab":
					ask(socks[who], "add frame %s 1 %d %d 0 1 c0ffee" % (call, seq[0], 20 * seq[0]))

			def both():
				speak()
				return frames("a", call) >= 10 and frames("b", call) >= 10

			until("a: no sound both ways by C", both, 40.0, 0.1)
			# FOUR TIMES WHAT LIES BETWEEN TWO JUDGINGS, each end's longest silence kept.
			had, since, longest = {"a": 0, "b": 0}, {}, {"a": 0.0, "b": 0.0}
			began = time.monotonic()
			while time.monotonic() < began + 21.0:
				speak()
				for who in "ab":
					n, now = frames(who, call), time.monotonic()
					longest[who] = max(longest[who], now - since.get(who, now))
					if n != had[who] or who not in since:
						had[who], since[who] = n, now
				time.sleep(0.1)
			for who in "ab":
				gone = NO_LONGER.search(started[who].log())
				if gone:
					raise failed("a: a machine both are paired to carries no call of theirs: at %s, %s" % (who, gone.group(0)))
				if longest[who] > 4.0:
					raise failed("a: %s heard nothing for %.1f s of a call carried" % (who, longest[who]))
			if "a session of %s relayed to %s" % (key["a"][:8], key["b"][:8]) not in started["c"].log():
				raise failed("a: a call held, and C says nothing of carrying it")
			print("livecheck: a: a call by a machine of another estate, heard each way with %.1f s of silence at the most"
			      % max(longest.values()))
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who in started:
				print("%s:\n%s" % (who, "\n".join(x for x in started[who].log().splitlines()
				                                  if "session" in x or "call" in x or "relay" in x)[-2500:]), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: carried by a machine of another estate: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
