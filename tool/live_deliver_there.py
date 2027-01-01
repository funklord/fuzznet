#!/usr/bin/env python3
"""A line to a contact goes to the device of theirs that is there, sec 2235.

A, and its contact B: a root and MEMBERS more hosts, all heard by A, and then all but one switched
off, the one A came to last in its order. Rounds of 3 s. Run against `make fuzznetd-faults`'
daemon.

    a  a line of A's is delivered in seconds: A tried B's hosts in the order it keeps them,
       3 s for each that was off, and never more than the first eight
       And of the three after it the middle one within KNOWN_S: who is off is tried
       after who is there, and not waited for first
    b  so is the first line of an A started again
    c  the last of them switched off too, no round of A's takes ROUND_LONG_S: one found
       silent by one question of a round is not waited for by the next

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline, each
daemon in its own process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 480.0
MEMBERS = 11
# Three waits of 3 s and a turn or two: 8.0 s or 10.8 s, by where in a round the line is written.
SOON_S = 12.0
KNOWN_S = 2.9
ROUND_LONG_S = 8.5
ROUND_END_RE = re.compile(r"a round's end, (\d+) ms")


def main(argv):
	if len(argv) != 2:
		print("usage: live_deliver_there.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	who = ["a", "b"] + ["m%02d" % i for i in range(MEMBERS)]
	base = free_slot(43000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, prekeys = {}, {}

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def up(k, tag):
			extra = ["--udp-port=%d" % port[k]]
			if k[0] == "m":
				extra += ["--root-at", "127.0.0.1", str(port["b"])]
			os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
			started[k] = daemon(run, tag, dirs[k], socks[k], extra=extra)
			until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 60.0)

		def held():
			"""The key16 of each of B's hosts A holds, in its order."""
			words = ask(socks["a"], "list device bea").split()
			return words[3:] if words[:1] == ["ok"] else []

		def line(n, tag):
			text = "line%d" % n
			said = ask(socks["a"], "add message bea out %032x %s" % (0x100 + n, text))
			if not said.startswith("ok"):
				raise failed("%s: a line would not be written: %r" % (tag, said))
			began = time.monotonic()
			until(lambda: "%s: a line never came to the one device of 12 that is there" % tag,
			      lambda: text in ask(socks[stays], "list message ann"), 100.0)
			took = time.monotonic() - began
			print("livecheck: %s: a line at the one device of 12 that is there in %.1f s" % (tag, took))
			if took > SOON_S:
				raise failed("%s: a line took %.0f s to the one device of 12 that is there" % (tag, took))
			return took

		try:
			for k in who:
				os.mkdir(dirs[k])
				if k in ("a", "b"):
					command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				prekeys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				if k[0] == "m":
					card = command(run, ["--fuzznet-dir=" + dirs["b"], "--pair=" + prekeys[k], "--delegable"], None)
					command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in ("a", "b"):
				up(k, k)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
				expect(socks[k], k, "set setting estate routing/advertise 1", "ok")
			for k in who[2:]:
				up(k, k)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
			for me, them, name in (("b", "a", "ann"), ("a", "b", "bea")):
				expect(socks[me], me, "add contact %s %s" % (name, prekeys[them][4:68]), "ok")
			for me, them, name, called in (("b", "a", "ann", "bea"), ("a", "b", "bea", "ann")):
				card = ask(socks[me], "grant share %s %s" % (name, prekeys[them]))
				if not card.startswith("ok "):
					raise failed("grant share answered %r" % card)
				path = os.path.join(scratch, "card-" + me)
				with open(path, "w") as f:
					f.write(card.split(" ", 1)[1])
				expect(socks[them], them, "add received %s 127.0.0.1 %d %s" % (called, port[me], path), "ok")
			until(lambda: "A holds %d of B's 12 hosts" % len(held()), lambda: len(held()) == MEMBERS + 1, 90.0)
			time.sleep(12.0)
			order = held()
			mine = {prekeys[k][4:20]: k for k in who[1:]}
			names = [next((mine[p] for p in mine if p[:8] in w), "?") for w in order]
			stays = [k for k in names if k[0] == "m"][-1]
			print("livecheck: in the order %s; %s stays" % (" ".join(names), stays))
			for k in who[1:]:
				if k != stays:
					started[k].stop()
			time.sleep(4.0)

			# a, b
			line(0, "a")
			known = sorted(line(n, "a") for n in (1, 2, 3))
			if known[1] > KNOWN_S:
				raise failed("a: with who is off known, lines took %s s" % " ".join("%.1f" % t for t in known))
			started["a"].stop()
			up("a", "a-again")
			line(4, "b")

			# c
			time.sleep(6.0)
			started[stays].stop()
			had = len(ROUND_END_RE.findall(started["a"].log()))
			ask(socks["a"], "add message bea out %032x nobody" % 0x200)
			until("c: A ended no three rounds", lambda: len(ROUND_END_RE.findall(started["a"].log())) >= had + 3, 150.0)
			longest = max(int(ms) for ms in ROUND_END_RE.findall(started["a"].log())[had:]) / 1000.0
			print("livecheck: c: with all twelve off, A's longest round took %.1f s" % longest)
			if longest > ROUND_LONG_S:
				raise failed("c: a round of A's took %.0f s with all of B's devices off" % longest)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			print("\n".join(l[:200] for l in started["a"].log().splitlines()[-3:]))
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a line to a contact goes to the device of theirs that is there")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
