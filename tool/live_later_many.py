#!/usr/bin/env python3
"""A line whose time has come goes from one device, however many there are: sec 2213.

Fifteen stores over loopback, one person's devices: a root and fourteen joined to it, in a group
of that person's own. A line is written for a time on one of them, and it and all but the three of
the highest keys are switched off before then. The twelve lowest keys had a turn each, off or
not, and the rest one together, so the three sent it at the same moment. Run against `make
fuzznetd-faults`' daemon, whose rounds and graces are made short.

    a  of the three that are there one sends it, and before the twelve that are off have
       each had a turn
    b  what one of the three writes reaches the other two in seconds, though a round asks more
       that are off than are there: each of those was waited for in turn first, sec 2234

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline, each
daemon in its own process group, and every daemon checked gone.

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
MEMBERS = 14
STAY = 3
OFF_S = 45
SOON_S = 10.0
LINE = "%032x" % 7
TUNES = {"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_LATER_GRACE_MS": "6000", "FZN_TUNE_BACK_HEAR_MS": "8000",
         "FZN_TUNE_LATELY_MS": "30000", "FZN_TUNE_LATELY_READ_MS": "1000"}
SENT_RE = re.compile(r"line\(s\) written for a time sent, ")


def main(argv):
	if len(argv) != 2:
		print("usage: live_later_many.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update(TUNES)
	who = ["r"] + ["m%02d" % i for i in range(MEMBERS)]
	base = free_slot(43000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, keys = {}, {}

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def senders(ks):
			return [k for k in ks if SENT_RE.search(started[k].log())]

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in who[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				extra = ["--udp-port=%d" % port[k]]
				if k != "r":
					extra += ["--root-at", "127.0.0.1", str(port["r"])]
				os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
				started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)
			for k in who:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 60.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
			keys["r"] = ask(socks["r"], "get identity").split()[1]
			order = sorted(who, key=lambda k: keys[k])
			stay, go = order[-STAY:], order[:-STAY]
			writer = go[0]
			crew = ask(socks[writer], "add group crew").split()[1]
			until(lambda: "a device never held the group: %r" % [k for k in who if crew not in ask(socks[k], "list group")],
			      lambda: all(crew in ask(socks[k], "list group") for k in who), 90.0)
			until("one that stays never heard every other",
			      lambda: all("-" not in [w.split(",")[1] for w in ask(socks[k], "list sibling").split()[3:]] for k in stay), 90.0)
			due = int((time.time() + 25 + OFF_S) * 1000)
			said = ask(socks[writer], "add message @%s out %s later %d theline" % (crew, LINE, due))
			if not said.startswith("ok"):
				raise failed("%s would not take the line: %r" % (writer, said))
			until(lambda: "the line waiting never reached each that stays: %r"
			      % [ask(socks[k], "list message later 0")[:200] for k in stay],
			      lambda: all("theline" in ask(socks[k], "list message later 0") for k in stay), 25.0)
			for k in go:
				started[k].stop()

			# a: one of the three, and soon.
			until("a: the line's time came and none of the three sent it", lambda: senders(stay),
			      due / 1000.0 - time.time() + 110.0)
			took = time.time() - due / 1000.0
			time.sleep(20.0)
			did = senders(stay)
			if len(did) != 1:
				raise failed("a: %d of the %d devices that are there sent the line, %.0f s after its time" % (len(did), STAY, took))
			if took > 40.0:
				raise failed("a: it went %.0f s after its time, a turn of each that is off passed first" % took)
			print("livecheck: a: of %d devices, %d off, one sent the line, %.0f s after its time" % (len(who), len(go), took))

			# b: THE BEST OF THREE, so that a machine at its limit once is not the measure.
			best = []
			for i in range(3):
				text = "soon%d" % i
				said = ask(socks[stay[0]], "add message @%s out %032x %s" % (crew, 0x51 + i, text))
				if not said.startswith("ok"):
					raise failed("b: %s would not take a line: %r" % (stay[0], said))
				began = time.monotonic()
				until("b: a line of one that is there never reached the other two",
				      lambda: all(text in ask(socks[k], "list message @%s" % crew) for k in stay[1:]), 90.0)
				best.append(time.monotonic() - began)
				time.sleep(3.0)
			if min(best) > SOON_S:
				raise failed("b: with %d of %d devices off a line took %s s to reach the others"
				             % (len(go), len(who), ", ".join("%.0f" % b for b in best)))
			print("livecheck: b: a line with the others in %s s, %d of %d devices off"
			      % (", ".join("%.0f" % b for b in best), len(go), len(who)))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-4:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a line whose time has come goes from one device, however many there are")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
