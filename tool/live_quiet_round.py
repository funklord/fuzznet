#!/usr/bin/env python3
"""A round with nothing to do asks for nothing, sec 1882.

    a  R makes `lamp` and A, a member, reads it
    b  with A away R sets it eight times and starts again, whose trim lets the
       older values go: A comes back, is listed their ids, asks for each once
       and is answered nothing
    c  the rounds after that ask for none of them, and say nothing applied
    d  a value set on R then still reaches A

Before sec 1882 c asked for every one of them each round, for good: 8 to 18 s
of every minute on a host of five whose records had been trimmed for a month.

Needs the faults build: `make fuzznetd-faults`, then this with
faults/fuzznetd. BOUNDED FROM INSIDE as live_objects.py is: one deadline,
each daemon in its own process group, and every daemon checked gone.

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

live_trim.DEADLINE = time.monotonic() + 280.0

PASS = re.compile(r"reconcile pass: (\d+) peer\(s\), \d+ of another estate passed over, (\d+) lacked, (\d+) applied, "
                  r".*; (\d+) object\(s\) already replaced here, (\d+) record\(s\) listed there and gone")


def main(argv):
	if len(argv) != 2:
		print("usage: live_quiet_round.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(44100, 4, 500, 2)
	port = {"r": str(base), "a": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		os.environ["FZN_TUNE_PULL_EVERY"] = "6"

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(who, line, test, what, wait):
			until = time.monotonic() + wait
			while True:
				got = said(who, line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got, what))
				time.sleep(0.2)

		try:
			os.mkdir(dirs["r"])
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			up("r", "r")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			os.mkdir(dirs["a"])
			up("a", "a")
			got = said("a", "get prekey").split()
			card = said("r", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("r: add peer answered %r" % card)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			pid = started["a"].proc.pid
			if not said("a", "add join " + path).startswith("ok"):
				raise failed("a: add join did not take")
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said("a", "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			if started["a"].proc.pid != pid:
				raise failed("a: did not start again in place")
			polled("a", "list capability", lambda g: "member,1,1,0" in g.split()[2:],
			       "not a member", 60.0)
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			expect(socks["r"], "r", "add object lamp on off", "ok")
			polled("a", "get object lamp", lambda g: g == "ok - 0 - on|off",
			       "without R's object", 70.0)
			print("livecheck: a: R made an object and A reads it")

			# b: eight values A never sees, seven of them let go at R's start.
			started["a"].stop()
			for k in range(8):
				expect(socks["r"], "r", "set object lamp " + ("on" if k % 2 else "off"), "ok")
				time.sleep(1.1)
			started["r"].stop()
			up("r", "r2")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			polled("r", "list record under list/object-value/lamp",
			       lambda g: len(g.split()[4:]) == 1, "not its newest value alone", 30.0)
			up("a", "a2")
			polled("a", "get object lamp", lambda g: g.startswith("ok on "),
			       "not R's newest value", 70.0)

			def passes():
				return [[int(n) for n in m] for m in PASS.findall(started["a"].log())
				        if int(m[0]) > 0]

			until = time.monotonic() + 60.0
			while not any(p[4] for p in passes()):
				if time.monotonic() > until:
					raise failed("b: A was listed nothing R had let go: %r" % passes())
				time.sleep(0.2)
			first = [i for i, p in enumerate(passes()) if p[4]][0]
			if passes()[first][4] < 7:
				raise failed("b: A asked for %r, not the seven let go" % passes()[first])
			print("livecheck: b: A asked once for the %d R had let go" % passes()[first][4])

			# c: three rounds more.
			until = time.monotonic() + 60.0
			while len(passes()) < first + 4:
				if time.monotonic() > until:
					raise failed("c: only %d passes: %r" % (len(passes()), passes()))
				time.sleep(0.2)
			later = passes()[first + 1:]
			if any(p[4] for p in later):
				raise failed("c: A asked again for what R has no longer: %r" % later)
			if later[-1][1:4] != [0, 0, 0]:
				raise failed("c: a quiet round still lacked, applied or replaced: %r" % later)
			print("livecheck: c: %d rounds since asked for none of them" % len(later))

			# d: and what is new still comes.
			expect(socks["r"], "r", "set object lamp off", "ok")
			polled("a", "get object lamp", lambda g: g.startswith("ok off "), "not off", 30.0)
			print("livecheck: d: a value set then reached A")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-30:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a round with nothing to do asks for nothing")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
