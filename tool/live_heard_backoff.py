#!/usr/bin/env python3
"""A device dropped as taken out that never answers is asked less and less: sec 2052; and
one heard asking is asked at once, sec 2058.

    python3 tool/live_heard_backoff.py FUZZNETD_WITH_FAULTS

F1 is funk's first host and F2 his next; B (bob) is funk's contact. Rounds of 4 s.

    a  B keeps F1 and F2 as funk's devices, and F2 has asked B as funk's contact -- so it
       holds B's session, as a device that went off one night would
    b  F2 is switched off and funk takes it out at F1: B drops it, and keeps it to be
       heard (sec 2032), asking it each round for funk's records
    c  F2 answers nothing: over 45 rounds B asks it far fewer times, the gaps between the
       asks growing, each passed-over round said
    d  F2 starts again as B begins a wait of the full 15 rounds: B hears F2 ask, though it
       serves it nothing, ends the wait, asks it and F2 answers -- well before the wait
       would have -- and from then on B asks it each round

Every wait ends: 600 s for the whole, less for each. Daemons are ended by the script and
die with it.
"""

import os
import re
import sys
import subprocess
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0
WHO = ("f1", "f2", "b")
ROUND_S = 4
# HOW MANY ROUNDS F2 IS LEFT SILENT: enough for the wait to pass eight rounds.
SILENT_ROUNDS = 45


def main(argv):
	if len(argv) != 3:
		print("usage: live_heard_backoff.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = str(ROUND_S)
	base = free_slot(27800, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "hbo-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return time.monotonic()
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		def asks_of(who):
			"""Each round's line of `who`'s that says it asked a device dropped as taken out --
			F2 being the only one."""
			return [l for l in started[who].log().splitlines()
			        for m in [re.search(r"(\d+) device\(s\) dropped as taken out asked for their estate's records", l)]
			        if m and int(m.group(1)) > 0]

		def rounds_of(who):
			return len([l for l in started[who].log().splitlines() if "contact pass:" in l])

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "f2":
					os.environ["FZN_MACHINE_ID"] = "hbo-" + who
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("f1", "b"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			root = said("f1", "get identity").split()[2]
			code = does("f1", "add invite delegable").split()[1]
			until("f2 never joined f1", lambda: said("f2", "add join " + code).startswith("ok"), 20.0)
			until("f2 never joined f1", lambda: said("f2", "get identity").split()[2] == root)
			until("f2 took no address", lambda: said("f2", "set setting host net/address 127.0.0.1 " + port["f2"]) == "ok", 60.0)
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b", "get card bob").split(" ", 1)[1])
			does("f1", "add contact bob " + path)
			until("a: funk's request never reached B", lambda: key["f1"] in said("b", "list request"), 60.0)
			does("b", "grant request %s funk" % key["f1"])
			until("a: B never kept F1 and F2 as funk's devices",
			      lambda: key["f1"] in said("b", "list device funk") and key["f2"] in said("b", "list device funk"), 120.0)
			# F2 HOLDS B'S SESSION before it goes: asked B as funk's contact. Stopped before,
			# it never could answer B, and never asked it (the NAS's failures of sec 2058).
			until("a: F2 never asked B as funk's contact",
			      lambda: re.search(r"contact pass: [1-9]\d* contact\(s\) asked", started["f2"].log()), 120.0)
			print("livecheck: a: B keeps F1 and F2 as funk's, and F2 has asked B")

			started.pop("f2").stop()
			out = cli("f1", "host-gone", "--host", key["f2"])
			if "taken out" not in out:
				raise failed("b: host-gone said %r" % out)
			until("b: B never dropped F2", lambda: key["f2"] not in said("b", "list device funk"), 90.0)
			until("b: B never asked F2 as a device dropped as taken out", lambda: asks_of("b"), 60.0)
			print("livecheck: b: F2 off and taken out, and B asks it as a device dropped as taken out")

			first = rounds_of("b")
			asked = len(asks_of("b"))
			until("c: B never ran %d rounds" % SILENT_ROUNDS, lambda: rounds_of("b") - first >= SILENT_ROUNDS,
			      SILENT_ROUNDS * ROUND_S * 3.0)
			rounds = rounds_of("b") - first
			lines = asks_of("b")
			more = len(lines) - asked
			# 1, 2, 4, 8, 16 rounds apart at most: six asks in 45 rounds, and a few for the edges.
			if more > 10:
				raise failed("c: B asked the silent F2 %d times in %d contact passes: %r"
				             % (more, rounds, [l[:120] for l in lines[-4:]]))
			passed = [l for l in started["b"].log().splitlines() if "passed over this round: " + key["f2"][:16] in l]
			if not passed:
				raise failed("c: B never said it passed F2 over")
			grown = [int(m.group(1)) for l in started["b"].log().splitlines()
			         for m in [re.search(r"did not answer (\d+) time\(s\) running", l)] if m and key["f2"][:16] in l]
			if not grown or max(grown) < 4:
				raise failed("c: B's wait for F2 never grew past three silences: %r" % grown)
			print("livecheck: c: B asked the silent F2 %d times in %d contact passes, and passed it over %d times"
			      % (more, rounds, len(passed)))

			# BACK AS B BEGINS A WAIT OF THE WHOLE CAP, so only hearing F2 ask ends it early.
			# EACH LINE BY ITS NUMBER IN B'S RUN, not its place in what `log` read: packed
			# segments read in a later call stand before the current file's lines.
			def numbered(test):
				return sorted(int(m.group(1)) for l in started["b"].log().splitlines()
				              for m in [re.search(r"@\d+#(\d+) ", l)] if m and test(l))

			def full_waits():
				return numbered(lambda l: key["f2"][:16] in l
				                and re.search(r"did not answer \d+ time\(s\) running: passed over for 15 round", l))
			waits = len(full_waits())
			until("d: B never began another wait of 15 rounds for F2", lambda: len(full_waits()) > waits,
			      20.0 * ROUND_S * 3.0)
			begun = full_waits()[-1]
			back = time.monotonic()
			up("f2")
			try:
				until("d: B never heard F2 ask, though it serves it nothing",
				      lambda: "%s, a device dropped as taken out, is heard asking here" % key["f2"][:16]
				              in started["b"].log(), 18.0 * ROUND_S * 2.5)
				until("d: F2 was never asked again and answered once it was back",
				      lambda: "a device dropped as taken out answered: " + key["f2"][:16] in started["b"].log(),
				      8.0 * ROUND_S * 2.5)
			except failed as why:
				raise failed("%s: B said %r" % (why, [l[60:260] for l in started["b"].log().splitlines()
				                                      if key["f2"][:8] in l][-12:]))
			answered = time.monotonic()
			upto = min(n for n in numbered(lambda l: "a device dropped as taken out answered: " + key["f2"][:16] in l)
			           if n > begun)
			waited = len([n for n in numbered(lambda l: "passed over this round: " + key["f2"][:16] in l)
			              if begun < n < upto])
			if waited >= 14:
				raise failed("d: B passed F2 over %d rounds after it was back: its wait was not ended" % waited)
			passed = len([l for l in started["b"].log().splitlines()
			              if "passed over this round: " + key["f2"][:16] in l])
			after = len(asks_of("b"))
			until("d: B did not go on asking F2 each round once it answered", lambda: len(asks_of("b")) >= after + 3,
			      6.0 * ROUND_S * 2.0)
			if len([l for l in started["b"].log().splitlines() if "passed over this round: " + key["f2"][:16] in l]) != passed:
				raise failed("d: B passed F2 over after it answered")
			print("livecheck: d: F2 back, heard asking, passed over %d of 15 rounds, answered %.0f s later, "
			      "and asked each round" % (waited, answered - back))
			print("livecheck: a silent device dropped as taken out is asked less: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
