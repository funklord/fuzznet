#!/usr/bin/env python3
"""This host answers its own windows while its other devices are silent: `make livecheck`,
sec 2193.

    python3 tool/live_local_waits.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N and three more are one person's. N is started so that every question a step of its
round asks in turn goes unanswered, though the rest of a round is answered: as where all
of them fall silent just as each step begins. Each costs it 3 s, and twice for a device.

    a  lines N took and has not settled, and notes whose texts N lacks. A window's own
       asks -- its lists, a line written, a conversation cleared, a note let go and the
       trash emptied -- are each answered within a second, while N waits
    b  N started as it always is: what stood is settled, and each text is there

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0
ALL = "nabc"
ONE = "c1" * 32
TWO = "c2" * 32
LONGEST = 1.5
UNHEARD = re.compile(r"did not answer a (\d+)-byte ask, command (\d+)")


def main(argv):
	if len(argv) != 2:
		print("usage: live_local_waits.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(42000, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(ALL)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ALL}
		socks = {k: os.path.join(sock_dir, k) for k in ALL}
		started = {}
		took = []

		def said(who, line):
			began = time.monotonic()
			try:
				return ask(socks[who], line).strip()
			except OSError as e:
				raise failed("%s left %r unanswered %.1f s: %s" % (who, line[:60], time.monotonic() - began, e))

		def does(who, line):
			began = time.monotonic()
			got = said(who, line)
			took.append((time.monotonic() - began, line[:60]))
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def start(who):
			os.environ["FZN_MACHINE_ID"] = "waits-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def line(contact, k):
			does("n", "add message %s in %032x at %d word%d" % (contact, k, int(time.time() * 1000), k))

		try:
			for who in ALL:
				os.mkdir(dirs[who])
				if who == "n":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				start(who)
				if who != "n":
					code = does("n", "add invite delegable").split()[1]
					until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"))
					until("%s never joined" % who,
					      lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			does("a", "add note top carried-to-all")
			until("fixture: the devices never heard of each other's notes",
			      lambda: all("carried-to-all" in said(who, "list note top") for who in ALL))
			started["n"].stop()

			os.environ["FZN_TUNE_ASKS_UNHEARD"] = "1"
			start("n")
			del os.environ["FZN_TUNE_ASKS_UNHEARD"]
			notes = []
			for i in range(4):
				notes.append(does("a", "add note top late%d" % i).split()[1])
				does("a", "set note %s text %s" % (notes[-1], "word%d " % i * 60))
			until("a: N never heard of the notes", lambda: all("late%d" % i in said("n", "list note top") for i in range(4)))
			took.clear()
			end = time.monotonic() + 40.0
			k = 0
			while time.monotonic() < end:
				k += 1
				if k % 10 == 1:
					line(ONE, k)
				line(TWO, 1000 + k)
				does("n", "list message")
				does("n", "list note top")
				if k % 5 == 0:
					does("n", "remove message %s here all" % TWO)
				if k == 40:
					does("n", "set note %s trash" % notes[0])
					does("n", "remove note trash")
				time.sleep(0.1)
			waits = UNHEARD.findall(started["n"].log())
			kinds = {(size, command_no) for size, command_no in waits}
			if len(waits) < 6 or len(kinds) < 2:
				raise failed("a: N waited on nobody, or in one step alone, so nothing was tried: %r" % waits)
			worst = max(took)
			if worst[0] > LONGEST:
				raise failed("a: N answered %r after %.1f s" % (worst[1], worst[0]))
			print("livecheck: a: %d asks answered, the longest in %.2f s, while N waited 3 s %d time(s) for "
			      "devices that said nothing" % (len(took), worst[0], len(waits)))

			started["n"].stop()
			start("n")
			until("b: a text never came", lambda: all(
				said("n", "get note %s text" % n).startswith("ok") and "word" in said("n", "get note %s text" % n)
				for n in notes[1:]))
			until(lambda: "b: a line stays unsettled: %s" % said("n", "list message %s 0" % ONE)[:300],
			      lambda: "settled" in said("n", "list message %s 0" % ONE).split()[4])
			print("livecheck: b: with them answering again, the lines are settled and every text is there")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
