#!/usr/bin/env python3
"""Every alarm check raised and cleared by detection, through refusal points,
sec 1823, on a real daemon (the faults build).

A refusal point stands at each call an alarm check watches; the file named by
FZN_FAULT_REFUSE_FILE says which refuse now, and the daemon reads it again when
it changes. So each check is turned on and then off, and its alarm must follow.

    a  at start: the prekey's carrying, contacts' revocations, the shelf and
       the files refused -- four alarms; started again with nothing refused,
       all four cleared. (The journal's point has no alarm: records, alarms
       among them, are kept only with the journal on.)
    b  running: absorbing lines, the conversations' trim, settling, the notes'
       history, the log rules and the store's free disk, each refused in turn
       -- its alarm raised, and cleared once the point no longer refuses

Periods cut by the faults build's tunes: a round 3 s, the trim and the settle
3 s, the alarm pass 1 s, the grace after a start 2 s.

BOUNDED FROM INSIDE as live_objects.py is: one deadline, the daemon in its own
process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0

AT_START = {
	"prekey.carry": "fzn.prekey,error",
	"revocations.load": "fzn.contact.revocations,critical",
	"shelf.open": "fzn.shelf,error",
	"files.open": "fzn.files,error",
}
RUNNING = [
	("messages.absorb", "fzn.messages.store,error", "absorbed"),
	("messages.trim", "fzn.messages.store,error", "retention"),
	("messages.settle", "fzn.messages.store,error", "settled"),
	("notes.history", "fzn.notes.history,warning", "history"),
	("log.rules", "fzn.log.retention,warning", "log%20rules"),
	("disk.free", "fzn.disk.store,error", "MiB%20free"),
]
TUNES = {"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_TRIM_EVERY": "3", "FZN_TUNE_SETTLE_EVERY": "3",
         "FZN_TUNE_ALARMS_EVERY_MS": "1000", "FZN_TUNE_ALARM_GRACE_MS": "2000"}


def main(argv):
	if len(argv) != 2:
		print("usage: live_alarm_faults.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port = str(free_slot(43000, 4, 500, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		node = os.path.join(scratch, "r")
		sock = os.path.join(sock_dir, "r")
		refuse = os.path.join(scratch, "refuse")
		started = []

		def refusing(names):
			# A NEW FILE BY RENAME, so the daemon never reads half of one.
			with open(refuse + ".new", "w") as f:
				f.write("".join(n + "\n" for n in names))
			os.replace(refuse + ".new", refuse)

		def said(line):
			return ask(sock, line).strip()

		def polled(line, test, what, wait=30.0):
			until = time.monotonic() + wait
			while True:
				got = said(line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s answered %r, %s" % (line, got[:400], what))
				time.sleep(0.3)

		def up(tag):
			started.append(daemon(run, tag, node, sock, extra=["--udp-port=" + port]))
			polled("status", lambda g: g.startswith("ok "), "not answering", 30.0)

		os.environ.update(TUNES)
		os.environ["FZN_FAULT_REFUSE_FILE"] = refuse
		try:
			os.mkdir(node)
			command(run, ["--fuzznet-dir=" + node, "--new-root"], None)

			# a: refused at start, and a start that is not clears them.
			refusing(AT_START)
			up("r")
			polled("list alarm", lambda g: all(v in g for v in AT_START.values()),
			       "not every start alarm")
			print("livecheck: a: four refusals at start raised four alarms")
			started[-1].stop()
			refusing([])
			up("r2")
			polled("list alarm",
			       lambda g: not any(v.split(",")[0] + "," in g for v in AT_START.values()),
			       "a start with nothing refused left an alarm standing", 30.0)
			print("livecheck: a2: started with nothing refused, all four cleared by themselves")

			# b: each running check, on and off.
			for point, subject, words in RUNNING:
				refusing([point])
				polled("list alarm", lambda g: subject in g and words in g,
				       "no alarm while %s refused" % point)
				refusing([])
				polled("list alarm", lambda g: subject.split(",")[0] + "," not in g,
				       "%s's alarm not cleared once it no longer refused" % point)
				print("livecheck: b: %s refused raised %s, and its end cleared it"
				      % (point, subject.split(",")[0]))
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
			for d in started:
				d.stop()
	print("livecheck: every alarm check raised and cleared through its refusal point")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
