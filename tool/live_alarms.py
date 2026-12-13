#!/usr/bin/env python3
"""Alarms raised when a store's disk refuses it, and cleared by the next check
that succeeds, sec 1817, on a real daemon.

    a  R's `text` and `files` are plain files where directories belong: it
       still serves -- the stores open lazily, sec 917's way -- and their
       checks at rest find the disk refusing: fzn.shelf.disk, fzn.files.disk
    b  the directories back, R started again: every one of them cleared by
       the first pass that no longer finds it, and nobody cleared them by hand

The stores are blocked by a file in their place, so nothing needs root or a
fault build to block them -- the faults build all the same, so the grace
after a start in which nothing is cleared (FZN_TUNE_ALARM_GRACE_MS) can be
cut to 2 s. BOUNDED FROM INSIDE as live_objects.py is: one deadline, the
daemon in its own process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 200.0

STORES = ("text", "files")
RAISED = ("fzn.shelf.disk,error", "fzn.files.disk,error")


def main(argv):
	if len(argv) != 2:
		print("usage: live_alarms.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	os.environ["FZN_TUNE_ALARM_GRACE_MS"] = "2000"
	run.started = []
	port = str(free_slot(43000, 4, 500, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		node = os.path.join(scratch, "r")
		sock = os.path.join(sock_dir, "r")
		started = []

		def said(line):
			return ask(sock, line).strip()

		def polled(line, test, what, wait=40.0):
			until = time.monotonic() + wait
			while True:
				got = said(line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s answered %r, %s" % (line, got, what))
				time.sleep(0.5)

		try:
			os.mkdir(node)
			command(run, ["--fuzznet-dir=" + node, "--new-root"], None)
			# a: each store blocked by a plain file in its place.
			aside = os.path.join(scratch, "aside")
			os.mkdir(aside)
			for s in STORES:
				p = os.path.join(node, s)
				if os.path.exists(p):
					shutil.move(p, os.path.join(aside, s))
				with open(p, "w") as f:
					f.write("not a directory\n")
			started.append(daemon(run, "r", node, sock, extra=["--udp-port=" + port]))
			polled("status", lambda g: g.startswith("ok "), "not answering", 30.0)
			got = polled("list alarm", lambda g: all(r in g for r in RAISED),
			             "not every store's alarm")
			print("livecheck: a: both stores refused by their disk raised their alarms")
			started[-1].stop()

			# b: the stores back; the next start clears every one by itself.
			for s in STORES:
				p = os.path.join(node, s)
				os.unlink(p)
				if os.path.exists(os.path.join(aside, s)):
					shutil.move(os.path.join(aside, s), p)
			started.append(daemon(run, "r2", node, sock, extra=["--udp-port=" + port]))
			polled("status", lambda g: g.startswith("ok "), "not answering", 30.0)
			polled("list alarm", lambda g: not any(r.split(",")[0] in g for r in RAISED),
			       "the alarms of stores now open still stand")
			print("livecheck: b: the stores back, their next checks cleared both alarms by themselves")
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
	print("livecheck: store alarms raised and cleared by detection")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
