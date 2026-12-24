#!/usr/bin/env python3
"""A backlog in the order it was written, however far back: `make livecheck`, sec 1987.

    python3 tool/live_late_lines.py PATH_TO_FUZZNETD

N and L are one person's two devices, L joined to N's estate. Each files 80 of one
contact's lines, as two hosts each given half of a conversation do -- N stamped at even
times, L at odd ones between them -- and each then takes the other's 80 in from its
stream, a block of 80 a device at a time, which is how a backlog arrives (fuzzypickles,
a week of a group of three: the person back after two days read two monologues).

    a  each lists the 160 lines newest first, interleaved as they were written
    b  N reads through one line; L takes the mark in, and both count the same lines
       unread, the 81 stamped after it

Before, a line was looked for a place among a conversation's last 64 only, and one
written before all of those was appended: each listed its own 80 with the other's block
on top, and the same read mark left a different count on each.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 240.0
WHO = ("n", "l")
EACH = 80
CONTACT = "c0" * 32
BASE = 1791460800000


def line_id(host, k):
	"""Line k's id: 16 bytes, N's beginning 01, L's 02."""
	return "%02x%030x" % (1 if host == "n" else 2, k)


def main(argv):
	if len(argv) != 2:
		print("usage: live_late_lines.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	base = free_slot(41300, 2, 100, 2)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=120.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def listed(who):
			"""The conversation's line ids, newest first, every page: `ok FROM SHOWN MORE`
			and each line `CONTACT,NAME,ID,...`."""
			ids = []
			while True:
				words = does(who, "list message %s %d" % (CONTACT, len(ids))).split()
				shown = words[4:4 + int(words[2])]
				ids += [w.split(",")[2] for w in shown]
				if words[3] != "1" or not shown:
					return ids

		def unread(who):
			return does(who, "get message %s unread" % CONTACT).split()[1]

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who == "n":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				os.environ["FZN_MACHINE_ID"] = "late-" + who
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("n", "set setting host net/address 127.0.0.1 " + port["n"])
			code = does("n", "add invite delegable").split()[1]
			until("L's asking was not taken", lambda: said("l", "add join " + code).startswith("ok"), 30.0)
			until("L never joined", lambda: said("l", "get identity").split()[2] == said("n", "get identity").split()[2])
			until("L took no address", lambda: said("l", "set setting host net/address 127.0.0.1 " + port["l"]) == "ok", 30.0)
			for k in range(1, EACH + 1):
				does("n", "add message %s in %s at %d n%d" % (CONTACT, line_id("n", k), BASE + 20 * k, k))
				does("l", "add message %s in %s at %d l%d" % (CONTACT, line_id("l", k), BASE + 20 * k + 10, k))
			want = []
			for k in range(EACH, 0, -1):
				want += [line_id("l", k), line_id("n", k)]
			for who in WHO:
				until(lambda: "a: %s holds %d of the %d lines" % (who, len(listed(who)), 2 * EACH),
				      lambda: len(listed(who)) == 2 * EACH, 150.0)
			for who in WHO:
				got = listed(who)
				if got != want:
					wrong = [i for i in range(len(want)) if got[i] != want[i]]
					raise failed("a: %s lists %d of 160 lines out of the order written, the first at %d: %s"
					             % (who, len(wrong), wrong[0], got[max(0, wrong[0] - 2):wrong[0] + 3]))
			print("livecheck: a: both devices list the 160 lines as written, each block in its place")

			mark = line_id("n", 40)
			does("n", "set message %s read %s" % (CONTACT, mark))
			until(lambda: "b: N counts %s unread, L %s, after a read through N's 40th" % (unread("n"), unread("l")),
			      lambda: unread("n") == unread("l") == "81", 90.0)
			print("livecheck: b: a read mark through one line leaves the same 81 unread on both")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a backlog took its written place however far back, on both devices")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
