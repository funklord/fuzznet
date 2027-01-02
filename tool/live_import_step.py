#!/usr/bin/env python3
"""A host that answers while it imports a year's mail: `make livecheck`, sec 2013.

    python3 tool/live_import_step.py PATH_TO_FUZZNETD

One host, an mbox of 3000 mails imported a page at a time as a client
imports it (`add import FOLDER [FROM] PATH`, sec 991), while a second
caller asks `status` every 20 ms:

    a  the import: every mail taken, and no `status` waited past 200 ms --
       a page of 256 held the loop 2 to 4.5 s once a few thousand mails were
       held (dirigent task 71), and every request waited behind it
    b  the same mbox again: every mail recognised as held, none written
       twice, and again no `status` waited past 200 ms -- each page read
       and opened every held mail again to key it (sec 1713), a second's
       work at 3000

A WAIT IS WITHOUT THE TIME NEITHER HAD A PROCESSOR, the daemon's loop or the
asker, as the kernel counts it: on a machine at three times its processors
a status took half a second and none of it was the daemon's (sec 2328).

Each phase also counts the answers it timed, and fails with fewer than
ten: a bound over no answers would pass for nothing.

BOUNDED FROM INSIDE as live_owed.py is: one deadline, the daemon in its own
process group and checked gone. Run with TMPDIR=/dev/shm, as the Makefile
does: a store write on a loaded disk is what this would otherwise time.

Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed, left  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0

MAILS = 3000
# WHAT A STATUS MAY WAIT, in seconds, and how often one is asked.
BOUND = 0.2
EVERY = 0.02
# THE FEWEST ANSWERS a phase must have timed for its bound to mean anything:
# a re-import of 3000 held takes some twenty pages, a status answered beside each.
FEWEST = 10


def slow_ask(sock, line):
	"""One page of the import, which at master took seconds: `ask` waits
	five."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(min(60.0, left()))
	try:
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf:
			chunk = s.recv(65536)
			if not chunk:
				break
			buf += chunk
	finally:
		s.close()
	return buf.decode(errors="replace").rstrip("\n")


def no_processor(pid, thread):
	"""The seconds `thread` of `pid` was ready and not run, of all its life."""
	with open("/proc/%d/task/%d/schedstat" % (pid, thread)) as f:
		return int(f.read().split()[1]) / 1e9


class prober:
	"""`status` asked every EVERY seconds until stopped, each answer's wait
	kept: the longest, and how many there were."""

	def __init__(self, sock, pid):
		self.sock = sock
		self.pid = pid
		self.worst = 0.0
		self.count = 0
		self.wrong = None
		self.halt = threading.Event()
		self.thread = threading.Thread(target=self.run)
		self.thread.start()

	def run(self):
		me = threading.get_native_id()

		def unrun():
			return no_processor(self.pid, self.pid) + no_processor(os.getpid(), me)

		while not self.halt.is_set():
			before = unrun()
			began = time.monotonic()
			try:
				reply = ask(self.sock, "status")
			except OSError as e:
				self.wrong = "status went unanswered: %s" % e
				return
			took = time.monotonic() - began - (unrun() - before)
			if not reply.startswith("ok "):
				self.wrong = "status answered %r" % reply[:80]
				return
			self.worst = max(self.worst, took)
			self.count += 1
			self.halt.wait(EVERY)

	def stop(self):
		self.halt.set()
		self.thread.join(timeout=10)


def write_mbox(path):
	with open(path, "wb") as f:
		for i in range(MAILS):
			f.write(b"From a@example.org Mon Jan  1 00:00:00 2024\r\n"
			        b"From: Sender %d <s%d@example.org>\r\nMessage-ID: <step%d@example.org>\r\n"
			        b"Date: Mon, 1 Jan 2024 %02d:%02d:00 +0000\r\n"
			        b"Subject: mail %d of the year\r\n\r\nline %d\r\n\r\n"
			        % (i % 40, i % 40, i, (i // 60) % 24, i % 60, i, i))


def import_all(sock, pid, tag, folder, box):
	"""Every page of the import, a status asked throughout: the sums of
	IMPORTED and ALREADY, the pages, the longest page and the prober."""
	imported = already = pages = 0
	longest = 0.0
	at = None
	probe = prober(sock, pid)
	try:
		while True:
			began = time.monotonic()
			reply = slow_ask(sock, "add import %s %s%s" % (folder, (at + " ") if at else "", box)).split()
			longest = max(longest, time.monotonic() - began)
			if len(reply) < 9 or reply[0] != "ok":
				raise failed("%s: a page from %s answered %r" % (tag, at, reply[:9]))
			imported += int(reply[1])
			already += int(reply[2])
			pages += 1
			at = reply[8]
			if at == "0":
				break
			if pages > MAILS:
				raise failed("%s: the import did not end in %d pages" % (tag, pages))
	finally:
		probe.stop()
	if probe.wrong:
		raise failed("%s: %s" % (tag, probe.wrong))
	return imported, already, pages, longest, probe


def judged(tag, probe, pages, longest):
	if probe.worst > BOUND:
		raise failed("%s: a status waited %.0f ms behind the import, past %.0f -- its longest page "
		             "took %.0f ms" % (tag, probe.worst * 1000, BOUND * 1000, longest * 1000))
	if probe.count < FEWEST:
		raise failed("%s: only %d status answers were timed, too few to judge" % (tag, probe.count))
	print("livecheck: %s: %d pages, the longest %.0f ms; %d status answers, the slowest %.0f ms"
	      % (tag, pages, longest * 1000, probe.count, probe.worst * 1000))


def main(argv):
	if len(argv) != 2:
		print("usage: live_import_step.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "a")
		sock = os.path.join(sock_dir, "a")
		box = os.path.join(scratch, "year.mbox")
		os.mkdir(store)
		write_mbox(box)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "a1", store, sock)
			try:
				folder = ask(sock, "add folder top mail").split()
				if len(folder) != 2 or folder[0] != "ok":
					raise failed("add folder answered %r" % folder)

				# a: the import, a status answered throughout.
				imported, already, pages, longest, probe = import_all(sock, d.proc.pid, "a", folder[1], box)
				if imported != MAILS or already != 0:
					raise failed("a: the import took %d and found %d held, not %d new"
					             % (imported, already, MAILS))
				judged("a", probe, pages, longest)

				# b: the same again, every mail known.
				imported, already, pages, longest, probe = import_all(sock, d.proc.pid, "b", folder[1], box)
				if imported != 0 or already != MAILS:
					raise failed("b: the second import took %d and found %d held, not %d held"
					             % (imported, already, MAILS))
				judged("b", probe, pages, longest)
			finally:
				d.stop()
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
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
	print("livecheck: a host importing a year's mail answered every status in time")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
