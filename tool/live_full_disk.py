#!/usr/bin/env python3
"""A person's acts on a full disk are answered as they stand: `make livecheck`,
sec 1981.

Runs itself again in a user and mount namespace, as live_store_trouble.py does,
so that a store can be made full on a tmpfs of its own with no privilege. Where
that cannot be done it says SKIPPED.

    a  FULL: `group-create`, `notes-add` and `message-send` from the command line
       each say that what they made is held in memory only, and is lost if the
       node stops before room is made
    b  the alarm says the disk will not take the node's writes and what a stop
       costs, and no alarm says memory is short
    c  STOPPED as asked with the disk still full: the stop is tried once more,
       and the loss is said, with how many
    d  STARTED again with room made: the start says what the last stop lost,
       in its log and as an alarm; the note made while full is gone, as said
    e  KILLED with rows held: the next start says that up to so many were
       lost, though nothing could be said at the kill
    f  ROOM MADE AND A STOP ASKED at once: the stop writes what it held, and
       the note made while full is there after a start

Against fuzznetd before sec 1981, a fails: each act answered as if it stood.

BOUNDED FROM INSIDE as live_store_trouble.py is: one deadline, each daemon in
its own process group, every daemon checked gone. Its mounts go with its
namespace.

Exit 0 on a pass or a skip, 1 on a failure.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_store_trouble import mount, until_store  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 200.0
CONTACT = "6b" * 32
HELD = "held in memory only"


def cli(prog, sock, args):
	r = subprocess.run([prog] + args + ["--node-socket", sock], capture_output=True, text=True,
	                   timeout=30)
	if r.returncode != 0:
		raise failed("%s answered %d:\n%s%s" % (" ".join(args), r.returncode, r.stdout, r.stderr))
	return r.stdout + r.stderr


def fill(where):
	"""The filesystem at `where` filled; the filler's path, to make room by."""
	filler = os.path.join(where, "filler")
	with open(filler, "wb") as f:
		try:
			while True:
				f.write(b"\0" * 4096)
				f.flush()
		except OSError:
			pass
	return filler


def said(d):
	"""Everything the daemon said on stderr so far."""
	if not d.err.closed:
		d.err.flush()
	with open(d.err_path, "rb") as f:
		return f.read().decode(errors="replace")


def polled(what, check, seconds=30.0):
	until = time.monotonic() + seconds
	while time.monotonic() < until:
		got = check()
		if got:
			return got
		time.sleep(0.25)
	raise failed(what)


def notes(prog, sock):
	return cli(prog, sock, ["notes-list"])


def inside(fuzznetd, prog):
	class run:
		pass

	run.fuzznetd = os.path.abspath(fuzznetd)
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		full = os.path.join(scratch, "f")
		sock = os.path.join(sock_dir, "s")
		os.mkdir(full)
		d = None
		try:
			mount("-t", "tmpfs", "-o", "size=6m", "tmpfs", full)
			command(run, ["--fuzznet-dir=" + full, "--new-root"], None)
			d = daemon(run, "f0", full, sock)
			if not ask(sock, "add contact bo " + CONTACT).startswith("ok"):
				raise failed("fixture: no contact")
			filler = fill(full)

			# a: each act says it is held in memory only.
			for args in (["group-create", "--group", "family"],
			             ["notes-add", "--title", "while-full", "--text", "kept?"],
			             ["message-send", "--to", "bo", "--text", "while full"]):
				out = cli(prog, sock, args)
				if HELD not in out:
					raise failed("a: %s on a full disk answered %r" % (args[0], out))
			until_store(sock, "ram", "a")
			print("livecheck: a: on a full disk, a group, a note and a line each said held in memory only")

			# b: the alarm says what it is.
			alarms = polled("b: no alarm said the disk would not take writes",
			                lambda: (lambda g: g if "fzn.store.held" in g else "")(ask(sock, "list alarm")))
			if "fzn.memory" in alarms:
				raise failed("b: a full disk was alarmed as memory short: %r" % alarms)
			print("livecheck: b: the alarm said the disk took no writes, and not that memory was short")

			# c: a stop with the disk full says what it loses.
			d.stop()
			stopped = said(d)
			d = None
			if "lost" not in stopped or "held in memory" not in stopped:
				raise failed("c: a stop with rows held said nothing of losing them: %r" % stopped[-800:])
			print("livecheck: c: a stop with the disk full said what it lost")

			# d: started again with room, the loss is said.
			os.unlink(filler)
			d = daemon(run, "f1", full, sock)
			if "lost" not in said(d):
				polled("d: the start said nothing of the last stop's loss", lambda: "lost" in said(d), 10.0)
			polled("d: no alarm of the last stop's loss",
			       lambda: "fzn.store.lost" in ask(sock, "list alarm"), 30.0)
			if "while-full" in notes(prog, sock):
				raise failed("d: the note said lost was there")
			print("livecheck: d: started with room, it said what the last stop lost, log and alarm")
			cli(prog, sock, ["notes-add", "--title", "with-room", "--text", "kept"])

			# e: killed with rows held.
			filler = fill(full)
			out = cli(prog, sock, ["notes-add", "--title", "before-kill", "--text", "x"])
			if HELD not in out:
				raise failed("e: a note on a full disk answered %r" % out)
			until_store(sock, "ram", "e")
			time.sleep(2.0)
			os.killpg(d.proc.pid, signal.SIGKILL)
			d.proc.wait(timeout=10)
			d.stop()
			d = None
			os.unlink(filler)
			d = daemon(run, "f2", full, sock)
			polled("e: the start after a kill said nothing of what it may have lost",
			       lambda: "lost" in said(d), 10.0)
			polled("e: no alarm after a kill", lambda: "fzn.store.lost" in ask(sock, "list alarm"), 30.0)
			if "with-room" not in notes(prog, sock):
				raise failed("e: a note written with room went at the kill")
			print("livecheck: e: started after a kill, it said rows held may have been lost")

			# f: room made and a stop asked at once.
			filler = fill(full)
			out = cli(prog, sock, ["notes-add", "--title", "at-the-stop", "--text", "y"])
			if HELD not in out:
				raise failed("f: a note on a full disk answered %r" % out)
			until_store(sock, "ram", "f")
			time.sleep(1.5)
			os.unlink(filler)
			d.stop()
			stopped = said(d)
			d = None
			d = daemon(run, "f3", full, sock)
			if "at-the-stop" not in notes(prog, sock):
				raise failed("f: room made as it stopped, and the note went: %r" % stopped[-600:])
			print("livecheck: f: room made as it stopped, and the stop wrote what it held")
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
			subprocess.run(["umount", "-l", full], capture_output=True, timeout=10.0)
	print("livecheck: a full disk's acts said held, and its losses said")
	return 0


def main(argv):
	if len(argv) == 4 and argv[3] == "--inside":
		return inside(argv[1], argv[2])
	if len(argv) != 3:
		print("usage: live_full_disk.py PATH_TO_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	probe = subprocess.run(["unshare", "-Urm", "true"], capture_output=True, timeout=10.0)
	if probe.returncode != 0:
		print("livecheck: full disk SKIPPED -- no user namespace here")
		return 0
	return subprocess.run(["unshare", "-Urm", sys.executable, os.path.abspath(__file__),
	                       os.path.abspath(argv[1]), os.path.abspath(argv[2]), "--inside"],
	                      timeout=220.0).returncode


if __name__ == "__main__":
	sys.exit(main(sys.argv))
