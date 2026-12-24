#!/usr/bin/env python3
r"""A file stored by the command line a step at a time: `make livecheck-faults`, sec 1982.

    a  `file-send` of a file the node takes longer than ten seconds to store
       (FZN_TUNE_PUT_LEAF_US, which only the faults build reads, a slow disk)
       is sent, where one request waited ten seconds for the answer and said
       "could not store"; the node answers `status` within a second while it
       stores
    b  `blob-add` of the same is stored, its root and length said

fuzzypickles' week on one group (2026-12-24): 50 MB on a loaded machine.

BOUNDED FROM INSIDE as live_node_cli.py is: one deadline, the daemon in its
own process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 150.0
SIZE = 8 << 20          # 8192 leaves of 1 KiB
LEAF_US = "2000"        # 2 ms each: about 16 s to store


def main(argv):
	if len(argv) != 3:
		print("usage: live_file_send.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store, sock = os.path.join(scratch, "s"), os.path.join(sock_dir, "s")
		os.mkdir(store)
		d = None
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			os.environ["FZN_TUNE_PUT_LEAF_US"] = LEAF_US
			try:
				d = daemon(run, "s0", store, sock)
			finally:
				del os.environ["FZN_TUNE_PUT_LEAF_US"]
			at = ["--node-socket", sock]
			other = "6b" * 32
			if not ask(sock, "add contact film " + other).startswith("ok"):
				raise failed("fixture: no contact")
			film = os.path.join(scratch, "film.mkv")
			with open(film, "wb") as f:
				f.write(os.urandom(SIZE))

			# a: SENT, while the node answers others.
			slowest = [0.0]
			done = threading.Event()

			def asking():
				while not done.is_set():
					began = time.monotonic()
					subprocess.run([prog, "status"] + at, capture_output=True, timeout=30)
					slowest[0] = max(slowest[0], time.monotonic() - began)
					time.sleep(0.3)
			watcher = threading.Thread(target=asking)
			began = time.monotonic()
			watcher.start()
			try:
				r = subprocess.run([prog, "file-send", "--to", other, "--file", film] + at, capture_output=True,
				                   text=True, timeout=120)
			finally:
				done.set()
				watcher.join()
			took = time.monotonic() - began
			if r.returncode or "sent film.mkv (%d bytes)" % SIZE not in r.stdout:
				raise failed("a: file-send of %d bytes in %.1f s ended %d: %r" % (SIZE, took, r.returncode,
				                                                                 r.stdout + r.stderr))
			if took < 10.0:
				raise failed("a: stored in %.1f s, under the ten seconds one request waits: no test" % took)
			if slowest[0] > 2.0:
				raise failed("a: status waited %.1f s while the file was stored" % slowest[0])
			print("livecheck: a: %d bytes sent in %.1f s, the node answering within %.2f s throughout"
			      % (SIZE, took, slowest[0]))

			# b: AND KEPT IN THE STORE BY blob-add.
			r = subprocess.run([prog, "blob-add", "--file", film, "--private"] + at, capture_output=True,
			                   text=True, timeout=120)
			if r.returncode or "root: " not in r.stdout or "%d bytes in 8192 leaves" % SIZE not in r.stdout:
				raise failed("b: blob-add ended %d: %r" % (r.returncode, r.stdout + r.stderr))
			print("livecheck: b: blob-add of the same stored, its root and length said")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: a file the node stores slowly is sent from the command line")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
