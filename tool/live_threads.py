#!/usr/bin/env python3
"""Two threads of one program, each asking its own node at once: `make livecheck`, sec 2090.

    python3 tool/live_threads.py PATH_TO_FUZZNETD PATH_TO_RPC_THREADS_TEST

Two fuzznetd, each over a store of its own made with --new-root, so their
users' keys differ. local/test/rpc_threads_test reads each one's key one call
at a time, then asks both at once from two threads on a handle each, 2000
status calls a thread, every answer to carry its own node's key.

Before, the binary answer was read into one static buffer, and fuzzypickles
measured 42 of 4000 calls answered OK with the other node's key and 19
failed (2026-12-26); the client's rooms are each thread's own now.

BOUNDED FROM INSIDE: a deadline of its own, the test binary's own alarm and a
timeout around it, the daemons in their own process groups and checked gone.
Run with TMPDIR=/dev/shm, as the Makefile does.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import failed, left  # noqa: E402

ROUNDS = 2000
DEADLINE_S = 150.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_threads.py PATH_TO_FUZZNETD PATH_TO_RPC_THREADS_TEST", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	probe = os.path.abspath(argv[2])
	run.started = []
	live_trim.DEADLINE = time.monotonic() + DEADLINE_S
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		running = []
		try:
			port = free_slot(40000, 2, 1000, 2)
			socks = []
			for i, tag in enumerate(("a", "b")):
				store = os.path.join(scratch, tag)
				os.mkdir(store)
				command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
				sock = os.path.join(sock_dir, tag)
				running.append(daemon(run, tag, store, sock, extra=["--udp-port=%d" % (port + i)]))
				socks.append(sock)
			r = subprocess.run([probe, socks[0], socks[1], str(ROUNDS)], capture_output=True, text=True,
			                   timeout=min(130.0, left()))
			if r.returncode != 0:
				raise failed("two threads at once: status %d\n%s%s" % (r.returncode, r.stdout, r.stderr))
		except failed as e:
			print("livecheck: threads FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: threads FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in running:
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
					except OSError:
						alive = False
					if alive:
						print("livecheck: threads FAILED -- daemon %d outlived its run" % pid)
						return 1
	print("livecheck: threads passed -- two threads, %d status calls each at two nodes at once, "
	      "every answer its own node's" % ROUNDS)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
