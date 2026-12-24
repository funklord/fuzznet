#!/usr/bin/env python3
"""A node's socket taken away with its directory, as at a user's last logout: `make livecheck`, sec 1887.

    a  a node serves on DIR/fuzznet/node.sock, and is the face
    b  DIR/fuzznet is removed whole: within seconds the node listens there again, answers,
       and its face says so
    c  a file put where the socket was is left alone
    d  its old socket moved aside and put back over the new one, nothing answering on it: the
       node listens there again (fuzzypickles, 2026-12-24)

BOUNDED FROM INSIDE: one deadline; the daemon in its own process group, stopped by SIGTERM
then SIGKILL, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402


def main(argv):
	if len(argv) != 2:
		print("usage: live_socket_gone.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzg.", dir="/tmp") as run_dir:
		store = os.path.join(scratch, "store")
		os.mkdir(store)
		sock_dir = os.path.join(run_dir, "fuzznet")
		os.mkdir(sock_dir, 0o700)
		sock = os.path.join(sock_dir, "node.sock")
		log = open(os.path.join(scratch, "err"), "w")
		p = subprocess.Popen([fuzznetd, "--socket=" + sock, "--fuzznet-dir=" + store,
		                      "--log-dir=" + os.path.join(scratch, "log"),
		                      "--fuzznet-service=1", "--fuzznet-product=1"],
		                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=live_trim.goes_with_us)

		def until(what, test, within):
			end = time.monotonic() + within
			while time.monotonic() < end:
				try:
					if test():
						return
				except OSError:
					pass
				time.sleep(0.25)
			raise failed(what)

		def face():
			with open(os.path.join(store, "face")) as f:
				return f.read().strip()

		try:
			until("a: the node never served", lambda: ask(sock, "status").startswith("ok"), 30.0)
			print("livecheck: a: the node serves on its socket")
			shutil.rmtree(sock_dir)
			until("b: the node never listened again", lambda: ask(sock, "status").startswith("ok"), 30.0)
			if face() != sock or os.stat(sock_dir).st_mode & 0o777 != 0o700:
				raise failed("b: its face says %r, or its directory is open" % face())
			print("livecheck: b: its directory gone, it listens again within seconds")
			os.unlink(sock)
			with open(sock, "w") as f:
				f.write("somebody else's")
			time.sleep(7.0)
			with open(sock) as f:
				if f.read() != "somebody else's":
					raise failed("c: what stood where the socket was is gone")
			print("livecheck: c: a file in its place is left alone")
			# d: THE OLD SOCKET PUT BACK OVER THE NEW ONE (fuzzypickles, 2026-12-24): moved aside
			# for longer than the node's look, it listens anew; moved back, nothing answers on
			# it, and every connect was refused until a restart.
			os.unlink(sock)
			until("d: the node never listened again after the file", lambda: ask(sock, "status").startswith("ok"), 30.0)
			aside = os.path.join(run_dir, "aside.sock")
			os.rename(sock, aside)
			until("d: the node never listened again after its socket was moved", lambda: ask(sock, "status").startswith("ok"), 30.0)
			os.replace(aside, sock)
			until("d: the old socket put back over the new one was never listened over",
			      lambda: ask(sock, "status").startswith("ok"), 30.0)
			print("livecheck: d: its old socket put back over the new one, it listens there again")
			print("livecheck: a socket taken away is listened on again: passed")
			return 0
		finally:
			if p.poll() is None:
				os.killpg(p.pid, signal.SIGTERM)
				try:
					p.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(p.pid, signal.SIGKILL)
					p.wait(timeout=10)


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
