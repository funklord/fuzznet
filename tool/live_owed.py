#!/usr/bin/env python3
"""What is still owed, asked of a host holding thousands of lines: sec 1989.

One store, and a contact with no address, so nothing is ever delivered and
every line stays as it was written:

    a  5200 lines written to sam, all but three then marked settled; one of
       the three marked delivered and one given up. `fuzznet delivery` (the
       client's fzn_rpc_delivery_list, request 0a 94) lists exactly the three,
       delivered said of the one, and answers well inside a second, where
       reading every line kept took seconds and, past the newest 4096, was
       refused -- in which time no other request was answered (fuzzypickles,
       2026-12-24)
    b  the three settled too: it says everything sent is settled; then one
       more line written
    c  restarted: the one line since is owed, from the set kept in the store

Against a daemon that reads every line to answer it, phase a fails on the
time or on the refusal.

BOUNDED FROM INSIDE as live_deliver.py is, whose daemon handling this
reuses: one deadline, the daemon in its own process group and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed, left  # noqa: E402

# A PREKEY'S TEXT: version and object, a byte each, then the host's key.
PREKEY_HOST = slice(4, 68)
LINES = 5200
# THE THREE LEFT OWED: the newest, one deep past the newest 4096, the first.
OWED = (LINES - 1, 900, 0)
# WELL INSIDE A SECOND on a loaded machine, where the walk took seconds.
WITHIN = 1.0


def line_id(n):
	return "%08x" % (n + 1) + "00" * 12


def many(sock_path, lines):
	"""Each of `lines` asked in turn, a connection each, as the socket
	answers one line a connection; the answers in order."""
	return [ask(sock_path, line) for line in lines]


def all_ok(sock_path, what, lines):
	for line, reply in zip(lines, many(sock_path, lines)):
		if reply != "ok" and not reply.startswith("ok "):
			raise failed("%s: %s answered %r" % (what, line, reply))


def delivery(cli, sock_path, what):
	"""`fuzznet delivery`'s lines, and how long it took."""
	began = time.monotonic()
	r = subprocess.run([cli, "delivery", "--node-socket", sock_path], capture_output=True,
	                   timeout=min(60.0, left()))
	took = time.monotonic() - began
	if r.returncode != 0:
		raise failed("%s: fuzznet delivery answered %d: %s%s" % (
			what, r.returncode, r.stdout.decode(errors="replace")[-300:],
			r.stderr.decode(errors="replace")[-300:]))
	return r.stdout.decode(errors="replace").splitlines(), took


def main(argv):
	if len(argv) != 3:
		print("usage: live_owed.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "a")
		other = os.path.join(scratch, "sam")
		sock = os.path.join(sock_dir, "a")
		os.mkdir(store)
		os.mkdir(other)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			command(run, ["--fuzznet-dir=" + other, "--new-root"], None)
			sam = command(run, ["--fuzznet-dir=" + other, "--prekey"], None)[PREKEY_HOST]

			# a: thousands kept, three owed.
			d = daemon(run, "a1", store, sock)
			try:
				expect(sock, "a", "add contact sam " + sam, "ok")
				all_ok(sock, "a", ["add message sam out %s line%%20%d" % (line_id(n), n)
				                   for n in range(LINES)])
				all_ok(sock, "a", ["set message sam out %s settled" % line_id(n)
				                   for n in range(LINES) if n not in OWED])
				all_ok(sock, "a", ["set message sam out %s delivered" % line_id(OWED[1]),
				                   "set message sam out %s not-delivered" % line_id(OWED[2])])
				print("livecheck: a: %d lines written, all but %d settled" % (LINES, len(OWED)))
				said, took = delivery(cli, sock, "a")
				ids = [line_id(n) for n in OWED]
				if len(said) != len(OWED) or [l.split()[1] for l in said] != ids:
					raise failed("a: fuzznet delivery said %r, not the three owed, newest "
					             "first" % said[:6])
				if "delivered, settling" not in said[1] or "not yet delivered" not in said[0]:
					raise failed("a: fuzznet delivery said %r" % said)
				if took > WITHIN:
					raise failed("a: fuzznet delivery took %.2f s over %d lines" % (took, LINES))
				print("livecheck: a: delivery listed the three owed in %.3f s" % took)

				# b: the three settled; one marked delivered after stays settled.
				all_ok(sock, "a", ["set message sam out %s settled" % line_id(n) for n in OWED])
				said, took = delivery(cli, sock, "b")
				if said != ["everything you have sent has been settled"]:
					raise failed("b: fuzznet delivery said %r" % said[:6])
				print("livecheck: b: all settled, and said so, in %.3f s" % took)
				all_ok(sock, "a", ["add message sam out %s again" % line_id(LINES)])
			finally:
				d.stop()

			# c: restarted, the set read from the store.
			d = daemon(run, "a2", store, sock)
			try:
				# ANSWERING AT ALL first: a daemon just started is busy taking
				# its journal in, which is not the question here.
				ask(sock, "list contact")
				said, took = delivery(cli, sock, "c")
				if len(said) != 1 or said[0].split()[1] != line_id(LINES) or took > WITHIN:
					raise failed("c: fuzznet delivery said %r in %.2f s" % (said[:6], took))
			finally:
				d.stop()
			print("livecheck: c: restarted, the one line since is owed, in %.3f s" % took)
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
	print("livecheck: what is owed was answered from the lines owed alone")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
