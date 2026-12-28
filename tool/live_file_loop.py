#!/usr/bin/env python3
r"""A large file worked at while the node answers: `make livecheck-faults`, sec 2171.

Each leaf put, exported or hashed for a tree again takes LEAF_US longer
(FZN_TUNE_PUT_LEAF_US and its two fellows, which only the faults build reads),
so a file of SIZE holds a node that does it in one call some WORK_S seconds.
All through, another client asks `get version`, and no answer takes GAP_S.

    a  `put file PATH`, one request: answered with its reference when it is
       in, `rrpc jobs` saying "adding"; the same in binary, and its row read
    b  a second `put file` asked meanwhile is answered too, and one whose
       client hung up is taken in all the same
    c  `get file REF PATH`, two at once: both answered, both the file, `rrpc
       jobs` saying "exporting"; one in binary, a part a request, by the
       command line's `blob-export`
    d  an export whose client hangs up is given up, its part removed
    e  a file fetched from another host is whole with no pass over its
       leaves: the tree is kept as they land
    f  a store holding every leaf and no tree, as a stop between the two
       leaves it, makes the tree with nobody to ask, `rrpc jobs` saying
       "checking"; stopped in the middle and started again, it ends whole,
       and the file is written out as it was
    g  removed in the middle of that, the file is gone at once and whole

BOUNDED FROM INSIDE as live_file_send.py is: one deadline, the daemons in
their own process groups, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_events import subscriber  # noqa: E402
from live_trim import failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
SIZE = 6 << 20           # 6144 leaves of 1 KiB
LEAF_US = "1000"         # 1 ms each: over 6 s in one call
WORK_S = 6.0
GAP_S = 2.0
CMD_FILES, OP_PUT, OP_PUT_DONE = 1, 175, 176


def ask(sock, line, within=90.0):
	with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
		s.settimeout(within)
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		got = b""
		while not got.endswith(b"\n"):
			more = s.recv(8192)
			if not more:
				break
			got += more
	return got.decode(errors="replace").rstrip("\n")


def hang_up(sock, line, after):
	with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		time.sleep(after)


def put_in_binary(sock, path):
	"""The put's row and its status, each a length and its bytes."""
	p = path.encode()
	msg = struct.pack(">BBBH", CMD_FILES, OP_PUT, 0, len(p)) + p
	with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
		s.settimeout(90.0)
		s.connect(sock)
		s.sendall(struct.pack(">H", len(msg)) + msg)
		got = b""
		while True:
			more = s.recv(8192)
			if not more:
				break
			got += more
	rows = []
	while len(got) >= 2:
		n = struct.unpack(">H", got[:2])[0]
		rows.append(got[2:2 + n])
		got = got[2 + n:]
	return rows


class watched:
	"""The longest another client waited while the work went on, and the
	kinds of job the node said it was at."""

	def __init__(self, tag, sock, worked=True):
		self.tag, self.sock, self.worked = tag, sock, worked
		self.worst, self.jobs, self.on = 0.0, set(), True

	def _run(self):
		while self.on:
			began = time.monotonic()
			ask(self.sock, "get version")
			self.worst = max(self.worst, time.monotonic() - began)
			said = ask(self.sock, "rrpc jobs")
			self.jobs.update(re.findall(r"(?:^ok |%0a|\n)([a-z]+)(?:%20| )", said))
			time.sleep(0.02)

	def __enter__(self):
		self.thread = threading.Thread(target=self._run, daemon=True)
		self.began = time.monotonic()
		self.thread.start()
		return self

	def __exit__(self, kind, value, trace):
		took = time.monotonic() - self.began
		self.on = False
		self.thread.join(30.0)
		if kind:
			return
		if self.worked and took < WORK_S * 0.9:
			raise failed("%s: done in %.1f s, so nothing slow was tried" % (self.tag, took))
		if self.worst > GAP_S:
			raise failed("%s: another client waited %.1f s for `get version`" % (self.tag, self.worst))
		print("  %s: %.1f s, the longest wait of another client %.0f ms, jobs: %s"
		      % (self.tag, took, self.worst * 1000.0, " ".join(sorted(self.jobs))))


def together(asks):
	"""Each of `asks` in a thread of its own; their answers in order."""
	out = [None] * len(asks)

	def one(i):
		out[i] = asks[i]()
	threads = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(len(asks))]
	for t in threads:
		t.start()
	for t in threads:
		t.join(120.0)
	return out


def same(a, b):
	with open(a, "rb") as x, open(b, "rb") as y:
		return x.read() == y.read()


def until(what, tag, within=60.0):
	end = time.monotonic() + within
	while not what():
		if time.monotonic() > end:
			raise failed("%s not in %d s" % (tag, within))
		time.sleep(0.05)


def slow_daemon(run, tag, store, sock, extra):
	slow = {"FZN_TUNE_%s_LEAF_US" % w: LEAF_US for w in ("PUT", "EXPORT", "TREE", "READ")}
	slow["FZN_TUNE_PULL_EVERY"] = "2"
	os.environ.update(slow)
	try:
		return daemon(run, tag, store, sock, extra=extra)
	finally:
		for w in slow:
			del os.environ[w]


def main(argv):
	if len(argv) != 3:
		print("usage: live_file_loop.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(43000, 2, 300, 2)
	up = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		r_dir, m_dir = os.path.join(scratch, "r"), os.path.join(scratch, "m")
		r, m = os.path.join(sock_dir, "r"), os.path.join(sock_dir, "m")
		os.mkdir(r_dir)
		os.mkdir(m_dir)
		r_args = ["--udp-port=%d" % base]
		m_args = ["--udp-port=%d" % (base + 1), "--root-at", "127.0.0.1", str(base)]
		try:
			command(run, ["--fuzznet-dir=" + r_dir, "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + m_dir, "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + r_dir, "--pair=" + prekey, "--delegable"], None)
			command(run, ["--fuzznet-dir=" + m_dir, "--accept=" + card, "--join"], None)
			up["r"] = slow_daemon(run, "r", r_dir, r, r_args)
			films = []
			for i in range(5):
				films.append(os.path.join(scratch, "film%d" % i))
				with open(films[i], "wb") as f:
					f.write(os.urandom(SIZE if i < 2 else 1 << 20))

			# a: ONE REQUEST, in text and in binary.
			with watched("a", r) as w:
				said = ask(r, "put file " + films[0])
			ref = said.split()
			if len(ref) != 3 or ref[0] != "ok" or len(ref[1]) != 144 or ref[2] != "private":
				raise failed("a: `put file` answered %r" % said)
			ref = ref[1]
			root = ref[:64]
			if "adding" not in w.jobs:
				raise failed("a: the file being added was in no job: %s" % sorted(w.jobs))
			with watched("a in binary", r):
				rows = put_in_binary(r, films[1])
			if len(rows) != 2 or rows[0][:2] != bytes((CMD_FILES, OP_PUT_DONE)) or len(rows[0]) < 75:
				raise failed("a: a put in binary answered %r" % rows)
			got = ask(r, "get file " + rows[0][2:34].hex())
			if " whole " not in got:
				raise failed("a: what was put in binary is not held: %r" % got)

			# b: TWO AT ONCE, and one nobody waits for.
			with watched("b", r, worked=False):
				hang_up(r, "put file " + films[2], 0.3)
				said = ask(r, "put file " + films[3])
			if not said.startswith("ok "):
				raise failed("b: the second `put file` answered %r" % said)
			held = ask(r, "list file")
			if len(re.findall(r"[0-9a-f]{64}", held)) < 4:
				raise failed("b: the file whose client hung up was not added: %r" % held)
			# ONE QUEUED, sec 2189: its end is told to whoever shows the library.
			heard = subscriber(r, "b")
			said = ask(r, "add put " + films[4])
			if not said.startswith("ok "):
				raise failed("b: `add put` answered %r" % said)
			until(lambda: ask(r, "get put " + said.split()[1]).split()[1:2] == ["done"], "b: the queued put")
			if not any(l.startswith("event file") for l in heard.lines_within(3.0)):
				raise failed("b: a queued put's end was told to nobody")

			# c: TWO WRITTEN OUT AT ONCE, and a part at a time in binary.
			outs = [os.path.join(scratch, "out%d" % i) for i in range(3)]
			with watched("c", r) as w:
				said = together([lambda i=i: ask(r, "get file %s %s" % (ref, outs[i])) for i in range(2)])
			if said != ["ok", "ok"] or not same(outs[0], films[0]) or not same(outs[1], films[0]):
				raise failed("c: two exports at once answered %r, or are not the file" % (said,))
			if "exporting" not in w.jobs:
				raise failed("c: the files written out were in no job: %s" % sorted(w.jobs))
			with watched("c in binary", r):
				done = subprocess.run([prog, "blob-export", "--root", root, "--out", outs[2], "--node-socket", r],
				                      capture_output=True, text=True, timeout=120)
			if done.returncode or not same(outs[2], films[0]):
				raise failed("c: blob-export ended %d: %s" % (done.returncode, done.stderr[-300:]))

			# d: GIVEN UP with its client.
			gone = os.path.join(scratch, "gone")
			hang_up(r, "get file %s %s" % (ref, gone), 0.7)
			until(lambda: not os.path.exists(gone), "d: an export nobody waits for given up")
			up["r"].wait_for(re.compile(r"writing out gone given up"), "d's export given up")

			# e: FETCHED, its tree kept as it lands.
			up["m"] = slow_daemon(run, "m", m_dir, m, m_args)
			if not ask(m, "fetch file " + ref).startswith("ok"):
				raise failed("e: the fetch was not taken")
			until(lambda: " whole " in ask(m, "get file " + root), "e: the file whole", 90.0)
			if "no tree was kept" in up["m"].log():
				raise failed("e: the fetch ended with a pass over every leaf")
			print("  e: whole, its tree kept as it landed")
			up.pop("r").stop()
			up.pop("m").stop()

			# f: EVERY LEAF AND NO TREE, nobody to ask, and a stop in the middle.
			tree = os.path.join(m_dir, "files", root + ".tree")
			kept = os.path.join(scratch, "tree")
			os.rename(tree, kept)
			# And a large file a run before this one had not let go.
			left = os.path.join(m_dir, "files", "0" * 64 + ".gone")
			with open(left, "wb") as f:
				f.truncate(100 << 20)
			up["m"] = slow_daemon(run, "m1", m_dir, m, m_args)
			making = re.compile(r"every leaf is here and no tree was kept")
			up["m"].wait_for(making, "f's tree begun", 60.0)
			time.sleep(1.0)
			up.pop("m").stop()
			if os.path.exists(tree):
				raise failed("f: the tree was made before it could be stopped")
			up["m"] = slow_daemon(run, "m2", m_dir, m, m_args)
			with watched("f", m, worked=False) as w:
				until(lambda: " whole " in ask(m, "get file " + root), "f: the file whole again", 90.0)
			if os.path.exists(left):
				raise failed("f: what a run before had not let go is on the disk still")
			if "checking" not in w.jobs:
				raise failed("f: the tree being made was in no job: %s" % sorted(w.jobs))
			if not same(tree, kept):
				raise failed("f: the tree made again is not the one there was")
			said = ask(m, "get file %s %s" % (ref, os.path.join(scratch, "again")))
			if said != "ok" or not same(os.path.join(scratch, "again"), films[0]):
				raise failed("f: the file did not write out: %r" % said)
			up.pop("m").stop()

			# g: REMOVED in the middle.
			os.unlink(tree)
			up["m"] = slow_daemon(run, "m3", m_dir, m, m_args)
			up["m"].wait_for(making, "g's tree begun", 60.0)
			with watched("g", m, worked=False):
				said = ask(m, "remove file " + root)
			left = [n for n in os.listdir(os.path.join(m_dir, "files")) if n.startswith(root)]
			if said != "ok" or left:
				raise failed("g: `remove file` answered %r and left %s" % (said, left))
			print("live_file_loop: a file put, written out, fetched and mended while the node answered")
			return 0
		except failed as e:
			print("live_file_loop: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in up.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
