#!/usr/bin/env python3
"""Everyone's order read from its old shape a step at a time: `make livecheck-faults`, sec 2022.

    python3 tool/live_old_order.py PATH_TO_FAULTS_FUZZNETD

A store from before sec 1987 named each line of everyone's order by its conversation
and its place there; the first start of a newer build read it all into the new shape in
one go, an entry at a time, each saving its chunk and a count -- a phone with 22000
lines answered nobody for 1 to 3 minutes, and began again from nothing if it was ended
(fuzzypickles, 2026-12-24). And a store at the new layout opened again by a build from
before it kept that build's lines in the old rows alone, so everyone's listing never
had them, though their conversations did.

N files 640 lines with three contacts and is stopped; the store's order is then put
back into the old shape here, as such a build left it, rows written by name.

    a  the newest 20 put back into the old rows at the new layout, as an older build
       writing into the store leaves them: started, everyone's listing holds all 640
    b  the whole order in the old shape at layout 2, started a step a chunk, and ended
       by a fault at the 5th step: the store keeps the mark of how far it got, still
       at the old layout
    c  started again: it says it goes on with fewer chunks left than there are,
       answers `list message` while it reads -- the newest line first -- and once done
       lists every one of the 640 once, in the order they were learned

Before, a listed 620, b had no step to end at, and c said nothing of a reading and held
the loop for it.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0
LINES = 640
MOVED = 20
CONTACTS = ["c%d" % i * 32 for i in range(1, 4)]
BASE = 1791460800000
CHUNK = 16
# messages.c's rows: a conversation's entry, everyone's in either shape.
ENTRY_LEN = 32 + 8 + 1 + 16 + 4 + 2
SLOT_INDEX = 36
READING_RE = re.compile(r"reading every line's order from the shape before sec 1987: (\d+) chunk\(s\) "
                        r"of 16 line\(s\), (\d+) left")
READ_IN_RE = re.compile(r"every line's order read in")


def line_id(k):
	"""Line k's id: 16 bytes, its number first."""
	return "%08x" % k + "0e" * 12


class rows:
	"""messages.c's derived rows in a stopped host's store, by name."""

	def __init__(self, store):
		self.store = store

	def path(self, what, key=bytes(32), n=0):
		d = b"fuzznet.message." + what.encode().ljust(8, b"\0") + key + struct.pack(">I", n)
		return os.path.join(self.store, "%d-%s" % (SLOT_INDEX, hashlib.blake2b(d, digest_size=32).hexdigest()))

	def load(self, what, key=bytes(32), n=0):
		try:
			with open(self.path(what, key, n), "rb") as f:
				return f.read()
		except FileNotFoundError:
			return None

	def save(self, what, data, key=bytes(32), n=0):
		p = self.path(what, key, n)
		fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
		with os.fdopen(fd, "wb") as f:
			f.write(data)
		os.rename(p + ".tmp", p)

	def remove(self, what, key=bytes(32), n=0):
		try:
			os.unlink(self.path(what, key, n))
		except FileNotFoundError:
			pass

	def number(self, what, key=bytes(32)):
		b = self.load(what, key)
		return struct.unpack(">Q", b)[0] if b and len(b) == 8 else 0

	def order(self):
		"""Everyone's order in the new shape: (device, seq) each."""
		n, out = self.number("allsl"), []
		for c in range((n + CHUNK - 1) // CHUNK):
			b = self.load("allslchk", n=c) or b""
			out += [(b[i:i + 32], b[i + 32:i + 40]) for i in range(0, len(b), 40)]
		return out[:n]

	def places(self):
		"""Each line's conversation and place there, by (device, seq)."""
		at = {}
		for c in range((self.number("convs") + CHUNK - 1) // CHUNK):
			b = self.load("convchnk", n=c) or b""
			for contact in (b[i:i + 32] for i in range(0, len(b), 32)):
				n = self.number("count", contact)
				for k in range((n + CHUNK - 1) // CHUNK):
					e = self.load("chunk", contact, k) or b""
					for i in range(0, len(e), ENTRY_LEN):
						if k * CHUNK + i // ENTRY_LEN < n:
							at[(e[i:i + 32], e[i + 32:i + 40])] = (contact, k * CHUNK + i // ENTRY_LEN)
		return at

	def old_shape(self, order, layout, keep):
		"""`order` from `keep` on written as the old shape names it, at `layout`;
		the new shape cut back to `keep`, or gone at layout 2."""
		at = self.places()
		# AN EMPTY ENTRY, where a reading kept a place, names no line.
		old = [at[e] for e in order[keep:] if e in at]
		for c in range((len(old) + CHUNK - 1) // CHUNK):
			self.save("allchnk", b"".join(k + struct.pack(">Q", p) for k, p in old[c * CHUNK:(c + 1) * CHUNK]), n=c)
		self.save("alls", struct.pack(">Q", len(old)))
		self.save("layout", struct.pack(">Q", layout))
		if layout == 2:
			for c in range((len(order) + CHUNK - 1) // CHUNK):
				self.remove("allslchk", n=c)
			self.remove("allsl")
		else:
			self.save("allsl", struct.pack(">Q", keep))
		return len(old)


def main(argv):
	if len(argv) != 2:
		print("usage: live_old_order.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "n")
		sock = os.path.join(sock_dir, "n")
		held = rows(store)
		started = []

		def does(line):
			got = ask(sock, line).strip()
			if not got.startswith("ok"):
				raise failed("N answered %r to %r" % (got[:300], line[:80]))
			return got

		def start(tag, env):
			for k in ("FZN_TUNE_MESSAGES_STEP_CHUNKS", "FZN_TUNE_MESSAGES_STEP_MS", "FZN_TUNE_MESSAGES_STEP_GAP_MS",
			          "FZN_FAULT_CRASH"):
				os.environ.pop(k, None)
			os.environ.update(env)
			d = daemon(run, tag, store, sock)
			started.append(d)
			return d

		def listed():
			"""Everyone's line ids, newest first, every page: `ok FROM SHOWN MORE` and
			each line `CONTACT,NAME,ID,...`."""
			ids = []
			while True:
				words = does("list message %d" % len(ids)).split()
				shown = words[4:4 + int(words[2])]
				ids += [w.split(",")[2] for w in shown]
				if words[3] != "1" or not shown:
					return ids

		want = [line_id(k) for k in range(LINES, 0, -1)]

		def all_listed(phase):
			got = listed()
			if got != want:
				missing = [i for i in want if i not in got]
				raise failed("%s: everyone's listing holds %d of the %d lines (%d distinct), %d missing, the newest "
				             "missing %s" % (phase, len(got), LINES, len(set(got)), len(missing),
				                             missing[:1]))

		try:
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = start("n0", {})
			for k in range(1, LINES + 1):
				does("add message %s %s %s at %d l%d" % (CONTACTS[k % 3], "in" if k % 2 else "out", line_id(k),
				                                          BASE + 1000 * k, k))
			all_listed("fixture")
			d.stop()
			order = held.order()
			if len(order) != LINES:
				raise failed("fixture: the store's order holds %d of %d lines" % (len(order), LINES))

			# a: what an older build wrote at the new layout.
			if held.old_shape(order, 3, LINES - MOVED) != MOVED:
				raise failed("a: fixture: the newest %d lines not put back into the old rows" % MOVED)
			d = start("n1", {})
			all_listed("a")
			print("livecheck: a: %d lines an older build kept in the old rows alone are listed among all %d"
			      % (MOVED, LINES))
			d.stop()
			order = held.order()
			held.old_shape(order, 2, 0)
			chunks = (LINES + CHUNK - 1) // CHUNK

			# b: ended part way.
			d = start("n2", {"FZN_TUNE_MESSAGES_STEP_CHUNKS": "1", "FZN_TUNE_MESSAGES_STEP_MS": "1",
			                 "FZN_FAULT_CRASH": "messages.order.step:5"})
			try:
				d.proc.wait(timeout=min(60.0, live_trim.left()))
			except subprocess.TimeoutExpired:
				raise failed("b: N did not end at the reading's 5th step:\n%s" % d.stderr())
			mark = held.load("allsup")
			if not mark or len(mark) != 24 or held.number("layout") != 2:
				raise failed("b: ended part way, the store keeps no mark (%r) or left layout 2 (%d)"
				             % (mark, held.number("layout")))
			to_go = struct.unpack(">Q", mark[16:24])[0]
			if not 0 < to_go < chunks:
				raise failed("b: the mark says %d of %d chunks left" % (to_go, chunks))
			print("livecheck: b: ended at the 5th step, the store marks %d of %d chunks still to read"
			      % (to_go, chunks))

			# c: goes on from the mark, answering meanwhile.
			d = start("n3", {"FZN_TUNE_MESSAGES_STEP_CHUNKS": "1", "FZN_TUNE_MESSAGES_STEP_MS": "1",
			                 "FZN_TUNE_MESSAGES_STEP_GAP_MS": "300"})
			m = d.wait_for(READING_RE, "a reading of the old order begun")
			if int(m.group(1)) != chunks or not int(m.group(2)) < chunks:
				raise failed("c: the reading says %s chunks with %s left, not going on from the mark"
				             % (m.group(1), m.group(2)))
			asked = slow = 0
			while not READ_IN_RE.search(d.log()):
				t = time.monotonic()
				words = does("list message").split()
				took = time.monotonic() - t
				asked += 1
				slow = max(slow, took)
				if int(words[2]) and words[4].split(",")[2] != want[0]:
					raise failed("c: while reading, everyone's newest line is %s, not %s"
					             % (words[4].split(",")[2], want[0]))
				if live_trim.left() < 60:
					raise failed("c: the reading never ended")
			if not asked or slow > 2.0:
				raise failed("c: asked %d time(s) while reading, the slowest answer %.2f s" % (asked, slow))
			all_listed("c")
			if held.number("alls") or held.load("allsup") is not None:
				raise failed("c: the old rows or the mark are still there once read")
			print("livecheck: c: went on from the mark with %s of %s chunks left, answered %d listing(s) "
			      "meanwhile, the slowest %.2f s, and lists all %d once, as learned"
			      % (m.group(2), m.group(1), asked, slow, LINES))
			d.stop()

		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started:
				if d.proc.poll() is None:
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
	print("livecheck: everyone's old order read a step at a time, from where it got, and what an older "
	      "build wrote read in")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
