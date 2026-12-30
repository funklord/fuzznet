#!/usr/bin/env python3
"""A closed log segment packed while the loop answers: `make livecheck`, sec 2085.

Packing a segment -- read, compressed, hashed, unpacked again to be checked --
ran in one call at the end of a round, and held the loop for seconds where the
segment was megabytes: 3.4 to 4.9 s at the root and members of an estate of 100
under `make scale-gate`, each time a host closed one. One root, against `make
fuzznetd-faults`' daemon, whose rounds FZN_TUNE_PULL_EVERY makes short, and a
closed segment of SEGMENT_MIB written into its log directory before it starts,
of lines that compress about as a debug log's do:

    a  the segment is packed: its `.zst` there, unpacking to its bytes and a
       trailer, and the segment gone
    b  and `status`, asked every 20 ms from the start until it is packed, was
       answered within HELD_MS every time; and the daemon, told to say a hold
       past HELD_MS, said none at the round's end or in its packing
    c  the pass took more than one slice of the loop, as its debug line says
    d  a second segment of SECOND_MIB, with nothing asked of the root while
       the next round's end packs it: its slices follow one another, the loop
       waiting for nothing between them

At a fuzznet that packs in one call, b fails: `status` waits out the whole
segment.

BOUNDED FROM INSIDE as live_loop_held.py is, whose daemon handling this reuses:
one deadline, the daemon in its own process group and checked gone; the asking
thread stops with the phase; scratch is one TemporaryDirectory.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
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

live_trim.DEADLINE = time.monotonic() + 270.0

SEGMENT_MIB = 96
SECOND_MIB = 32
HELD_MS = 500
ROUND_S = "30"
OWN_RE = re.compile(r"the loop's own work held it (\d+) ms between answers, (.*) the longest")
END_RE = re.compile(r"a round's end held the loop (\d+) ms: .*")
PASS_RE = re.compile(r"the log's pass packed (\d+) segment\(s\) of \d+ program\(s\) over (\d+) ms "
                     r"in (\d+) slice\(s\), the longest (\d+) ms")


def write_segment(path, mib):
	"""MIB MiB of whole lines of hex, written a MiB at a time: random, so
	zstd and the hash have the work a debug log gives them."""
	with open(path, "wb") as f:
		for _ in range(mib):
			raw = os.urandom(1 << 19).hex().encode()
			f.write(b"\n".join(raw[i:i + 127] for i in range(0, len(raw), 127)) + b"\n")
	return os.path.getsize(path)


class asking(threading.Thread):
	"""`status` every 20 ms until stopped: the longest any took to answer."""

	def __init__(self, sock):
		super().__init__(daemon=True)
		self.sock = sock
		self.stop_now = threading.Event()
		self.longest = 0.0
		self.asked = 0
		self.unanswered = 0

	def run(self):
		while not self.stop_now.is_set():
			began = time.monotonic()
			# A WAIT PAST ITS TIMEOUT is a status unanswered, and the time it
			# waited is the hold's least.
			try:
				reply = ask(self.sock, "status")
			except OSError:
				reply = ""
			took = (time.monotonic() - began) * 1000.0
			self.asked += 1
			if not reply.startswith("ok "):
				self.unanswered += 1
			self.longest = max(self.longest, took)
			self.stop_now.wait(0.02)


def main(argv):
	if len(argv) != 2:
		print("usage: live_log_pack.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	# A HOLD PAST HELD_MS SAID, the round's end's with its parts (sec 2085).
	os.environ["FZN_TUNE_LOOP_HELD_MS"] = str(HELD_MS)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		r_dir = os.path.join(scratch, "r")
		log_dir = os.path.join(scratch, "log-r")
		os.mkdir(r_dir)
		os.mkdir(log_dir)
		# CLOSED TWO MINUTES AGO by a process long gone: settled at once.
		closed_us = int((time.time() - 120.0) * 1e6)
		segment = os.path.join(log_dir, "fuzznetd.%d.99999.log" % closed_us)
		size = write_segment(segment, SEGMENT_MIB)
		sock = os.path.join(sock_dir, "r")
		r = asker = None
		try:
			command(run, ["--fuzznet-dir=" + r_dir, "--new-root"], None)
			# ASKED FROM THE START: the first round's end packs the segment.
			r = daemon(run, "r", r_dir, sock, log_dir=log_dir)
			asker = asking(sock)
			asker.start()

			# a: PACKED, the segment gone.
			packed = segment + ".zst"
			until = time.monotonic() + 120.0
			while os.path.exists(segment) or not os.path.exists(packed):
				if time.monotonic() > until or live_trim.left() < 1.0:
					raise failed("a: the segment of %d MiB was not packed within 120 s" % SEGMENT_MIB)
				time.sleep(0.05)
			asker.stop_now.set()
			asker.join(15.0)
			unpacked = subprocess.run(["zstd", "-dcq", packed], capture_output=True, timeout=60).stdout
			body = unpacked[:size]
			trailer = unpacked[size:]
			# ITS NAME, sec 2210, and then the trailer.
			named = b"#fuzznet-log-name " + os.path.basename(packed).encode() + b"\n#fuzznet-log-trailer "
			if len(body) != size or not trailer.startswith(named):
				raise failed("a: the packed segment unpacks to %d bytes, %r after the first %d"
				             % (len(unpacked), trailer[:40], size))
			print("livecheck: a: a closed segment of %d MiB packed, the segment gone" % SEGMENT_MIB)

			# b: ANSWERED THROUGHOUT, and no hold said at the round's end.
			if asker.asked < 10 or asker.unanswered:
				raise failed("b: `status` asked %d time(s), %d unanswered"
				             % (asker.asked, asker.unanswered))
			if asker.longest > HELD_MS:
				raise failed("b: `status` waited %.0f ms while the segment was packed, past %d"
				             % (asker.longest, HELD_MS))
			log = r.log()
			held = [m.group(0) for m in OWN_RE.finditer(log) if "log packing" in m.group(2)]
			held += [m.group(0) for m in END_RE.finditer(log)]
			if held:
				raise failed("b: the loop was held at the round's end or packing: %r" % held[:3])
			print("livecheck: b: `status` asked %d times while it packed, the longest wait %.0f ms"
			      % (asker.asked, asker.longest))

			# c: IN SLICES, as the pass says once done.
			until = time.monotonic() + 30.0
			while True:
				said = [m for m in PASS_RE.finditer(r.log()) if int(m.group(1)) >= 1]
				if said or time.monotonic() > until:
					break
				time.sleep(0.2)
			if not said or int(said[0].group(3)) < 2:
				raise failed("c: the pass that packed the segment said %r"
				             % (said[0].group(0) if said else None))
			print("livecheck: c: %s" % said[0].group(0))

			# d: UNASKED, the slices follow one another: a second segment, and
			# nothing asked while the next round's end packs it. A loop that
			# slept its second between slices took a second a slice.
			second = os.path.join(log_dir, "fuzznetd.%d.99998.log" % (closed_us - 1000000))
			write_segment(second, SECOND_MIB)
			until = time.monotonic() + 120.0
			while True:
				said = [m for m in PASS_RE.finditer(r.log()) if int(m.group(1)) >= 1]
				if len(said) >= 2 and not os.path.exists(second):
					break
				if time.monotonic() > until or live_trim.left() < 1.0:
					raise failed("d: a second segment of %d MiB, nothing asked, was not packed within "
					             "120 s" % SECOND_MIB)
				time.sleep(0.5)
			took, slices = int(said[1].group(2)), int(said[1].group(3))
			if slices < 2 or took > slices * 250 + 2000:
				raise failed("d: unasked, the pass took %d ms over %d slice(s): the loop waited between "
				             "them" % (took, slices))
			print("livecheck: d: unasked, %s" % said[1].group(0))
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			if asker:
				asker.stop_now.set()
				asker.join(15.0)
			if r:
				r.stop()
	print("livecheck: a closed segment is packed while the loop answers")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
