#!/usr/bin/env python3
"""A year's lines, listed and searched at any depth: `make livecheck`, sec 2006.

    python3 tool/live_year.py PATH_TO_FUZZNETD

One store: 300 lines in a group, club, kept first -- the first of them saying
"group plum" -- then 300 with ann, then 4400 with sam, whose first says "first
cherry", so each of those two lies past the newest 4096 of everyone's:

    a  everyone's listing past its 4096th line: `list message 4600` answers
       lines; and from a place (0a 97, a page of 200 asked after where the last
       ended), everyone's and sam's conversation read to the end, each line once,
       sam's newest written first
    b  a search finds the oldest lines: `list search cherry`, as sam (`with
       sam`), and within the group (`with @club plum`)

Before, `list message 4600` was refused ("deeper than a listing walks"), the
request was malformed, and a search looked at the newest 4096 lines of
everyone's together, each page of them walked again from the newest, and found
none of the three, the first not answered within 5 s (fuzzypickles' year,
2026-12-24).

BOUNDED FROM INSIDE as live_owed.py is: one deadline, the daemon in its own
process group and checked gone.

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
from live_rpc import binary  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
GROUP, ANN, SAM = 300, 300, 4400
BASE = 1735000000000
MESSAGES, LINES_AFTER, LINE_ROW, PLACE_ROW = 0x0a, 151, 133, 152
STATUS_OK = bytes([0x13, 0, 0])
PAGE = 200


def line_id(n):
	return "%08x" % (n + 1) + "5e" * 12


def all_ok(sock, what, lines):
	for line in lines:
		reply = ask(sock, line)
		if reply != "ok" and not reply.startswith("ok "):
			raise failed("%s: %s answered %r" % (what, line[:80], reply))


def lines_after(sock, who, what):
	"""Every line of WHO's conversation -- everyone's for b"" -- a page after
	another from where each ended, in binary: the ids, newest first, the pages,
	and the slowest page's time."""
	place = bytes(49)
	ids, pages, slowest = [], 0, 0.0
	while True:
		began = time.monotonic()
		got = binary(sock, bytes([MESSAGES, LINES_AFTER, len(who)]) + who + PAGE.to_bytes(2, "big") + place)
		slowest = max(slowest, time.monotonic() - began)
		pages += 1
		if not got or got[-1] != STATUS_OK:
			raise failed("%s: a page after a place answered %r" % (what, got[-1:] if got else got))
		rows = [r for r in got[:-1] if r[:2] == bytes([MESSAGES, LINE_ROW])]
		ends = [r for r in got[:-1] if r[:2] == bytes([MESSAGES, PLACE_ROW])]
		if len(ends) != 1 or len(rows) + 1 != len(got) - 1 or got[-2] != ends[0]:
			raise failed("%s: a page was not its rows and then where it ended: %r" % (what, [r[:2] for r in got]))
		ids += [r[2 + 32:2 + 48].hex() for r in rows]
		place = ends[0][2:2 + 49]
		if not ends[0][2 + 49] or not rows:
			return ids, pages, slowest
		if pages > 200:
			raise failed("%s: more than 200 pages, the place not moving" % what)


def main(argv):
	if len(argv) != 2:
		print("usage: live_year.py PATH_TO_FUZZNETD", file=sys.stderr)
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
		os.mkdir(store)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "a1", store, sock)
			try:
				expect(sock, "a", "add contact sam " + "5a" * 32, "ok")
				expect(sock, "a", "add contact ann " + "a7" * 32, "ok")
				all_ok(sock, "a", ["add group club"])
				began = time.monotonic()
				k = 0
				for n in range(GROUP):
					all_ok(sock, "a", ["add message @club out %s at %d %s" % (
						line_id(k), BASE + k, "group%20plum" if n == 0 else "club%%20%d" % n)])
					k += 1
				for n in range(ANN):
					all_ok(sock, "a", ["add message ann %s %s at %d ann%%20%d" % (
						"in" if n % 2 else "out", line_id(k), BASE + k, n)])
					k += 1
				sam_first = k
				for n in range(SAM):
					all_ok(sock, "a", ["add message sam %s %s at %d %s" % (
						"in" if n % 2 else "out", line_id(k), BASE + k,
						"first%20cherry" if n == 0 else "sam%%20%d" % n)])
					k += 1
				print("livecheck: a: %d lines kept in %.1f s, %d with sam" % (k, time.monotonic() - began, SAM))

				# a: everyone's past its 4096th, by an offset and from a place.
				reply = ask(sock, "list message 4600")
				words = reply.split()
				if not reply.startswith("ok 4600 ") or int(words[2]) < 1:
					raise failed("a: list message 4600 answered %r" % reply[:120])
				print("livecheck: a: everyone's listing answered 4600 lines back")
				ids, pages, slowest = lines_after(sock, b"", "a")
				if len(ids) != k or len(set(ids)) != k:
					raise failed("a: everyone's from a place gave %d lines, %d of them apart, of %d"
					             % (len(ids), len(set(ids)), k))
				print("livecheck: a: everyone's %d lines from a place in %d pages, the slowest %.3f s"
				      % (k, pages, slowest))
				ids, pages, slowest = lines_after(sock, b"sam", "a")
				if ids != [line_id(n) for n in range(k - 1, sam_first - 1, -1)]:
					raise failed("a: sam's %d lines from a place were not each once, newest first: %r"
					             % (len(ids), ids[:3]))
				print("livecheck: a: sam's %d lines from a place in %d pages, the slowest %.3f s"
				      % (len(ids), pages, slowest))

				# b: the oldest lines found, everyone's, as sam, and within the group.
				for what, query, want in (("everyone's", "list search cherry", line_id(sam_first)),
				                          ("as sam", "list search with sam cherry", line_id(sam_first)),
				                          ("within club", "list search with @club plum", None)):
					began = time.monotonic()
					try:
						reply = ask(sock, query)
					except TimeoutError:
						raise failed("b: %s, %s was not answered within the ask's 5 s" % (what, query))
					took = time.monotonic() - began
					words = reply.split()
					if not reply.startswith("ok ") or int(words[1]) != 1 or (want and want not in words[3]):
						raise failed("b: %s, %s answered %r in %.2f s" % (what, query, reply[:200], took))
					if "plum" not in reply and "cherry" not in reply:
						raise failed("b: %s, %s found another line: %r" % (what, query, reply[:200]))
					print("livecheck: b: %s, the oldest line found in %.3f s" % (what, took))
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
	print("livecheck: a year's lines were listed and searched at any depth")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
