#!/usr/bin/env python3
"""Fill a running host with a year's lines, to measure what they cost: sec 2006.

    seed_lines.py SOCKET LINES ONE [CONTACTS] [GROUP_LINES]

CONTACTS contacts (150 unless given), each a random key, then LINES lines over
the host's own socket: ONE of them with the first contact, the rest spread over
the others in turn, and GROUP_LINES (0 unless given) in a group made for them,
`year`. Each line is stamped a minute after the one before, in and out by
turns, and says `line N word W` with W one of 97 words, so a search finds a
line at every depth. Fuzzypickles' year (2026-12-24) was 18000 lines, 8000 to
10000 with one contact and 1500 in a group. A measuring tool, and nothing here
is a real person's.

Says how long the seeding took and the longest wait.

BOUNDED: CONTACTS + LINES + GROUP_LINES + 1 requests, each with its own wait and
a fixed number of tries, and it stops at the first that goes unanswered that
many times.

Exit 0 when all were added, 1 otherwise.
"""

import os
import socket
import sys
import time

WAIT_S = 30.0
TRIES = 3
# A YEAR AGO, in ms, and a minute a line from there.
BASE = 1735000000000
STEP = 60000


def ask(path, line):
	"""One request and its line, or None when none came within WAIT_S."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(WAIT_S)
	try:
		s.connect(path)
		s.sendall(line.encode() + b"\n")
		got = b""
		while b"\n" not in got:
			chunk = s.recv(65536)
			if not chunk:
				return None
			got += chunk
		return got.decode(errors="replace").strip()
	except OSError:
		return None
	finally:
		s.close()


def line_id(n):
	"""Line n's id, the same on every run: 16 bytes in hex."""
	return "%08x" % (n + 1) + "5e" * 12


class seeder:
	def __init__(self, path):
		self.path = path
		self.worst = 0.0
		self.worst_line = ""

	def does(self, line):
		for _ in range(TRIES):
			t = time.monotonic()
			reply = ask(self.path, line)
			took = time.monotonic() - t
			if took > self.worst:
				self.worst, self.worst_line = took, line[:60]
			if reply is not None:
				break
		if reply is None or not reply.startswith("ok"):
			raise RuntimeError("%s answered %r" % (line[:80], reply))
		return reply


def main(argv):
	if len(argv) not in (4, 5, 6):
		print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
		return 2
	path, lines, one = argv[1], int(argv[2]), int(argv[3])
	contacts = int(argv[4]) if len(argv) > 4 else 150
	group_lines = int(argv[5]) if len(argv) > 5 else 0
	s = seeder(path)
	began = time.monotonic()
	try:
		for i in range(contacts):
			s.does("add contact year%d %s" % (i, os.urandom(32).hex()))
		if group_lines:
			s.does("add group year")
		n = 0
		for k in range(lines + group_lines):
			if k < lines:
				# YEAR0's ONE spread evenly among them.
				mine = (k * one) // lines != ((k + 1) * one) // lines or contacts < 2
				who = "year0" if mine else "year%d" % (1 + k % (contacts - 1))
			else:
				who = "@year"
			if who == "year0":
				n += 1
			direction = "in" if k % 2 else "out"
			if who == "@year":
				direction = "out"
			s.does("add message %s %s %s at %d line%%20%d%%20word%d"
			       % (who, direction, line_id(k), BASE + STEP * k, k, k % 97))
	except RuntimeError as e:
		print("seed: %s" % e, file=sys.stderr)
		return 1
	print("seed: %d contacts, %d lines (%d with year0), %d in a group, in %.1f s; the longest wait %.3f s, %s"
	      % (contacts, lines, n, group_lines, time.monotonic() - began, s.worst, s.worst_line))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
