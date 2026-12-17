#!/usr/bin/env python3
"""More notes than a host could once hold, kept and carried: `make livecheck`,
sec 914.

A is an estate's root and B a member of it, joined by a card.

    a  A takes 2500 notes, past the 256 it refused beyond and past a full index page,
       and lists them all
    a2 and each page of them costs the page, in CPU, so a listing is not the square of
       what is held (sec 940)
    b  B, started after, holds all 2500 within its rounds (sec 942)
    b2 and their texts in minutes, not 16 a round (sec 944)
    a3 A's `list search in notes heron` finds the one note whose text says it, among
       all 2500, within a second (sec 1287 step 4)
    b3 and B's finds it too, from the text it was carried

Against a daemon bound at 256 claims, a stops at the 257th. Against one working out
the list for each page, a2 runs far past its ticks. Against a slot not in whole pieces, b stops short.

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, each daemon in its own
process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_many_contacts import cpu_ticks  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0

NOTES = 2500
# Sixteen a turn: 130 s at load 50 (2026-12-17), a tenth of that on an idle machine, and
# the wait ends as they are there.
TEXTS_WAIT_S = 500.0
# CPU ticks a listing of NOTES may take, rounds landing in it included.
LISTING_TICKS = 40
# The note whose text is searched for, and how long a search of them all may take.
HERON = 1234
SEARCH_S = 1.0


def held(sock):
	"""How many notes `sock`'s host lists at the top."""
	words = ask(sock, "list note top").split()
	if len(words) < 2 or words[0] != "ok" or not words[1].isdigit():
		raise failed("list note top answered %r" % words[:3])
	return int(words[1])


def listed(sock):
	"""Every page of `list note top` read: the ids that came back."""
	seen, at, total = [], 0, None
	while total is None or at < total:
		words = ask(sock, "list note top %d" % at).split()
		if len(words) < 3 or words[0] != "ok":
			raise failed("a2: list note top %d answered %r" % (at, words[:3]))
		total = int(words[1])
		seen += [w.split(",")[0] for w in words[3:]]
		at += len(words) - 3
	return seen


def found_by(sock, phase, heron):
	"""`sock`'s host finds the heron's note, alone, by a word of its text."""
	began = time.monotonic()
	words = ask(sock, "list search in notes heron").split()
	took = time.monotonic() - began
	if len(words) != 4 or words[:3] != ["ok", "1", "0"] \
	   or words[3].split(",")[:2] != ["notes", heron]:
		raise failed("%s: list search in notes heron answered %r" % (phase, words[:4]))
	if took > SEARCH_S:
		raise failed("%s: a search of %d notes took %.1f s" % (phase, NOTES, took))
	print("livecheck: %s: the heron found among %d notes in %.2f s" % (phase, NOTES, took))


def main(argv):
	if len(argv) != 2:
		print("usage: live_many_notes.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port = str(28300 + (os.getpid() % 300))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		a_dir, b_dir = os.path.join(scratch, "a"), os.path.join(scratch, "b")
		a_sock, b_sock = os.path.join(sock_dir, "a"), os.path.join(sock_dir, "b")
		os.mkdir(a_dir)
		os.mkdir(b_dir)
		a = b = None
		try:
			command(run, ["--fuzznet-dir=" + a_dir, "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + b_dir, "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + a_dir, "--pair=" + prekey, "--delegable"], None)
			command(run, ["--fuzznet-dir=" + b_dir, "--accept=" + card, "--join"], None)

			a = daemon(run, "a0", a_dir, a_sock, extra=["--udp-port=" + port])
			began = time.monotonic()
			for i in range(NOTES):
				reply = ask(a_sock, "add note top n%d" % i)
				if not reply.startswith("ok"):
					raise failed("a: note %d answered %r" % (i, reply))
				if i == HERON:
					heron = reply.split()[1]
			reply = ask(a_sock, "set note %s text a heron by the pond" % heron)
			if not reply.startswith("ok"):
				raise failed("a: the heron's text answered %r" % reply)
			if held(a_sock) != NOTES:
				raise failed("a: A lists %d of %d" % (held(a_sock), NOTES))
			print("livecheck: a: A took %d notes in %.0f s" % (NOTES, time.monotonic() - began))

			before = cpu_ticks(a.proc.pid)
			seen = listed(a_sock)
			ticks = cpu_ticks(a.proc.pid) - before
			if len(set(seen)) != NOTES or len(seen) != NOTES:
				raise failed("a2: %d rows, %d notes, of %d" % (len(seen), len(set(seen)), NOTES))
			if ticks > LISTING_TICKS:
				raise failed("a2: a listing of %d took %d CPU ticks" % (NOTES, ticks))
			print("livecheck: a2: every page of %d read back in %d CPU ticks" % (NOTES, ticks))
			found_by(a_sock, "a3", heron)

			b = daemon(run, "b0", b_dir, b_sock, extra=["--root-at", "127.0.0.1", port])
			began = time.monotonic()
			until = began + 300.0
			count = 0
			while time.monotonic() < until:
				count = held(b_sock)
				if count == NOTES:
					break
				time.sleep(2.0)
			if count != NOTES:
				raise failed("b: B holds %d of %d after 300 s" % (count, NOTES))
			print("livecheck: b: B held all %d in %.0f s" % (NOTES, time.monotonic() - began))

			# b2: and their texts, past a round's batch of 16 (sec 944).
			began = time.monotonic()
			kept = 0
			while time.monotonic() - began < TEXTS_WAIT_S and kept < NOTES:
				words = ask(b_sock, "remove text unused").split()
				kept = int(words[2]) if len(words) == 3 and words[0] == "ok" else kept
				time.sleep(0.5)
			if kept < NOTES:
				raise failed("b2: B holds %d texts of %d after %.0f s"
				             % (kept, NOTES, TEXTS_WAIT_S))
			print("livecheck: b2: B held all %d texts in %.0f s"
			      % (NOTES, time.monotonic() - began))
			found_by(b_sock, "b3", heron)
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in (b, a):
				if d:
					d.stop()
	print("livecheck: a host keeps and carries more notes than it once could")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
