#!/usr/bin/env python3
"""A device restored from a backup beside a third that took what it wrote alone,
in every stream a person's things are kept in: `make livecheck`, sec 2184.

Three hosts of one person's. The first is backed up into a file, writes on while
the second hears it and the third is off, and is lost. Restored, with the second
asleep, it writes alone and the third takes that. Then the second wakes, and the
restored one mends its streams (sec 1764) and the third follows them (sec 1780).
`live_identity.py` h does this to the estate's own stream, whose first acts are
older than any backup; here it is the notes, the catalogue and the messages:

    a  with nothing of the three written when the backup was made, so the two
       lines of each part before their first record: the restored host starts
       again to mend them once, and not at every round
    b  with one of each written before it, and a line heard that was read after

and in both everything written, before the loss and alone, is on all three
hosts, each line once, without any of them started again for it.

`FZN_TUNE_CATCH_UP_S` is how long the restored host waits for the second, which
is asleep on purpose.

Against a daemon that cannot tell where such lines part, a counts some fifty
starts. Against one whose readers of a stream stay where they were when it is taken
back, a and b lack at the third what the first had written before it was lost.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_identity import expect_join, holds, restored, write  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0

WHO = ("first", "second", "third", "again")
CAROL = "ab" * 32
LOST = ("lost-a", "lost-b")
HEARD = 99
ALONE = ("alone-a", "alone-b", "alone-c", "alone-d")


def does(sock, line):
	"""`line` done at `sock`, asked again while the host starts or catches up."""
	end = time.monotonic() + 120.0
	while True:
		try:
			got = ask(sock, line).strip()
		except OSError as e:
			got = "no answer: %s" % e
		if got.startswith("ok"):
			return got
		if time.monotonic() > end or not ("no answer" in got or "catching up" in got):
			raise failed("%r answered %r" % (line[:80], got[:200]))
		time.sleep(0.5)


def writes(run, sock, word, n):
	"""One of each at `sock`, saying `word`: a note, a claim of a file of its own, a line."""
	path = os.path.join(run.scratch, word)
	with open(path, "w") as f:
		f.write("the file of %s\n" % word)
	run.roots[word] = does(sock, "put file " + path).split()[1][:64]
	does(sock, "add note top " + word)
	does(sock, "add catalog %s kind %s" % (run.roots[word], word))
	does(sock, "add message %s out %032x %s" % (CAROL, n, word))


def lacks(run, sock, words):
	"""What of `words` is missing at `sock`, as KIND:WORD, or said other than once."""
	try:
		notes = ask(sock, "list note top")
		claims = "".join(ask(sock, "list catalog " + run.roots[w]) for w in words)
		# A PAGE HOLDS WHAT A REPLY DOES: `ok FROM SHOWN MORE` and the rows.
		lines, more = [], "1"
		while more == "1":
			page = ask(sock, "list message %s %d" % (CAROL, len(lines))).split()
			if page[:1] != ["ok"] or len(page) < 4:
				return ["lines: %r" % page[:4]]
			more = page[3] if page[2] != "0" else "0"
			lines += [f.split(",") for f in page[4:]]
	except OSError:
		return ["no answer"]
	texts = [f[8] for f in lines if len(f) > 8]
	return (["note:" + w for w in words if notes.count(w) != 1] + ["claim:" + w for w in words if w not in claims]
	        + ["line:%s, %d time(s)" % (w, texts.count(w)) for w in words if texts.count(w) != 1])


def until_has(run, sock, words, what, within):
	end = time.monotonic() + within
	while True:
		left = lacks(run, sock, words)
		if not left:
			return
		if time.monotonic() > end:
			raise failed("%s lacks %s" % (what, "; ".join(left)))
		time.sleep(1.0)


def parted(run, sock_dir, phase, seeded):
	"""The three brought to where the second wakes and all has been written."""
	base = os.path.join(run.scratch, phase)
	os.mkdir(base)
	dirs = {w: os.path.join(base, w) for w in WHO}
	socks = {w: os.path.join(sock_dir, phase + w[:3]) for w in WHO[:3]}
	backup = os.path.join(base, "one.fzb")
	for w in WHO:
		os.mkdir(dirs[w])
	run.roots = {}
	command(run, ["--fuzznet-dir=" + dirs["first"], "--new-root"], None)
	up = {w: daemon(run, phase + w[:3], dirs[w], socks[w], extra=["--udp-port=span"]) for w in WHO[:3]}
	try:
		mine = ask(socks["first"], "get identity").split()[1]
		expect_join([socks["first"], socks["second"]])
		expect_join([socks["first"], socks["third"]])
		does(socks["first"], "add contact carol " + CAROL)
		words = list(seeded)
		for i, w in enumerate(seeded):
			writes(run, socks["first"], w, i + 1)
		if seeded:
			# AND A LINE HEARD, unread: that it was read is a mark in the stream and no
			# line, which nothing but the stream brings.
			does(socks["first"], "add message %s in %032x heard" % (CAROL, HEARD))
		write(socks["first"], "x/before", "1")
		for w in ("second", "third"):
			holds(socks[w], "x/before", "1", "%s: fixture: the %s never heard the first" % (phase, w))
			if seeded:
				until_has(run, socks[w], seeded, "%s: fixture: the %s" % (phase, w), 120.0)
		does(socks["first"], "put backup-file %s correct%%20horse" % backup)
		up["third"].stop()
		if seeded:
			does(socks["first"], "set message %s read %032x" % (CAROL, HEARD))
		for i, w in enumerate(LOST):
			writes(run, socks["first"], w, 16 + i)
		until_has(run, socks["second"], words + list(LOST), "%s: fixture: the second" % phase, 120.0)
		up["second"].stop()
		up["first"].stop()
		up["third"] = daemon(run, phase + "thi2", dirs["third"], socks["third"], extra=["--udp-port=span"])
		up["first"] = daemon(run, phase + "again", dirs["again"], socks["first"], extra=["--udp-port=span"])
		restored(socks["first"], backup, mine, phase)
		for i, w in enumerate(ALONE):
			writes(run, socks["first"], w, 32 + i)
		until_has(run, socks["third"], words + list(ALONE), "%s: fixture: the third" % phase, 150.0)
		up["second"] = daemon(run, phase + "sec2", dirs["second"], socks["second"], extra=["--udp-port=span"])
		time.sleep(15.0)
		writes(run, socks["first"], "next", 64)
		words += list(LOST) + list(ALONE) + ["next"]
	except BaseException:
		for d in up.values():
			d.stop()
		raise
	return up, socks, words


def mended_once(phase, up):
	"""Everything told, and then a while in which the restored host is not to start again."""
	time.sleep(45.0)
	starts = up["first"].log().count("starting again to take them in")
	if starts != 1:
		raise failed("%s: the restored host started again %d time(s) to mend, not once" % (phase, starts))


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_restored_third.py PATH_TO_FUZZNETD [PHASES]", file=sys.stderr)
		return 2
	if not os.environ.get("FZN_TUNE_CATCH_UP_S"):
		print("live_restored_third.py: set FZN_TUNE_CATCH_UP_S as the Makefile does", file=sys.stderr)
		return 2
	phases = argv[2] if len(argv) == 3 else "ab"

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		up = {}
		try:
			if "a" in phases:
				# THE STREAMS EMPTY AT THE BACKUP.
				up, socks, words = parted(run, sock_dir, "a", ())
				for w in ("second", "first", "third"):
					until_has(run, socks[w], words, "a: the " + w, 240.0)
				mended_once("a", up)
				for d in up.values():
					d.stop()
				print("livecheck: a: streams empty at the backup mended at one start, all of it on all three")
			if "b" in phases:
				up, socks, words = parted(run, sock_dir, "b", ("seed",))
				for w in ("second", "first", "third"):
					until_has(run, socks[w], words, "b: the " + w, 240.0)
					unread = ask(socks[w], "get message %s unread" % CAROL).split()
					if unread[:2] != ["ok", "0"]:
						raise failed("b: the %s says %r unread of a line read before the loss" % (w, unread))
				mended_once("b", up)
				for d in up.values():
					d.stop()
				print("livecheck: b: and streams that had begun by then")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in up.values():
				d.stop()
	print("livecheck: what a restored host wrote alone, and what it had written before, on all three")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
