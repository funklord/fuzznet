#!/usr/bin/env python3
"""A name as a person writes it, carried by every way that names one: `make livecheck`, sec 2037.

Sec 2017 let "Our family" be a name; this asks every path that carries one
which sec 2017 did not reach, by the command line, which speaks binary.

    a  a note shared with the contact "Our Bob" and with the group "Our
       family" -- where both answered the usage "add share SUBTREE @GROUP",
       the name copied raw into the verb's line (fuzzypickles 20261225T0038Z)
    b  a file shared with each, and taken back
    c  the contact's position fetched, and its past calls asked -- each was
       refused before it was asked, "invalid name" or a malformed request
    d  a call rung to "Our Bob" reaches the ring and is refused there for the
       host it lacks, by name, not as a malformed request
    e  two names that look the same: a zero-width space, a left-to-right mark,
       a word joiner and a byte order mark refused, by both ways in, and
       nothing of them kept; a family emoji, joined by zero-width joiners,
       taken

Against a node and client of before, a fails at its first step.

BOUNDED: one deadline; the daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 150.0

KEY = "5e" * 32
OTHER = "6f" * 32


def cli(prog, args, code=0):
	"""PROG run with ARGS; its stdout and stderr, where it ended with CODE."""
	r = subprocess.run([prog] + args, capture_output=True, timeout=30)
	out = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
	if r.returncode != code:
		raise failed("%r answered %d, not %d:\n%s" % (args, r.returncode, code, out))
	return out


def main(argv):
	if len(argv) != 3:
		print("usage: live_names_carried.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	d = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "s")
		sock = os.path.join(sock_dir, "s")
		at = ["--node-socket", sock]
		try:
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "s", store, sock)
			got = ask(sock, "add contact Our%20Bob " + KEY)
			if not got.startswith("ok"):
				raise failed("the contact was answered %r" % got)
			cli(prog, ["group-create", "--group", "Our family"] + at)
			cli(prog, ["group-add-member", "--group", "Our family", "--peer", "Our Bob"] + at)

			# a: A NOTE SHARED WITH EACH.
			said = cli(prog, ["notes-add", "--title", "for Bob", "--text", "hello"] + at)
			note = [w for w in said.split() if len(w) == 64]
			if not note:
				raise failed("a: notes-add said %r" % said)
			note = note[0]
			cli(prog, ["notes-share", "--id", note, "--to", "Our Bob"] + at)
			cli(prog, ["notes-share", "--id", note, "--to-group", "Our family"] + at)
			words = ask(sock, "list share").split()
			if not any(w.startswith(note + ",Our%20Bob") for w in words) \
			   or not any(w.startswith(note + ",@Our%20family") for w in words):
				raise failed("a: list share said %r" % words)
			cli(prog, ["notes-unshare", "--id", note, "--to", "Our Bob"] + at)
			words = ask(sock, "list share").split()
			if any(w.startswith(note + ",Our%20Bob") for w in words):
				raise failed("a: the contact's share was not taken back: %r" % words)
			print("livecheck: a: a note shared with \"Our Bob\" and \"Our family\", listed as one "
			      "word each, and taken back from the contact")

			# b: A FILE SHARED WITH EACH.
			path = os.path.join(scratch, "f")
			with open(path, "wb") as f:
				f.write(b"a file for Bob\n" * 64)
			said = cli(prog, ["blob-add", "--file", path, "--private"] + at)
			root = [ln.split()[1] for ln in said.splitlines() if ln.startswith("root: ")]
			if not root:
				raise failed("b: blob-add said %r" % said)
			root = root[0]
			cli(prog, ["blob-share", "--root", root, "--to", "Our Bob"] + at)
			cli(prog, ["blob-share", "--root", root, "--to-group", "Our family"] + at)
			cli(prog, ["blob-unshare", "--root", root, "--to", "Our Bob"] + at)
			print("livecheck: b: a file shared with \"Our Bob\" and \"Our family\", and taken back")

			# c: THE CONTACT'S POSITION AND PAST CALLS ASKED BY NAME.
			cli(prog, ["location-fetch", "--name", "Our Bob"] + at)
			said = cli(prog, ["call-history", "--peer", "Our Bob"] + at)
			if "no calls with Our Bob" not in said:
				raise failed("c: call-history said %r" % said)
			print("livecheck: c: the position of \"Our Bob\" fetched, and their past calls asked")

			# d: A CALL RUNG BY NAME REACHES THE RING.
			said = cli(prog, ["call", "--to", "Our Bob"] + at, code=1)
			if "Our Bob is no contact whose host is reached" not in said:
				raise failed("d: a call to Our Bob said %r" % said)
			print("livecheck: d: a call to \"Our Bob\" refused at the ring, by name")

			# e: TWO NAMES THAT LOOK THE SAME.
			for bad in ("Bob\u200b", "\u200eBob", "Bo\u2060b", "\ufeffBob", "Bo\u00adb"):
				cli(prog, ["peer-rename", "--host", KEY, "--name", bad] + at, code=1)
				cli(prog, ["group-create", "--group", bad] + at, code=1)
			for word in ("Bob%e2%80%8b", "%e2%80%8eBob", "Bo%e2%81%a0b", "%ef%bb%bfBob", "Bo%c2%adb"):
				got = ask(sock, "add contact %s %s" % (word, OTHER))
				if not got.startswith("malformed"):
					raise failed("e: add contact %s was answered %r" % (word, got))
			words = ask(sock, "list contact").split()
			if words[:2] != ["ok", "1"] or "Our%20Bob," + KEY not in words:
				raise failed("e: a refused name was kept: %r" % words)
			family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
			cli(prog, ["peer-rename", "--host", KEY, "--name", family] + at)
			peers = cli(prog, ["peer-list"] + at)
			if not any(ln.startswith(family + " ") for ln in peers.splitlines()):
				raise failed("e: peer-list said %r" % peers)
			print("livecheck: e: invisible format characters refused both ways in, none kept; "
			      "an emoji joined by zero-width joiners taken")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: a name as a person writes it, carried by every way that names one")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
