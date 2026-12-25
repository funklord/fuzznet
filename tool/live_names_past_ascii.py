#!/usr/bin/env python3
"""A name past ASCII is the estate's name too: `make livecheck`, sec 2078.

One store, running throughout. A contact is named "Mum & Dad", then renamed
"\u00c5sa Berg" by the command line, which speaks binary, as fuzzypickles' peer
rename does; then rounds are made to come (sec 1004).

    a  the contact is still "\u00c5sa Berg" after the rounds, and the estate's
       cell for its name holds it -- where the setting carrying a name took
       printable ASCII alone, the cell kept "Mum & Dad", and the next round
       named the contact back to it, saying "1 contact(s) named as the
       estate names them" (fuzzypickles, 2026-12-25)
    b  "Joe Berg" after it, the control: an ASCII name was always carried
    c  a name of 32 bytes, every one past ASCII but its spaces, is carried
       whole
    d  the estate's cell set to a name past ASCII, escaped, as a sibling's
       rename arrives, and the next round names the contact so here

Against a daemon whose name cell takes the name's bytes as they are, a
fails; against one that reads the cell's bytes as the name, d does.

BOUNDED: one deadline; the daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 180.0

KEY = "7a" * 32
ROUNDS = 2


def cli(prog, args):
	"""PROG run with ARGS; its stdout and stderr, where it ended with 0."""
	r = subprocess.run([prog] + args, capture_output=True, timeout=30)
	out = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
	if r.returncode != 0:
		raise failed("%r answered %d:\n%s" % (args, r.returncode, out))
	return out


def named(sock):
	"""The contact's name as `list contact` gives it, unescaped."""
	for row in ask(sock, "list contact").split()[3:]:
		f = row.split(",")
		if len(f) >= 2 and f[1] == KEY:
			return urllib.parse.unquote(f[0], errors="strict")
	raise failed("the contact is not listed")


def rounds(sock, d, tag):
	"""ROUNDS rounds, each started by a group made (sec 1004)."""
	for k in range(ROUNDS):
		before = len(ROUND_DONE_RE.findall(d.log()))
		ask(sock, "add group %s%d" % (tag, k))
		limit = time.monotonic() + 40.0
		while len(ROUND_DONE_RE.findall(d.log())) <= before:
			if time.monotonic() > limit:
				raise failed("%s: no round came after a group was made" % tag)
			time.sleep(0.25)


def renamed_and_kept(prog, sock, d, at, tag, name):
	"""NAME given by the command line, and kept through the rounds."""
	cli(prog, ["peer-rename", "--host", KEY, "--name", name] + at)
	if named(sock) != name:
		raise failed("%s: the rename was not taken: %r" % (tag, named(sock)))
	rounds(sock, d, tag)
	got = named(sock)
	if got != name:
		raise failed("%s: after %d rounds the contact is %r, not %r" % (tag, ROUNDS, got, name))
	# THE CELL HOLDS IT, escaped past ASCII: `ok RANK VALUE`, the value
	# escaped once more for the line.
	cell = ask(sock, "get setting estate contact/name/" + KEY[:32]).split(" ", 2)
	value = urllib.parse.unquote(cell[2], errors="strict") if len(cell) == 3 and cell[0] == "ok" else None
	if value is None or not value.isascii() or urllib.parse.unquote(value, errors="strict") != name:
		raise failed("%s: the estate's cell for the name holds %r" % (tag, cell))


def main(argv):
	if len(argv) != 3:
		print("usage: live_names_past_ascii.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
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
			got = ask(sock, "add contact Mum%20&%20Dad " + KEY)
			if not got.startswith("ok"):
				raise failed("the contact was answered %r" % got)
			rounds(sock, d, "first")
			if named(sock) != "Mum & Dad":
				raise failed("the contact is %r, not \"Mum & Dad\"" % named(sock))

			renamed_and_kept(prog, sock, d, at, "a", "\u00c5sa Berg")
			print("livecheck: a: \"Mum & Dad\" renamed \"\u00c5sa Berg\", and kept through %d "
			      "rounds" % ROUNDS)
			renamed_and_kept(prog, sock, d, at, "b", "Joe Berg")
			print("livecheck: b: then \"Joe Berg\", kept")
			wide = "\u00e5\u00e4\u00f6 \u00c5\u00c4\u00d6 \u00e9\u00e8\u00ea \u00fc\u00df\u00f8 \u00e6\u00e7"
			if len(wide.encode()) != 32:
				raise failed("c: the name is %d bytes" % len(wide.encode()))
			renamed_and_kept(prog, sock, d, at, "c", wide)
			print("livecheck: c: a name of 32 bytes past ASCII, kept whole")

			# d: THE CELL AS A SIBLING'S RENAME ARRIVES: "%c3%96rjan", escaped
			# once more for the verb's line.
			got = ask(sock, "set setting estate contact/name/%s %%25c3%%2596rjan" % KEY[:32])
			if not got.startswith("ok"):
				raise failed("d: the cell was set as %r" % got)
			rounds(sock, d, "d")
			if named(sock) != "\u00d6rjan":
				raise failed("d: the round named the contact %r, not \"\u00d6rjan\"" % named(sock))
			print("livecheck: d: the estate's cell, escaped, named the contact \"\u00d6rjan\" here")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: a name past ASCII is the estate's name too")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
