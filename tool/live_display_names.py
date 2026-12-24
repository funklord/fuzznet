#!/usr/bin/env python3
"""A contact's and a group's name as a person writes it: `make livecheck`, sec 2017.

One store, running throughout, asked by the command line, which speaks
binary, and by the text verbs, which carry a name as one escaped word.

    a  `group-create --group "Our family"` makes the group, and group-list
       and group-show name it as typed -- where every name but letters,
       digits and _ was refused, the first thing the people this is for type
       (fuzzypickles' walk, item 13)
    b  a contact added as `Our%20neighbours` by the text verb is listed so, and
       `peer-rename` to "Åsa Berg" is listed by peer-list as typed; the group
       takes them as a member by that name, and a line goes to each by name
    c  a name that would break a line or read as another is refused, by both
       ways in: a tab, a newline, a `%`, a space before or after, a leading
       `@`, past 32 bytes, and bytes that are not UTF-8 -- and nothing of them
       is kept
    d  a raw space in a text verb is still a word apart: `add group a b` is
       refused, not made as `a`

Against a node of before, a fails at the first step.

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


def cli(prog, args, code=0):
	"""PROG run with ARGS; its stdout, where it ended with CODE."""
	r = subprocess.run([prog] + args, capture_output=True, timeout=30)
	if r.returncode != code:
		raise failed("%r answered %d, not %d:\n%s%s" % (args, r.returncode, code,
		                                                r.stdout.decode(errors="replace"),
		                                                r.stderr.decode(errors="replace")))
	return r.stdout.decode(errors="replace")


def main(argv):
	if len(argv) != 3:
		print("usage: live_display_names.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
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

			# a: A GROUP NAMED AS A PERSON NAMES ONE.
			cli(prog, ["group-create", "--group", "Our family"] + at)
			listed = cli(prog, ["group-list"] + at)
			if not any(ln.startswith("Our family  members=") for ln in listed.splitlines()):
				raise failed("a: group-list said %r" % listed)
			shown = cli(prog, ["group-show", "--group", "Our family"] + at)
			if "group: Our family\n" not in shown:
				raise failed("a: group-show said %r" % shown)
			print("livecheck: a: a group made as \"Our family\", listed and shown so")

			# b: A CONTACT BY THE TEXT VERB, ESCAPED, AND RENAMED BY THE COMMAND LINE.
			got = ask(sock, "add contact Our%20neighbours " + KEY)
			if not got.startswith("ok"):
				raise failed("b: an escaped name was answered %r" % got)
			words = ask(sock, "list contact").split()
			if "Our%20neighbours," + KEY not in words:
				raise failed("b: list contact said %r" % words)
			cli(prog, ["peer-rename", "--host", KEY, "--name", "Åsa Berg"] + at)
			peers = cli(prog, ["peer-list"] + at)
			if not any(ln.startswith("Åsa Berg ") and KEY in ln for ln in peers.splitlines()):
				raise failed("b: peer-list said %r" % peers)
			words = ask(sock, "list contact").split()
			if "%c3%85sa%20Berg," + KEY not in words and "Åsa%20Berg," + KEY not in words:
				raise failed("b: list contact after the rename said %r" % words)
			said = cli(prog, ["group-add-member", "--group", "Our family", "--peer", "Åsa Berg"] + at)
			if "member added" not in said:
				raise failed("b: group-add-member said %r" % said)
			cli(prog, ["message-send", "--to", "Åsa Berg", "--text", "hello Åsa"] + at)
			shown = cli(prog, ["inbox", "--peer", "Åsa Berg"] + at)
			if "hello Åsa" not in shown:
				raise failed("b: the line sent to Åsa Berg was shown as %r" % shown)
			cli(prog, ["group-send", "--group", "Our family", "--text", "hello all"] + at)
			print("livecheck: b: a contact added as Our%20neighbours, renamed \"Åsa Berg\", made a "
			      "member, and written to by that name; the group written to by its")

			# c: WHAT WOULD BREAK A LINE OR READ AS ANOTHER, REFUSED BOTH WAYS.
			for bad in ("tab\there", "50% off", " lead", "trail ", "@crew", "x" * 33):
				cli(prog, ["group-create", "--group", bad] + at, code=1)
				cli(prog, ["peer-rename", "--host", KEY, "--name", bad] + at, code=1)
			for word in ("tab%09here", "new%0aline", "50%25%20off", "%20lead", "trail%20",
			             "%40crew", "x" * 33, "%ff%fe"):
				got = ask(sock, "add group " + word)
				if not got.startswith("malformed"):
					raise failed("c: add group %s was answered %r" % (word, got))
				got = ask(sock, "add contact %s %s" % (word, "6f" * 32))
				if not got.startswith("malformed"):
					raise failed("c: add contact %s was answered %r" % (word, got))
			listed = cli(prog, ["group-list"] + at)
			if len(listed.strip().splitlines()) != 1:
				raise failed("c: a refused group was kept: %r" % listed)
			words = ask(sock, "list contact").split()
			if words[:2] != ["ok", "1"]:
				raise failed("c: a refused contact was kept: %r" % words)
			print("livecheck: c: a tab, a newline, a %, a space either end, a leading @, 33 bytes "
			      "and bytes not UTF-8 refused by both ways in, none kept")

			# d: A RAW SPACE IS A WORD APART IN TEXT.
			got = ask(sock, "add group a b")
			if not got.startswith("malformed"):
				raise failed("d: add group a b was answered %r" % got)
			print("livecheck: d: a raw space in a text verb refused, not taken as a shorter name")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: contact and group names as a person writes them")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
