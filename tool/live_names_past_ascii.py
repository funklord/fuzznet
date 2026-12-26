#!/usr/bin/env python3
"""A name past ASCII is the estate's name too: `make livecheck`, secs 2078
and 2087.

One store, running throughout. A contact is named "Mum & Dad", then renamed
"\u00c5sa Berg" by the command line, which speaks binary, as fuzzypickles' peer
rename does; then rounds are made to come (sec 1004).

    a  the contact is still "\u00c5sa Berg" after the rounds, and the estate's
       cell for its name holds it as it stands, UTF-8 (sec 2087) -- where the
       setting carrying a name took printable ASCII alone, the cell kept
       "Mum & Dad", and the next round named the contact back to it, saying
       "1 contact(s) named as the estate names them" (fuzzypickles,
       2026-12-25); sec 2078 then wrote it escaped, "%c3%85sa Berg"
    b  "Joe Berg" after it, the control: an ASCII name was always carried
    c  a name of 32 bytes, every one past ASCII but its spaces, is carried
       whole
    d  the estate's cell set to a name past ASCII, escaped, as a host of
       sec 2078 wrote it and as its rename arrives, and the next round names
       the contact so here: the old cells are still read
    e  a second estate, a root and a member joined to it: the member named
       "\u00c5sas telefon" by the command line's config-set, which shows it
       back as it is, and the root holds that name for the member, carried
       estate-wide (sec 2087) -- where a setting's value was printable ASCII
       the command line was refused, "text that does not print"; a name with
       a right-to-left override in it is refused, and so is one with a
       control; `get hostup` finds the host by the name, on itself and on
       its root

Against a daemon whose cells take printable ASCII alone, a fails (the cell
holds "%c3%85sa Berg") and so does e; against one that reads the cell's bytes
as the name, d does.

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
from live_rejoin import ROUND_DONE_RE, command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0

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
	# THE CELL HOLDS IT AS IT STANDS, UTF-8 (sec 2087): `ok RANK VALUE`, the
	# value escaped for the line, a space and a `%` and no letter past ASCII.
	cell = ask(sock, "get setting estate contact/name/" + KEY[:32]).split(" ", 2)
	value = urllib.parse.unquote(cell[2], errors="strict") if len(cell) == 3 and cell[0] == "ok" else None
	if value != name:
		raise failed("%s: the estate's cell for the name holds %r, not %r" % (tag, cell, name))


HOST_NAME = "\u00c5sas telefon"


def host_named(run, prog, scratch, sock_dir):
	"""e: a member named past ASCII by the command line, and its root holding
	the name for it."""
	base = free_slot(26300, 2, 300, 2)
	port = {"r": str(base), "m": str(base + 1)}
	dirs = {k: os.path.join(scratch, "e-" + k) for k in port}
	socks = {k: os.path.join(sock_dir, "e" + k) for k in port}
	started = {}
	try:
		for d in dirs.values():
			os.mkdir(d)
		command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
		prekey = command(run, ["--fuzznet-dir=" + dirs["m"], "--prekey"], None)
		member = prekey[4:68]
		card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
		command(run, ["--fuzznet-dir=" + dirs["m"], "--accept=" + card, "--join"], None)
		started["r"] = daemon(run, "e-r", dirs["r"], socks["r"], extra=["--udp-port=" + port["r"]])
		started["m"] = daemon(run, "e-m", dirs["m"], socks["m"],
		                      extra=["--udp-port=" + port["m"], "--root-at", "127.0.0.1", port["r"]])
		started["m"].wait_for(ROUND_DONE_RE, "the member's first round", within=60.0)
		at = ["--node-socket", socks["m"]]
		cli(prog, ["config-set", "--key", "host/name", "--value", HOST_NAME] + at)
		shown = cli(prog, ["config-get", "--key", "host/name"] + at)
		if not shown.startswith(HOST_NAME + "  ["):
			raise failed("e: the command line shows the host's name as %r" % shown)
		for bad in ("\u202efdp.exe", "a\u0085b"):
			r = subprocess.run([prog, "config-set", "--key", "host/name", "--value", bad] + at,
			                   capture_output=True, timeout=30)
			if r.returncode == 0:
				raise failed("e: a name %r that hides what it says was taken" % bad)
		until = time.monotonic() + 120.0
		while True:
			cell = ask(socks["r"], "get setting host=%s host/name" % member).split(" ", 2)
			if len(cell) == 3 and cell[0] == "ok" \
			   and urllib.parse.unquote(cell[2], errors="strict") == HOST_NAME:
				break
			if time.monotonic() > until:
				raise failed("e: the root holds the member's name as %r" % cell)
			time.sleep(0.5)
		# FOUND BY ITS NAME, one word of the line, its space %20: by itself and
		# by its root, which knows it as a sibling.
		for who in ("m", "r"):
			got = ask(socks[who], "get hostup " + HOST_NAME.replace(" ", "%20"))
			if not got.startswith("ok"):
				raise failed("e: %s found no host named %r: %r" % (who, HOST_NAME, got))
		print("livecheck: e: a host named \"%s\" by the command line, shown so, its root "
		      "holds the name, and both find it by it; an override and a control refused"
		      % HOST_NAME)
	finally:
		for d in started.values():
			d.stop()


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

			host_named(run, prog, scratch, sock_dir)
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
