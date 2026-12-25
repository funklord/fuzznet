#!/usr/bin/env python3
"""A write asked again after its answer did not come is done once: `make livecheck`, sec 2027.

A client that waits for an answer and gets none cannot tell a node that did
nothing from one that did it and was slow to say so; a person then sends
again. Here the node is stopped (SIGSTOP) while the typed client asks --
`rpc_probe SOCKET asked ...`, a second's wait -- so the request is written
and not answered; the node is let go, does it, and the client asks again
under the same id, as the GUI does when a person presses Enter again:

    a  a line to a group by its key, in binary: the first ask answered
       FZN_RPC_ERR_TIMEOUT (not "send failed"), the second ok, the group
       holding the line once
    b  the same by the group's name, which goes by the verb `add message`
    c  a note made under the caller's asked id: both asks name one note,
       and `list note top` lists it once
    d  a group made under the caller's asked id: the second ask answers the
       group the first made, and `list group` holds it once
    e  the same words under another id are another line

Before sec 2027 the client answered silence as a failed send and drew a new
id at each call, so a person who pressed Enter again after "not sent" sent
it twice; the node too wrote the same line's record again when asked twice.

BOUNDED FROM INSIDE as live_rpc.py is: one deadline, the daemon in its own
process group, checked gone, and let go on every path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_rpc import binary  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 100.0

GROUPS = 0x0D    # FZN_CMD_GROUPS, wire/cmd.h
TIMEOUT = -56    # FZN_RPC_ERR_TIMEOUT, local/rpc_err.h


def lines_saying(sock, group, text):
	"""How many of GROUP's lines say TEXT, by the verb's listing."""
	words = ask(sock, "list message @" + group).split()
	if len(words) < 4 or words[0] != "ok":
		raise failed("list message @%s answered %r" % (group, words[:4]))
	shown = int(words[2])
	return sum(1 for item in words[4:4 + shown] if urllib.parse.unquote(item.split(",")[-1]) == text)


def group_key(sock, name):
	"""GROUP's id, from the groups listed in binary."""
	got = binary(sock, bytes([GROUPS, 0x80]))
	for m in got[:-1]:
		if m[:2] == bytes([GROUPS, 0x81]) and m[48:48 + m[47]].decode() == name:
			return m[2:34]
	raise failed("no group %s among %r" % (name, got))


def probe(run, sock, kind, who, text, ident, wait_ms):
	"""One write by the typed client: (rc, made, what it said)."""
	r = subprocess.run([run.probe, sock, "asked", kind, who, text, ident, str(wait_ms)],
	                   capture_output=True, text=True, timeout=min(30.0, live_trim.left()))
	if r.returncode != 0 or not r.stdout.startswith("rc="):
		raise failed("rpc_probe asked %s answered %d: %s%s" % (kind, r.returncode, r.stdout, r.stderr))
	words = r.stdout.strip().split(" ", 3)
	return int(words[0][3:]), words[1][5:], words[3][5:] if len(words) > 3 else ""


def twice(run, d, sock, tag, kind, who, text, ident):
	"""Asked of a stopped node, then again of it let go: both answers."""
	os.killpg(d.proc.pid, signal.SIGSTOP)
	try:
		first = probe(run, sock, kind, who, text, ident, 1000)
	finally:
		os.killpg(d.proc.pid, signal.SIGCONT)
	if first[0] != TIMEOUT:
		raise failed("%s: a request the node did not answer was answered %d (%s), not the timeout"
		             % (tag, first[0], first[2]))
	time.sleep(1.0)
	second = probe(run, sock, kind, who, text, ident, 10000)
	if second[0] != 0:
		raise failed("%s: asked again by its id, answered %d (%s)" % (tag, second[0], second[2]))
	return first, second


def main(argv):
	if len(argv) != 3:
		print("usage: live_asked.py PATH_TO_FUZZNETD PATH_TO_RPC_PROBE", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.probe = os.path.abspath(argv[2])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "s")
		sock = os.path.join(sock_dir, "s")
		os.mkdir(store)
		d = None
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "s0", store, sock)
			said = ask(sock, "add group crew")
			if not said.startswith("ok"):
				raise failed("setup: the group was not made: %r" % said)
			key = group_key(sock, "crew").hex()

			# a: a line by the group's key, in binary.
			twice(run, d, sock, "a", "line", key, "say once", "a1" * 16)
			held = lines_saying(sock, "crew", "say once")
			if held != 1:
				raise failed("a: a line asked twice by one id is held %d time(s)" % held)
			print("livecheck: a: a line in binary unanswered was the timeout, asked again by its id"
			      " ok, and held once")

			# b: the same by the group's name, by the verb.
			twice(run, d, sock, "b", "line", "crew", "say it once", "b2" * 16)
			held = lines_saying(sock, "crew", "say it once")
			if held != 1:
				raise failed("b: a line asked twice by the verb by one id is held %d time(s)" % held)
			print("livecheck: b: a line by the verb unanswered was the timeout, asked again ok, and held"
			      " once")

			# c: a note made under one asked id.
			first, second = twice(run, d, sock, "c", "note", "asked once", "-", "c3" * 16)
			listed = ask(sock, "list note top")
			many = listed.count("asked%20once")
			if second[1] == "00" * 32 or many != 1:
				raise failed("c: a note asked twice answered %s and is listed %d time(s): %r"
				             % (second[1], many, listed[:300]))
			print("livecheck: c: a note made unanswered, asked again by its asked id: one note, its id"
			      " answered")

			# d: a group made under one asked id.
			first, second = twice(run, d, sock, "d", "group", "crew2", "-", "d4" * 16)
			made = group_key(sock, "crew2").hex()
			groups = ask(sock, "list group")
			if second[1] != made or groups.count("crew2") != 1:
				raise failed("d: a group asked twice answered %s where it is %s, listed %r"
				             % (second[1], made, groups[:300]))
			print("livecheck: d: a group made unanswered, asked again by its asked id: the one group's"
			      " id answered")

			# e: the same words under another id are another line.
			rc = probe(run, sock, "line", key, "say once", "e5" * 16, 10000)[0]
			held = lines_saying(sock, "crew", "say once")
			if rc != 0 or held != 2:
				raise failed("e: the same words by a second id answered %d and are held %d time(s)"
				             % (rc, held))
			print("livecheck: e: the same words by another id are another line")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				try:
					os.killpg(d.proc.pid, signal.SIGCONT)
				except OSError:
					pass
				d.stop()
	print("livecheck: a write asked again by its id after no answer is done once")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
