#!/usr/bin/env python3
"""A contact's file fetched by the serving socket's way: `make livecheck`,
secs 1593-1594.

Two users over loopback, A and B, contacts by B's card, each serving UDP.
Once B's round has learned A's hello, B's asks to A leave from B's serving
socket (sec 1036) and A's answers come back there, to be relayed to the
socket awaiting them. A attaches a file to a line; B fetches it.

    a  A answers B's fetch at B's serving port -- the way under test, not
       the leg's own socket
    b  the file is whole within FETCH_S, the same bytes: read one datagram
       a pass, the serving socket overflowed under each 67-piece answer and
       8 MB took minutes (fuzzypickles' inbox 20261201T1121Z)
    c  no message number A answered twice with different replies: a fetch
       leg numbered on from the round's caller, and the answer routed back
       by number went to the other's socket

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import collections
import os
import re
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_pairing import KEPT_RE, ROUND_END_RE, a_round_more  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0

SIZE = 8 * 1000 * 1000
# Seconds for the whole file. Two at most on an idle machine since sec 1594;
# minutes before it.
FETCH_S = 60.0
PUT_S = 60.0
REPLIED_RE = re.compile(r"replied [0-9a-f]{8} message (\d+), (\d+) byte\(s\) in \d+ of \d+ "
                        r"piece\(s\)(?:, kept)?, to 127\.0\.0\.1:(\d+)")


def put(sock_path, path):
	"""`put file PATH`, its answer waited for up to PUT_S once: hashing and
	keeping the file holds the loop, past `ask`'s five seconds on a loaded
	machine."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(min(PUT_S, max(1.0, live_trim.left())))
	try:
		s.connect(sock_path)
		s.sendall(("put file %s\n" % path).encode())
		buf = b""
		while b"\n" not in buf and len(buf) < 4096:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	except OSError as e:
		raise failed("setup: put file was not answered: %s" % e)
	finally:
		s.close()
	return buf.decode(errors="replace").split()


def until(what, test, wait):
	limit = time.monotonic() + wait
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() > limit:
			raise failed("%s, after %.0f s" % (what, wait))
		time.sleep(0.5)


def main(argv):
	if len(argv) != 2:
		print("usage: live_fetch_serving.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(27900, 2, 300, 2)
	port = {"a": str(base), "b": str(base + 1)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				up(who, who + "1")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			card = ask(socks["b"], "get card bob")
			if not card.startswith("ok FZC1:"):
				raise failed("setup: get card answered %r" % card)
			got = ask(socks["a"], "add contact bob " + card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["b"]:
				raise failed("setup: add contact by card answered %r" % got)
			started["b"].wait_for(KEPT_RE, "B keeping A's request", a_round_more(30.0))
			expect(socks["b"], "b", "grant request %s alice" % keys["a"], "ok")
			for who in ("b", "a"):
				started.pop(who).stop()
				up(who, who + "2").wait_for(ROUND_END_RE, "%s's round" % who.upper())
			# B'S NEXT ROUND learns where A said hello from (sec 697), and
			# its asks to A leave from the serving socket after it.
			until("setup: B's second round never ended",
			      lambda: len(ROUND_END_RE.findall(started["b"].log())) >= 2, 90.0)

			src = os.path.join(scratch, "film")
			with open(src, "wb") as f:
				f.write(os.urandom(SIZE))
			kept = put(socks["a"], src)
			if len(kept) < 2 or kept[0] != "ok":
				raise failed("setup: put file answered %r" % kept)
			root = kept[1][:64]
			expect(socks["a"], "a", "add message bob out %s attach %s film.mkv"
			       % ("57" * 16, root), "ok")
			ref = until("setup: B never filed the attachment's line",
			            lambda: (lambda l, at: l[at:].split(",")[0].split(" ")[0]
			                     .split("%20")[0] if at >= 0 else None)(
			                    *(lambda l: (l, l.find("fzn:file/" + root + "/")))(
			                            ask(socks["b"], "list message " + keys["a"]))),
			            60.0).split("/")
			expect(socks["b"], "b", "fetch file %s%s%016x" % (ref[1], ref[2], int(ref[3])), "ok")
			began = time.monotonic()
			until("b: B never held the file whole",
			      lambda: ask(socks["b"], "get file " + root).split()[4:5] == ["whole"], FETCH_S)
			took = time.monotonic() - began
			out = os.path.join(scratch, "out")
			expect(socks["b"], "b", "get file %s %s" % (root, out), "ok")
			with open(src, "rb") as f, open(out, "rb") as g:
				if f.read() != g.read():
					raise failed("b: the file B exported is not the one A put")

			answers = collections.defaultdict(set)
			ports = collections.Counter()
			for msg, length, to in REPLIED_RE.findall(started["a"].log()):
				answers[msg].add(length)
				if int(length) > 60000:
					ports[to] += 1
			if not ports or ports.most_common(1)[0][0] != port["b"]:
				raise failed("a: A answered B's fetch at %r, not at B's serving port %s"
				             % (dict(ports), port["b"]))
			print("livecheck: a: A answered B's fetch at B's serving port, %d answer(s)"
			      % ports[port["b"]])
			print("livecheck: b: B fetched %d MB from A by that way in %.1f s, the same bytes"
			      % (SIZE // 1000000, took))
			twice = sorted(m for m, lengths in answers.items() if len(lengths) > 1)
			if twice:
				raise failed("c: A answered %d message number(s) twice with different "
				             "replies, %s first" % (len(twice), twice[0]))
			print("livecheck: c: no message number of B's answered twice differently")
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a contact's file is fetched by the serving socket's way")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
