#!/usr/bin/env python3
"""A call of another host's procedure answered wide, in pieces sent at once: sec 2082.

Two hosts of one estate, A the root and B joined, both `node/test/ext_daemon`
built with faults (`make fuzznetd-faults`), which behaves as the plain build
until a fault is named. A's `page TOTAL FROM` pages a status of TOTAL bytes as
netcfgd's `ask` pages its own, as wide as its caller reads whole
(`fzn_daemon_call_room`).

    a  B reads A's 7000-byte status in text, page by page, as netcfgd's client
       did: seven calls or more, each a round trip; and in binary, wide: one
       call, the whole of it. 65536 bytes come back in one call, 65537 are
       refused there; A's `rrpc/answer-max` at 8192 holds A's answers to it
    b  A dropping one datagram it sends in five (FZN_FAULT_LOSS=20): B's
       wide calls of 60000 bytes, some 60 pieces each, still come back whole,
       the pieces lost asked again
    c  A made a host from before (the refusal point `rrpc.wide`): B's wide
       call is answered no RESULT, is asked again the old way and answered so,
       a page a line holds, and B says so in its log
    d  A started again: how long its first answer to B took from its start,
       said (the 10.1 s netcfgd saw on a phone, sec 2082)
    e  A's face fuzznetd alone and this program following it, sec 2148: its
       `fill` is called through the face, from B and by a client on A, 60000
       bytes in one call, and what is past the room is refused; its offer
       without the word `wide`, a program from before, answers 4096 bytes and
       fails at more

Against a daemon before sec 2082, phase a's binary call is a page of a
line's worth, as in text, and `fill 7000` fails there.

BOUNDED FROM INSIDE: one deadline; every daemon in its own process group,
stopped and checked gone. Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import sys
import tempfile
import time

DEADLINE_S = 420.0

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_rejoin import ROUND_DONE_RE, daemon, command, failed, free_slot  # noqa: E402

live_trim.DEADLINE = time.monotonic() + DEADLINE_S


def ask(sock, line, within=20.0):
	until = time.monotonic() + within
	while True:
		try:
			c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			c.settimeout(10.0)
			c.connect(sock)
			c.sendall(line.encode() + b"\n")
			reply = b""
			while not reply.endswith(b"\n"):
				got = c.recv(4096)
				if not got:
					break
				reply += got
			c.close()
			return reply.decode(errors="replace").strip()
		except OSError:
			if time.monotonic() > until:
				raise failed("%s never answered %r" % (sock, line))
			time.sleep(0.2)


def binary_call(sock, host, name, args):
	"""A procedure of `host`, its key in hex -- None for the host asked -- called in binary (sec
	1901): the status and the answer's bytes, or its reason."""
	msg = bytes([16, 130 if host else 128]) + bytes.fromhex(host or "") + bytes([len(name)]) + name.encode() + args
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(20.0)
	c.connect(sock)
	c.sendall(len(msg).to_bytes(2, "big") + msg)
	got, said = b"", b""
	while True:
		more = c.recv(65536)
		if not more:
			raise failed("a binary call was cut short after %d bytes" % len(said))
		got += more
		while len(got) >= 2 and len(got) >= 2 + int.from_bytes(got[:2], "big"):
			n = int.from_bytes(got[:2], "big")
			one, got = got[2:2 + n], got[2 + n:]
			if one[:2] == bytes([16, 129]):
				said += one[2:]
			else:
				c.close()
				return one[1], said if one[1] == 0 else one[3:]


def unescape(text):
	out, i = bytearray(), 0
	while i < len(text):
		if text[i] == "%":
			out.append(int(text[i + 1:i + 3], 16))
			i += 3
		else:
			out.append(ord(text[i]))
			i += 1
	return bytes(out)


def page_of(answer):
	"""`TOTAL FROM COUNT\\nBYTES` read: (total, from, bytes)."""
	head, _, rest = answer.partition(b"\n")
	total, start, count = (int(x) for x in head.split())
	if len(rest) != count:
		raise failed("a page said %d bytes and held %d" % (count, len(rest)))
	return total, start, rest


def read_paged(call, total):
	"""The whole status asked a page at a time through `call(from)`: its bytes and the calls."""
	whole, calls = b"", 0
	while len(whole) < total:
		got_total, start, more = page_of(call(len(whole)))
		calls += 1
		if got_total != total or start != len(whole) or not more:
			raise failed("a page from %d said %d from %d, %d bytes" % (len(whole), got_total, start, len(more)))
		whole += more
		if calls > 100:
			raise failed("a status of %d bytes was still unread after 100 calls" % total)
	return whole, calls


def main(argv):
	if len(argv) != 2:
		print("usage: live_rrpc_wide.py PATH_TO_FAULTS_EXT_DAEMON", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-wide.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzw.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		base = free_slot(33900, 2, 16, 2)
		port = {"a": str(base), "b": str(base + 1)}
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		refuse = os.path.join(scratch, "refuse")
		open(refuse, "w").close()
		started = {}

		def start(who, env=None):
			saved = dict(os.environ)
			os.environ["FZN_MACHINE_ID"] = "wide-" + who
			os.environ["FZN_FAULT_REFUSE_FILE"] = refuse
			os.environ.update(env or {})
			try:
				started[who] = daemon(run, who + str(len(run.started)), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				os.environ.clear()
				os.environ.update(saved)
			return started[who]

		def stop(who):
			started.pop(who).stop()

		try:
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			start("a")
			start("b")
			started["a"].wait_for(ROUND_DONE_RE, "A's first round", within=60.0)
			got = ask(socks["b"], "get prekey").split()
			card = ask(socks["a"], "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("setup: add peer answered %r" % card)
			card_path = os.path.join(scratch, "card")
			with open(card_path, "w") as f:
				f.write(card[1] + "\n")
			joined = ask(socks["b"], "add join %s 127.0.0.1 %s" % (card_path, port["a"])).split()
			if len(joined) != 2 or joined[0] != "ok":
				raise failed("setup: add join answered %r" % joined)
			a_host = ask(socks["a"], "get prekey").split()[1][4:68]
			until = time.monotonic() + 60.0
			while ask(socks["b"], "rrpc echo at %s hi" % a_host, within=30.0) != "ok remote%20hi":
				if time.monotonic() > until:
					raise failed("setup: B never called A")
				time.sleep(1.0)

			# a: IN BINARY, WIDE, past the 4096 bytes every call carried before.
			got = binary_call(socks["b"], a_host, "fill", b"7000")
			if got != (0, b"a" * 7000):
				raise failed("a: fill 7000 in binary answered %d and %d bytes: %r" % (got[0], len(got[1]), got[1][:80]))
			# IN TEXT, a page a line holds; IN BINARY, wide, the whole of it at once.
			total = 7000

			def text_page(start_at):
				got = ask(socks["b"], "rrpc page at %s %d %d" % (a_host, total, start_at))
				if not got.startswith("ok "):
					raise failed("a: a page in text from %d was answered %r" % (start_at, got[:120]))
				return unescape(got[3:])

			def wide_page(start_at):
				got = binary_call(socks["b"], a_host, "page", b"%d %d" % (total, start_at))
				if got[0] != 0:
					raise failed("a: a page in binary from %d was answered %r" % (start_at, got))
				return got[1]

			began = time.monotonic()
			whole, text_calls = read_paged(text_page, total)
			text_s = time.monotonic() - began
			if whole != b"a" * total or text_calls < 7:
				raise failed("a: %d bytes in text took %d call(s), not seven or more" % (len(whole), text_calls))
			began = time.monotonic()
			whole, wide_calls = read_paged(wide_page, total)
			wide_s = time.monotonic() - began
			if whole != b"a" * total or wide_calls != 1:
				raise failed("a: %d bytes in binary took %d call(s), not one" % (len(whole), wide_calls))
			for args, want in ((b"65536", (0, b"a" * 65536)),):
				got = binary_call(socks["b"], a_host, "fill", args)
				if got != want:
					raise failed("a: fill %s answered %d and %d bytes" % (args.decode(), got[0], len(got[1])))
			got = binary_call(socks["b"], a_host, "fill", b"65537")
			if got[0] != 3 or b"failed there" not in got[1]:
				raise failed("a: fill 65537 answered %r" % (got,))
			if ask(socks["a"], "set setting host rrpc/answer-max 8192") != "ok":
				raise failed("a: A would not take rrpc/answer-max 8192")
			got = binary_call(socks["b"], a_host, "fill", b"8193")
			if got[0] != 3:
				raise failed("a: fill 8193 past A's 8192 answered %d and %d bytes" % (got[0], len(got[1])))
			whole, calls = read_paged(wide_page, total)
			if calls != 1 or binary_call(socks["b"], a_host, "fill", b"8192") != (0, b"a" * 8192):
				raise failed("a: within A's 8192, %d call(s) for 7000 bytes, or 8192 not answered" % calls)
			ask(socks["a"], "remove setting host rrpc/answer-max")
			print("livecheck: a: 7000 bytes took %d calls in text, %.2f s, and one in binary, wide, %.2f s; "
			      "65536 came back in one call, 65537 were refused, and A's own bound held" % (text_calls, text_s, wide_s))

			# b: A LOSES ONE DATAGRAM IN FIVE: the pieces lost asked again, the answer whole.
			stop("a")
			start("a", {"FZN_FAULT_LOSS": "20", "FZN_FAULT_SEED": "2082"})
			until = time.monotonic() + 60.0
			took = []
			while len(took) < 5:
				began = time.monotonic()
				got = binary_call(socks["b"], a_host, "fill", b"60000")
				if got == (0, b"a" * 60000):
					took.append(time.monotonic() - began)
				elif time.monotonic() > until:
					raise failed("b: under loss, fill 60000 answered %d and %d bytes: %r" % (got[0], len(got[1]), got[1][:80]))
				else:
					time.sleep(1.0)
			# LOSS THERE WAS: some answer waited out a piece lost, a resend's 600 ms.
			if max(took) < 0.4:
				raise failed("b: no answer of five lost a piece at 20%% loss: %s" % took)
			print("livecheck: b: at 20%% loss from A, five answers of 60000 bytes came back whole, in %s s"
			      % ", ".join("%.2f" % t for t in took))

			# c: A AS A HOST FROM BEFORE: the wide ask unanswered, asked again the old way.
			# B started again too, as one that answered wide and then went silent is gone.
			stop("a")
			stop("b")
			with open(refuse, "w") as f:
				f.write("rrpc.wide\n")
			start("a")
			start("b")
			until = time.monotonic() + 60.0
			while True:
				got = binary_call(socks["b"], a_host, "page", b"%d 0" % total)
				if got[0] == 0:
					break
				if time.monotonic() > until:
					raise failed("c: B's call of a host from before answered %r" % (got,))
				time.sleep(1.0)
			got_total, start_at, more = page_of(got[1])
			if got_total != total or start_at != 0 or not 0 < len(more) < 1020:
				raise failed("c: a host from before answered a page of %d bytes, not what a line holds" % len(more))
			old_way = __import__("re").compile(r"answered the old way what it did not answer wide")
			started["b"].wait_for(old_way, "B saying A answered the old way", within=10.0)
			# AND REMEMBERED: each page asked the old way at once, the wide ask not tried again.
			began = time.monotonic()
			whole, calls = read_paged(wide_page, total)
			took = time.monotonic() - began
			said = len(old_way.findall(started["b"].log()))
			if calls < 7 or said != 1:
				raise failed("c: a host from before was read in %d calls, and asked wide %d time(s), not once" % (calls, said))
			print("livecheck: c: a host from before answered the wide ask no result, was asked again the old way, "
			      "and was read in %d pages, as before, the wide ask not tried again, in %.2f s" % (calls, took))

			# d: A STARTED AGAIN, its first answer to B timed from its start.
			stop("a")
			open(refuse, "w").close()
			began = time.monotonic()
			start("a")
			up = time.monotonic() - began
			while True:
				got = ask(socks["b"], "rrpc echo at %s hi" % a_host, within=30.0)
				if got == "ok remote%20hi":
					break
				if time.monotonic() - began > 60.0:
					raise failed("d: A started again never answered B: %r" % got)
				time.sleep(0.2)
			print("livecheck: d: A answered B %.1f s after it was started, its socket up at %.1f s" %
			      (time.monotonic() - began, up))

			# e: SERVED BY A PROGRAM THAT FOLLOWS A'S FACE, sec 2148.
			ext, face = run.fuzznetd, os.path.join(os.path.dirname(run.fuzznetd), "..", "..", "fuzznetd")
			stop("a")
			# B TOO: it remembers for an hour that A was a host from before, phase c's.
			stop("b")
			run.fuzznetd = os.path.abspath(face)
			start("a")
			run.fuzznetd = ext
			start("b")
			socks["f"], dirs["f"], port["f"] = os.path.join(sock_dir, "f"), dirs["a"], "0"
			started["f"] = daemon(run, "f", dirs["a"], socks["f"], extra=[])
			until = time.monotonic() + 30.0
			while "procedure(s) to the face" not in started["f"].stderr():
				if time.monotonic() > until or started["f"].proc.poll() is not None:
					raise failed("e: the program beside A offered nothing: %r" % started["f"].stderr()[-300:])
				time.sleep(0.2)
			while ask(socks["b"], "rrpc echo at %s hi" % a_host, within=30.0) != "ok remote%20hi":
				if time.monotonic() > until + 30.0:
					raise failed("e: B never called what follows A")
				time.sleep(0.5)
			for frm, host in (("b", a_host), ("a", None)):
				began = time.monotonic()
				got = binary_call(socks[frm], host, "fill", b"60000")
				took = time.monotonic() - began
				if got != (0, b"a" * 60000):
					raise failed("e: %s's call of 60000 bytes from what follows A answered %d and %d bytes: %r" %
					             (frm, got[0], len(got[1]), got[1][:80]))
				print("livecheck: e: 60000 bytes of a program that follows A's face came to %s in one call, %.2f s" %
				      ("B" if frm == "b" else "a client on A", took))
			got = binary_call(socks["b"], a_host, "fill", b"65537")
			if got[0] != 3:
				raise failed("e: 65537 bytes through the face answered %d and %d bytes" % (got[0], len(got[1])))
			whole, calls = read_paged(wide_page, total)
			if whole != b"a" * total or calls != 1:
				raise failed("e: 7000 bytes paged through the face took %d calls, not one" % calls)
			# A PROGRAM FROM BEFORE, its offer without the word.
			rule = os.path.join(dirs["a"], "procedure", "fill.rule")
			if not os.path.exists(rule):
				raise failed("e: no %s" % rule)
			with open(rule) as f:
				lines = f.read().split("\n")
			if lines[2:] != ["wide", ""]:
				raise failed("e: the offer of fill says %r" % lines)
			with open(rule, "w") as f:
				f.write("\n".join(lines[:2]) + "\n")
			if binary_call(socks["b"], a_host, "fill", b"4096") != (0, b"a" * 4096):
				raise failed("e: a program from before did not answer 4096 bytes")
			got = binary_call(socks["b"], a_host, "fill", b"4097")
			if got[0] != 3:
				raise failed("e: a program from before answered %d and %d bytes past its 4096" % (got[0], len(got[1])))
			print("livecheck: e: one from before, its offer without the word, answers 4096 bytes and no more")
		except failed as e:
			print("livecheck: FAIL: %s" % e)
			for who, d in started.items():
				print("--- %s's log, its end ---" % who)
				print(d.log()[-3000:])
			return 1
		finally:
			for who in list(started):
				started.pop(who).stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
