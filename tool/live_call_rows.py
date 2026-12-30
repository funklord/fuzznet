#!/usr/bin/env python3
"""What a call found of one host is written on that host: `make livecheck`, sec 2209.

A, B and C are of one estate, and B is stopped (SIGSTOP). A remembers one host's calls at a
time (FZN_TUNE_CALL_HOSTS=1, for the 16 it remembers and an estate of 17), and has no room
for calls that wait beside its loop (FZN_TUNE_CALLS_NO_ROOM=1, for the 64 it has).

    a  C, held a moment as well, is called by one client, and `rrpc status at estate` asked by
       another: B is waited for inside the request, and C, let go, answers the call that was
       out already and takes the place in A's memory. The answer has B silent and C there,
       and A's log has B alone as leaving a call unanswered

Against a daemon that keeps the place it looked up before it asked, B's silence is written on
C: a login passes C by for 30 s, and waits on B again.

BOUNDED: one deadline; each daemon in its own process group, stopped on every path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import signal
import socket
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 270.0
ANSWERED = "error no procedure status there"
LEFT = " left a call unanswered"


def ask_long(sock, line):
	"""`ask` with 15 s for the answer: with one row for all, what a host is known to take
	is forgotten, so B is asked twice, and C after it, which at load is past the 5 s of `ask`."""
	with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
		s.settimeout(min(15.0, live_trim.left()))
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	return buf.decode(errors="replace").rstrip("\n")


def main(argv):
	if len(argv) != 2:
		print("usage: live_call_rows.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_CALL_HOSTS"] = "1"
	os.environ["FZN_TUNE_CALLS_NO_ROOM"] = "1"
	base = free_slot(47300, 3, 300, 3)
	ports = {"a": base, "b": base + 1, "c": base + 2}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in ports}
		up = {}
		held = []

		def until(what, test, within):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except OSError:
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.5)

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def reached_at(who):
			until("fixture: %s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 %d" % ports[who]) == "ok", 20.0)

		def call(who):
			return ask(socks["a"], "rrpc status at " + keys[who])

		try:
			for who in "abc":
				os.mkdir(os.path.join(scratch, who))
			command(run, ["--fuzznet-dir=" + os.path.join(scratch, "a"), "--new-root"], None)
			for who in "abc":
				up[who] = daemon(run, who, os.path.join(scratch, who), socks[who],
				                 extra=["--udp-port=%d" % ports[who]])
				reached_at(who)
			root = key("a", 2)
			for who in "bc":
				code = ask(socks["a"], "add invite delegable").split()
				if code[:1] != ["ok"] or not ask(socks[who], "add join " + code[1]).startswith("ok"):
					raise failed("fixture: %s did not ask A: %r" % (who.upper(), code[:1]))
				until("fixture: %s never joined A" % who.upper(), lambda: key(who, 2) == root, 60.0)
				reached_at(who)
			keys = {who: key(who) for who in "abc"}
			for who in "bc":
				until("fixture: A never reached %s" % who.upper(), lambda: call(who) == ANSWERED, 90.0)

			# THE HOSTS IN THE ORDER THEY ARE ASKED, which is the answer's: B is the first of
			# the two, for the call that is out to be answered while it is waited for.
			first = ask_long(socks["a"], "rrpc status at estate")
			at = {who: first.find(keys[who][:16]) for who in "bc"}
			if min(at.values()) < 0:
				raise failed("fixture: the estate called said %r" % first)
			if at["c"] < at["b"]:
				keys["b"], keys["c"] = keys["c"], keys["b"]
				up["b"], up["c"] = up["c"], up["b"]
			for who in "bc":
				held.append(up[who].proc.pid)
				os.kill(held[-1], signal.SIGSTOP)
			before = up["a"].log().count(LEFT)
			got = {}

			def asked(tag, line):
				try:
					got[tag] = ask_long(socks["a"], line)
				except OSError as e:
					got[tag] = "unanswered: %s" % e

			asking = [threading.Thread(target=asked, args=x) for x in
			          (("c", "rrpc status at " + keys["c"]), ("all", "rrpc status at estate"))]
			asking[0].start()
			time.sleep(0.3)
			asking[1].start()
			time.sleep(1.0)
			os.kill(held.pop(), signal.SIGCONT)
			for t in asking:
				t.join(min(16.0, live_trim.left()))
			if got.get("c") != ANSWERED:
				raise failed("fixture: C, held for a second, answered its call %r" % got.get("c"))
			rows = dict(r.split(":") for r in got.get("all", "").split()[3:] if ":" in r)
			if rows.get(keys["b"][:16]) != "silent" or rows.get(keys["c"][:16]) != "unknown":
				raise failed("a: the estate called, B stopped, said %r" % got.get("all"))
			said = [l for l in up["a"].log().splitlines() if LEFT in l][before:]
			if not any(keys["b"][:8] + LEFT in l for l in said) or any(keys["c"][:8] + LEFT in l for l in said):
				raise failed("a: B's silence was written on another host: %r" % [l[-120:] for l in said])
			print("livecheck: a: B's silence written on B, C having answered while it was waited for")
		finally:
			for pid in held:
				os.kill(pid, signal.SIGCONT)
			for d in up.values():
				d.stop()
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED: %s" % why, file=sys.stderr)
		sys.exit(1)
