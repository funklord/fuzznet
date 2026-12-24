#!/usr/bin/env python3
"""A call of a host that does not answer holds nobody else: `make livecheck`, sec 2020.

B is of A's estate, and stopped (SIGSTOP: its port still bound, nothing answering).

    a  two `rrpc status at B` asked of A at once, in text: while they wait the 3 s a host
       has to answer, A's `status` is answered within 200 ms, three times; each call is
       then answered that B did not answer
    b  the same call in binary (`call_at`, sec 1901): `status` within 200 ms meanwhile,
       and the call refused, the host not answering
    c  B going on again: both a text and a binary call of it answered from B, no such
       procedure there

Against a daemon that waits for the far host inside the request, as every one did before
sec 2020, a's `status` waits the call out, about 3 s, and with a round's asks beside it
longer than the 5 s a client waits: live_together's first phase failed so, "does not
reach", at load.

BOUNDED: one deadline; each daemon in its own process group, set going again and stopped
on every path out.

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

live_trim.DEADLINE = time.monotonic() + 240.0
# A host that answers has no such procedure, and says so.
ANSWERED = "error no procedure status there"
SILENT = "error the host did not answer"
WITHIN_S = 0.2
# FZN_STATUS_UNSUPPORTED and FZN_STATUS_ERROR (wire/status.h).
UNSUPPORTED, ERROR = 4, 3


def binary_call(sock, host, name, args=b""):
	"""`name` of host `host` called in binary (sec 1901): its status, and its answer or why."""
	msg = bytes([16, 130]) + bytes.fromhex(host) + bytes([len(name)]) + name.encode() + args
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(min(10.0, live_trim.left()))
	try:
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
					return one[1], said if one[1] == 0 else one[3:].decode(errors="replace")
	finally:
		c.close()


def main(argv):
	if len(argv) != 2:
		print("usage: live_call_waits.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(46100, 1, 3000, 2)
	ports = {"a": base, "b": base + 1}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in ports}
		up = {}
		held = []

		def until(what, test, within, every=1.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except OSError:
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def reached_at(who):
			until("fixture: %s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 %d" % ports[who]) == "ok", 20.0)

		def call_b():
			return ask(socks["a"], "rrpc status at %s" % b)

		def hold_b():
			os.kill(up["b"].proc.pid, signal.SIGSTOP)
			held.append(up["b"].proc.pid)

		def free_b():
			os.kill(held.pop(), signal.SIGCONT)

		def status_meanwhile(tag, pending):
			"""A's `status`, three times while the calls in `pending` wait: each within WITHIN_S."""
			for at in (0.4, 1.2, 2.0):
				time.sleep(max(0.0, at - (time.monotonic() - began[0])))
				if not any(t.is_alive() for t in pending):
					raise failed("%s: the call was answered within %.1f s, before B could be waited for"
					             % (tag, time.monotonic() - began[0]))
				t0 = time.monotonic()
				try:
					said = ask(socks["a"], "status")
				except OSError as e:
					raise failed("%s: a call of B waiting, A's status was not answered: %s" % (tag, e))
				took = time.monotonic() - t0
				if not said.startswith("ok"):
					raise failed("%s: status answered %r" % (tag, said))
				if took > WITHIN_S:
					raise failed("%s: a call of B waiting, A's status took %.2f s, more than %.1f"
					             % (tag, took, WITHIN_S))
			print("livecheck: %s: A's status answered within %.1f s three times while a call of B waited"
			      % (tag, WITHIN_S))

		began = [0.0]
		try:
			for who in ports:
				os.mkdir(os.path.join(scratch, who))
			command(run, ["--fuzznet-dir=" + os.path.join(scratch, "a"), "--new-root"], None)
			for who in ports:
				up[who] = daemon(run, who, os.path.join(scratch, who), socks[who],
				                 extra=["--udp-port=%d" % ports[who]])
				reached_at(who)
			root = key("a", 2)
			code = ask(socks["a"], "add invite delegable").split()
			if code[:1] != ["ok"] or not ask(socks["b"], "add join " + code[1]).startswith("ok"):
				raise failed("fixture: B did not ask A: %r" % code[:1])
			until("fixture: B never joined A", lambda: key("b", 2) == root, 60.0)
			reached_at("b")
			b = key("b")
			until("fixture: A never reached B", lambda: call_b() == ANSWERED, 90.0)

			# a: IN TEXT, two at once.
			hold_b()
			said = [None, None]

			def text_call(k):
				try:
					said[k] = call_b()
				except OSError as e:
					said[k] = "unanswered: %s" % e

			pending = [threading.Thread(target=text_call, args=(k,)) for k in range(2)]
			began[0] = time.monotonic()
			for t in pending:
				t.start()
			status_meanwhile("a", pending)
			for t in pending:
				t.join(min(8.0, live_trim.left()))
			if said != [SILENT, SILENT]:
				raise failed("a: the calls of B stopped were answered %r, not %r" % (said, SILENT))
			print("livecheck: a: both calls answered %r after %.1f s" % (SILENT, time.monotonic() - began[0]))
			free_b()
			until("a: B going on again was not reached", lambda: call_b() == ANSWERED, 60.0)

			# b: IN BINARY.
			hold_b()
			bin_said = [None]

			def bin_call():
				try:
					bin_said[0] = binary_call(socks["a"], b, "status")
				except (OSError, failed) as e:
					bin_said[0] = "unanswered: %s" % e

			pending = [threading.Thread(target=bin_call)]
			began[0] = time.monotonic()
			pending[0].start()
			status_meanwhile("b", pending)
			pending[0].join(min(8.0, live_trim.left()))
			if bin_said[0] != (ERROR, "the host did not answer"):
				raise failed("b: the binary call of B stopped was answered %r" % (bin_said[0],))
			print("livecheck: b: the binary call refused, the host not answering")
			free_b()

			# c: ANSWERED, both ways.
			until("c: B going on again was not reached in text", lambda: call_b() == ANSWERED, 60.0)
			got = binary_call(socks["a"], b, "status")
			if got != (UNSUPPORTED, "no such procedure there"):
				raise failed("c: a binary call of B was answered %r" % (got,))
			print("livecheck: c: B answers again, in text and in binary")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			while held:
				free_b()
			for d in up.values():
				d.stop()
	print("livecheck: a call of a host that does not answer holds nobody else")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
