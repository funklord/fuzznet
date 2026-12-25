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
    d  C, a third host of the estate, called again and again, in text and in binary,
       while B is stopped and A's round waits its turn on B: every call of C answered
       within 1.5 s (sec 2044)
    e  `rrpc status at estate`, and at a group B and C are in: A's `status` within
       200 ms three times while each waits on B, and each answered with B silent and
       the rest as they said (sec 2050)
    f  D, a host of no estate of A's, logged in at by A and stopped: `rrpc line at D
       status` waits its line and its knock, A's `status` within 200 ms meanwhile, and
       the call then answered that D did not answer (sec 2050)
    g  A told to ask B whether a login is let in (`auth/decide`, sec 1737), and B
       stopped: A's `status` within 200 ms while the login waits on B, and the login
       then decided by A's own copy (sec 2050)

Against a daemon that waits for the far host inside the request, as every one did before
sec 2020, a's `status` waits the call out, about 3 s, and with a round's asks beside it
longer than the 5 s a client waits: live_together's first phase failed so, "does not
reach", at load. Against one that defers a call asked in a round's wait until the wait
is over, or leaves a call sent to wait out a round's wait unlooked at (sec 2044), d's
call of C takes the round's 3 s and more: live_together a, b and d failed so, a call of
a host moved answered past the 5 s a client waits. Against one that waits inside the
request for a call of many, of a host logged in at or of a login's decider, as every one
did before sec 2050, e's, f's and g's `status` waits it out.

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

live_trim.DEADLINE = time.monotonic() + 720.0
# A host that answers has no such procedure, and says so.
ANSWERED = "error no procedure status there"
SILENT = "error the host did not answer"
WITHIN_S = 0.2
# A CALL OF A HOST THAT ANSWERS, asked while a round waits on another: some ms, and at
# load less than this; deferred behind the round's wait it took that wait's 3 s.
BESIDE_S = 1.5
# A ROUND'S WAIT ON A HOST THAT DOES NOT ANSWER, said in A's log.
WAITED = "did not answer"
# FZN_STATUS_UNSUPPORTED and FZN_STATUS_ERROR (wire/status.h).
UNSUPPORTED, ERROR = 4, 3
# A HOST LOGGED IN AT that answers neither its line nor a knock.
VISIT_SILENT = "error the host did not answer; what was asked may have been done"
# A DOOR'S PASSWORD, 15 characters and more (sec 1841), and a login's.
PASSWORD = "correct%20horse%20battery"
GROUP = "waits"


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
	base = free_slot(46100, 4, 1000, 4)
	ports = {"a": base, "b": base + 1, "c": base + 2, "d": base + 3}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in ports}
		up = {}
		held = []
		held_d = []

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

		def waits_on_b(tag, asked, want):
			"""`asked` of A while B is stopped, in a thread: A's status answered meanwhile,
			and the answer then `want(said)`."""
			hold_b()
			got = [None]

			def asking():
				try:
					got[0] = asked()
				except OSError as e:
					got[0] = "unanswered: %s" % e

			pending = [threading.Thread(target=asking)]
			began[0] = time.monotonic()
			pending[0].start()
			status_meanwhile(tag, pending)
			pending[0].join(min(8.0, live_trim.left()))
			took = time.monotonic() - began[0]
			free_b()
			if not want(got[0]):
				raise failed("%s: B stopped, it was answered %r" % (tag, got[0]))
			print("livecheck: %s: answered %r after %.1f s" % (tag, got[0], took))
			until("%s: B going on again was not reached" % tag, lambda: call_b() == ANSWERED, 60.0)

		def status_meanwhile(tag, pending):
			"""A's `status`, three times while the calls in `pending` wait: each within WITHIN_S."""
			for at in (0.4, 1.2, 2.0):
				time.sleep(max(0.0, at - (time.monotonic() - began[0])))
				if not any(t.is_alive() for t in pending):
					raise failed("%s: the call was answered within %.1f s, before it could be waited for"
					             % (tag, time.monotonic() - began[0]))
				t0 = time.monotonic()
				try:
					said = ask(socks["a"], "status")
				except OSError as e:
					raise failed("%s: the call waiting, A's status was not answered: %s" % (tag, e))
				took = time.monotonic() - t0
				if not said.startswith("ok"):
					raise failed("%s: status answered %r" % (tag, said))
				if took > WITHIN_S:
					raise failed("%s: the call waiting, A's status took %.2f s, more than %.1f"
					             % (tag, took, WITHIN_S))
			print("livecheck: %s: A's status answered within %.1f s three times while the call waited"
			      % (tag, WITHIN_S))

		began = [0.0]
		try:
			for who in "abc":
				os.mkdir(os.path.join(scratch, who))
			command(run, ["--fuzznet-dir=" + os.path.join(scratch, "a"), "--new-root"], None)
			for who in "abc":
				up[who] = daemon(run, who, os.path.join(scratch, who), socks[who],
				                 extra=["--udp-port=%d" % ports[who]])
				reached_at(who)
			root = key("a", 2)
			for who in ("b", "c"):
				code = ask(socks["a"], "add invite delegable").split()
				if code[:1] != ["ok"] or not ask(socks[who], "add join " + code[1]).startswith("ok"):
					raise failed("fixture: %s did not ask A: %r" % (who.upper(), code[:1]))
				until("fixture: %s never joined A" % who.upper(), lambda: key(who, 2) == root, 60.0)
				reached_at(who)
			b = key("b")
			c = key("c")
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

			# d: C CALLED WHILE A ROUND WAITS ON B, sec 2044.
			until("d: A never reached C", lambda: ask(socks["a"], "rrpc status at %s" % c) == ANSWERED, 90.0)
			hold_b()
			before = up["a"].log().count(WAITED)
			began[0] = time.monotonic()
			slowest, calls, seen_at = (0.0, ""), 0, None
			while True:
				t0 = time.monotonic()
				if calls % 2 == 0:
					said = ask(socks["a"], "rrpc status at %s" % c)
					way = "text"
				else:
					got = binary_call(socks["a"], c, "status")
					said = ANSWERED if got == (UNSUPPORTED, "no such procedure there") else repr(got)
					way = "binary"
				took = time.monotonic() - t0
				calls += 1
				if said != ANSWERED:
					raise failed("d: a %s call of C, B stopped, was answered %r" % (way, said))
				if took > slowest[0]:
					slowest = (took, way)
				if seen_at is None and up["a"].log().count(WAITED) > before:
					seen_at = time.monotonic()
				# THREE MORE SECONDS of calls once a wait on B is seen, so one falls in the next.
				if seen_at is not None and time.monotonic() - seen_at > 3.0:
					break
				if time.monotonic() - began[0] > 150.0:
					raise failed("d: in 150 s A's rounds never said they waited on B, so this looked at nothing")
				time.sleep(0.25)
			free_b()
			if slowest[0] > BESIDE_S:
				raise failed("d: a %s call of C took %.1f s while A's round waited on B stopped, more than %.1f"
				             % (slowest[1], slowest[0], BESIDE_S))
			print("livecheck: d: %d calls of C beside A's rounds waiting on B, the slowest (%s) %.2f s"
			      % (calls, slowest[1], slowest[0]))
			until("e: B going on again was not reached", lambda: call_b() == ANSWERED, 60.0)

			# e: EVERY HOST OF THE ESTATE AT ONCE, and of a group, sec 2050.
			rows = {k[:16] for k in (key("a"), b, c)}

			def many(said, silent=b[:16], hosts=rows):
				w = said.split() if isinstance(said, str) else []
				got = dict(r.split(":") for r in w[3:]) if w[:1] == ["ok"] else {}
				return w[1:3] == [str(len(hosts)), str(len(hosts) - 1)] and set(got) == hosts \
				       and got[silent] == "silent" and all(v == "unknown" for k, v in got.items() if k != silent)

			waits_on_b("e", lambda: ask(socks["a"], "rrpc status at estate"), many)
			for who in ("b", "c"):
				if ask(socks[who], "set setting host group/member " + GROUP) != "ok":
					raise failed("fixture: %s was not put in group %s" % (who.upper(), GROUP))
			in_group = {b[:16], c[:16]}
			until("e: A never heard B and C are in group " + GROUP,
			      lambda: ask(socks["a"], "rrpc status at group=" + GROUP).split()[:3] == ["ok", "2", "2"], 120.0)
			waits_on_b("e group", lambda: ask(socks["a"], "rrpc status at group=" + GROUP),
			           lambda said: many(said, hosts=in_group))

			# f: A HOST LOGGED IN AT, sec 1835.
			d_dir = os.path.join(scratch, "d")
			os.mkdir(d_dir)
			up["d"] = daemon(run, "d", d_dir, socks["d"], extra=["--udp-port=%d" % ports["d"]])
			reached_at("d")
			d = key("d")
			for line in ("set setting host visit/audience config", "set login config login:al",
			             "set login-password login:al " + PASSWORD):
				if ask(socks["d"], line) != "ok":
					raise failed("fixture: D answered %r" % line)
			door = ask(socks["d"], "get visit-code").split()
			if door[:1] != ["ok"]:
				raise failed("fixture: D gave no visit code: %r" % door)
			if ask(socks["a"], "add visit %s login:al %s" % (door[1], PASSWORD)) != "ok " + d:
				raise failed("fixture: A did not go to D's door")
			until("fixture: A was never let in at D", lambda: ask(socks["a"], "rrpc line at %s status" % d)
			      .startswith("ok"), 30.0, 0.2)
			os.kill(up["d"].proc.pid, signal.SIGSTOP)
			held_d.append(up["d"].proc.pid)
			got = [None]

			def visit_call():
				try:
					got[0] = ask(socks["a"], "rrpc line at %s status" % d)
				except OSError as e:
					got[0] = "unanswered: %s" % e

			pending = [threading.Thread(target=visit_call)]
			began[0] = time.monotonic()
			pending[0].start()
			status_meanwhile("f", pending)
			pending[0].join(min(8.0, live_trim.left()))
			os.kill(held_d.pop(), signal.SIGCONT)
			if got[0] != VISIT_SILENT:
				raise failed("f: a call of D stopped was answered %r, not %r" % (got[0], VISIT_SILENT))
			print("livecheck: f: the call of D answered %r after %.1f s" % (got[0], time.monotonic() - began[0]))
			until("f: D going on again was not reached", lambda: ask(socks["a"], "rrpc line at %s status" % d)
			      .startswith("ok"), 30.0, 0.5)

			# g: A LOGIN B DECIDES, sec 1737.
			for line in ("set login network login:erin", "set login-password login:erin " + PASSWORD,
			             "set setting host auth/decide " + b):
				if ask(socks["a"], line) != "ok":
					raise failed("fixture: A answered %r" % line)
			if not ask(socks["a"], "grant auth network " + b).startswith("ok h"):
				raise failed("fixture: A did not grant B `auth network`")
			login = "ask login network password login:erin " + PASSWORD
			until("fixture: B never decided a login for A",
			      lambda: ask(socks["a"], login).split()[:2] == ["ok", "admit"]
			      and ask(socks["a"], login).split()[4] == b, 150.0)
			waits_on_b("g", lambda: ask(socks["a"], login),
			           lambda said: isinstance(said, str) and said.split()[:3] == ["ok", "admit", "login:erin"])
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			while held:
				free_b()
			while held_d:
				os.kill(held_d.pop(), signal.SIGCONT)
			for d in up.values():
				d.stop()
	print("livecheck: a call of a host that does not answer holds nobody else")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
