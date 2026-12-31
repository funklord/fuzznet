#!/usr/bin/env python3
"""A callee whose mapping changes while it is rung, sec 2014.

    python3 tool/live_ring_ways.py FUZZNETD_WITH_FAULTS

A and B are two users' hosts, contacts, and B is behind a NAT the script plays: A reaches B
only at the mapping's port, and B reaches A only through the same box, so A hears B at the
mapping alone. B says hello every second (FZN_TUNE_HELLO_EVERY_S, the fault build's).

    a  A rings B, and B holds the call ringing in and answers RINGING through the mapping
    b  the mapping changes: the old port is gone, and B's next datagram leaves by a new one.
       A rings B at the new way within 2 s of hearing B there -- a ring went to the way the
       round had picked, and a whole ring went to the dead port though the new way was
       heard within a second (fuzzypickles, 2026-12-24)
    c  so the call is still ringing at both ends past the 5 s a ring unheard is dropped in,
       and B's answer puts it up at A

    d  a frame of B's changed on the way, twice over: A says once that a frame naming B did not
       open and was dropped, where it said nothing and nor did B (sec 2238)
    e  a line for B goes unanswered while the box is shut, and B is then heard again: a call
       to it rings at once. It was refused as not reached until A's next round, up to a minute
       (sec 2239)

Against a daemon that says each ring only where the session's last frame came from, b
waits out its 4 s and fails, and c's call has ended as gone at both ends.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one
deadline, each daemon in its own process group, every daemon stopped on every path out,
the box's thread told to stop and its sockets closed.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import select
import socket
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0

HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")
SESSION_FRAME_MARK = 0xFA
RUNG_WITHIN_S = 2.0


class box(threading.Thread):
	"""B's NAT. `inside` is where B finds A; `mapping` is where A finds B, changed by `move`.
	Each datagram kept as (when, which mapping, first byte), A's in `from_a`, B's in `from_b`."""

	def __init__(self, a_at, b_at):
		super().__init__(daemon=True)
		self.a_at, self.b_at = a_at, b_at
		self.inside = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		self.inside.bind(("127.0.0.1", 0))
		self.mapping = self.bound()
		self.which = 0
		self.lock = threading.Lock()
		self.from_a, self.from_b = [], []
		self.last = None
		self.shut = False
		self.done = False

	@staticmethod
	def bound():
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		s.bind(("127.0.0.1", 0))
		return s

	def port(self, s):
		return s.getsockname()[1]

	def move(self):
		"""The old mapping gone, a new one for whatever B says next."""
		with self.lock:
			old, self.mapping = self.mapping, self.bound()
			self.which += 1
			old.close()
			return self.port(self.mapping)

	def run(self):
		while not self.done:
			with self.lock:
				mapping, which = self.mapping, self.which
			try:
				ready, _, _ = select.select([self.inside, mapping], [], [], 0.1)
				for s in ready:
					data, _ = s.recvfrom(65536)
					now = time.monotonic()
					with self.lock:
						if self.shut:
							continue
						if s is self.inside:
							self.from_b.append((now, which, data[0] if data else -1))
							if len(data) > 100 and data[0] != SESSION_FRAME_MARK:
								self.last = data
							mapping.sendto(data, self.a_at)
						else:
							self.from_a.append((now, which, data[0] if data else -1))
							self.inside.sendto(data, self.b_at)
			except (OSError, ValueError):
				# THE MAPPING CLOSED under the select, as `move` does: the next pass reads the new one.
				continue

	def spoiled(self, times):
		"""B's last whole frame at A again, its last byte changed."""
		with self.lock:
			if not self.last:
				return False
			for _ in range(times):
				self.mapping.sendto(self.last[:-1] + bytes([self.last[-1] ^ 1]), self.a_at)
		return True

	def stop(self):
		self.done = True
		self.join(timeout=5)
		for s in (self.inside, self.mapping):
			s.close()

	def first(self, kept, which, mark=None, since=0.0):
		with self.lock:
			for when, w, first in kept:
				if w == which and when >= since and (mark is None or first == mark):
					return when
		return None


def until(what, test, wait):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.05)


def calls(sock):
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",")[1] for r in got[2:]} if got[:1] == ["ok"] else {}


def main(argv):
	if len(argv) != 2:
		print("usage: live_ring_ways.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(53000, 4, 200, 2)
	port = {"a": base, "b": base + 1}
	started = {}
	nat = box(("127.0.0.1", port["a"]), ("127.0.0.1", port["b"]))
	nat.start()
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			# WHERE EACH IS TOLD THE OTHER IS: the box, both ways. Nothing broadcast, which would
			# find B at its own port beside the box.
			told = {"a": nat.port(nat.inside), "b": nat.port(nat.mapping)}
			for who in port:
				if who == "b":
					os.environ["FZN_TUNE_HELLO_EVERY_S"] = "1"
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=%d" % port[who]])
				os.environ.pop("FZN_TUNE_HELLO_EVERY_S", None)
				expect(socks[who], who, "set setting host net/discovery off", "ok")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 %d" % told[who], "ok")
			card = ask(socks["b"], "get card bea")
			if not card.startswith("ok FZC1:"):
				raise failed("setup: get card answered %r" % card)
			got = ask(socks["a"], "add contact bea " + card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["b"]:
				raise failed("setup: add contact answered %r" % got)
			until("setup: B never kept A's request",
			      lambda: ask(socks["b"], "grant request %s ada" % keys["a"]) == "ok", 30.0)
			for who in ("a", "b"):
				started[who].wait_for(HOSTS_RE, "%s holding the other's host" % who.upper(), within=HOSTS_S)

			# a: A RINGS B THROUGH THE MAPPING, and hears RINGING back by it.
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("a: add call answered %r" % rung)
			call = rung[1]
			began = time.monotonic()
			until("a: B never held the call ringing in", lambda: calls(socks["b"]).get(call) == "ringing-in", 20.0)
			until("a: B's RINGING never came through the mapping",
			      lambda: nat.first(nat.from_b, 0, SESSION_FRAME_MARK, began), 5.0)
			print("livecheck: a: A rang B through the mapping, and B holds the call ringing in after %.1f s"
			      % (time.monotonic() - began))

			# b: THE MAPPING CHANGES; A RINGS B AT THE NEW WAY within 2 s of hearing it there.
			moved = time.monotonic()
			new_port = nat.move()
			heard = until("b: nothing of B's came by the new mapping", lambda: nat.first(nat.from_b, 1), 5.0)
			try:
				at = until("b: A rang B at the new way", lambda: nat.first(nat.from_a, 1, SESSION_FRAME_MARK),
				           RUNG_WITHIN_S + 2.0)
			except failed:
				raise failed("b: A never rang B at port %d, the new way it heard B at %.1f s after the move, "
				             "within %.0f s of that; the old port is gone" % (new_port, heard - moved, RUNG_WITHIN_S + 2.0))
			if at - heard > RUNG_WITHIN_S:
				raise failed("b: A rang B at the new way %.1f s after it heard B there, not within %.0f s"
				             % (at - heard, RUNG_WITHIN_S))
			print("livecheck: b: the mapping moved; B was heard at the new way %.1f s on, and rung there %.1f s "
			      "after that" % (heard - moved, at - heard))

			# c: STILL RINGING past the 5 s an unheard ring is dropped in, and answered.
			time.sleep(max(0.0, moved + 6.0 - time.monotonic()))
			for who, state in (("a", "ringing-out"), ("b", "ringing-in")):
				got = calls(socks[who]).get(call)
				if got != state:
					raise failed("c: %s held the call %s 6 s after the move, not %s (`get call`: %r)"
					             % (who.upper(), got, state, ask(socks[who], "get call %s" % call).strip()))
			expect(socks["b"], "b", "set call %s answer" % call, "ok")
			until("c: A never held the call up", lambda: calls(socks["a"]).get(call) == "up", 10.0)
			expect(socks["a"], "a", "set call %s hangup" % call, "ok")
			print("livecheck: c: the call rang on at both ends past the move, and B's answer put it up at A")

			# d: A FRAME CHANGED ON THE WAY is said, once.
			said = "a frame naming %s did not open and was dropped" % keys["b"][:8]
			until("d: B sent no whole frame", lambda: nat.spoiled(3), 10.0)
			until("d: A never said that a frame of B's did not open", lambda: said in started["a"].log(), 10.0)
			time.sleep(1.0)
			if started["a"].log().count(said) != 1:
				raise failed("d: A said %d times that B's frames did not open" % started["a"].log().count(said))
			print("livecheck: d: three frames of B's changed on the way, and A said once that they did not open")

			# e: ASKED IN VAIN, HEARD AGAIN, and rung before A has asked it once more.
			quiet = "%s gave no answer: tried after others" % keys["b"][:8]
			before = started["a"].log().count(quiet)
			nat.shut = True
			if not ask(socks["a"], "add message bea out %032x are%%20you%%20there" % 0x300).startswith("ok"):
				raise failed("e: A did not take a line for B")
			until("e: A's line to B went unanswered", lambda: started["a"].log().count(quiet) > before, 30.0)
			until("e: A held B as not reached",
			      lambda: ask(socks["a"], "add call bea audio").startswith("error"), 10.0)
			shut = time.monotonic()
			nat.shut = False
			until("e: B was heard again", lambda: nat.first(nat.from_b, 1, None, shut), 5.0)
			rung = until("e: a call to B, heard again, was taken",
			             lambda: (lambda got: got if got[:1] == ["ok"] else None)
			             (ask(socks["a"], "add call bea audio").split()), 5.0)
			until("e: B never held the call ringing in",
			      lambda: calls(socks["b"]).get(rung[1]) == "ringing-in", 5.0)
			print("livecheck: e: B gave no answer, was heard again, and a call to it rang %.1f s after"
			      % (time.monotonic() - shut))
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in ("a", "b"):
				if who in started:
					started[who].stop()
			nat.stop()
	print("livecheck: a callee whose mapping changed was rung at its new way")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
