#!/usr/bin/env python3
"""A group's roster changed by another member, told as it happens: `make
livecheck`, sec 1985 (fuzzypickles' week of groups, its sections 7 and 8).

Three stores over loopback. A (cy) is a contact of B (anna), and B of D
(dan); A and D do not know each other.

    a  A makes the group crew, adds B and makes B an admin; B learns it
    b  B adds D, while A, B and D run, each with a subscriber: A and D hear
       `event roster ID` naming the group within a round they did not
       start, B hears it for its own change, and nobody hears
       `event member`, which is a device joining this person's estate
       (sec 896) and nothing else
    c  A, who has no contact for D, proposes D an admin and takes D out by
       D's key, as the roster gives it: on a daemon that finds a member
       only by contact, both are `no such contact`. First D's host has named
       itself at A, so A has a host to tell
    d  D, taken out, hears `event removed ID` within 30 s -- the remover's
       host tells the one it took out at its next round -- and its next
       line into the group is refused, saying who took it out

Against a daemon that tells a change only to the client that made it,
phase b hears nothing at A or D; against one that tells the one taken out
nothing, phase d waits out its 30 s.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST, groups, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

ROUNDS = 5
# HOW LONG A CHANGE MAY TAKE TO BE TOLD while every host runs: a news round
# is 3 s after the act at the host that made it, and the asked host asks
# back as soon (sec 1004); a timed round is a minute.
TOLD_WITHIN = 30.0


class subscriber:
	"""`get events` held open on one host's socket, what it heard kept."""

	def __init__(self, path, who):
		self.who = who
		self.heard = b""
		self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
		self.sock.settimeout(5.0)
		self.sock.connect(path)
		self.sock.sendall(b"get events\n")
		while b"\n" not in self.heard:
			got = self.sock.recv(256)
			if not got:
				break
			self.heard += got
		if not self.heard.startswith(b"ok events"):
			raise failed("%s: get events answered %r" % (who, self.heard))

	def lines(self):
		"""Every event heard so far, reading what has come without waiting."""
		self.sock.settimeout(0.2)
		try:
			while True:
				got = self.sock.recv(4096)
				if not got:
					break
				self.heard += got
		except socket.timeout:
			pass
		return [l for l in self.heard.decode(errors="replace").splitlines() if l.startswith("event ")]

	def wait(self, line, within):
		"""Seconds until `line` was heard, or None past `within`."""
		began = time.monotonic()
		while time.monotonic() - began < within:
			if line in self.lines():
				return time.monotonic() - began
			time.sleep(0.5)
		return None

	def close(self):
		self.sock.close()


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_roster.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(51600, 4, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "d": str(base + 2)}
	subs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def turn(who, tag):
			if who in started:
				started.pop(who).stop()
			d = up(who, tag)
			d.wait_for(ROUND_DONE_RE, "%s's round" % who.upper())
			return d

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				up(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			# A ASKS B, AND B ASKS D, each by a card; each approves.
			for asker, asked, name, back in (("a", "b", "anna", "cy"), ("b", "d", "dan", "anna")):
				card = ask(socks[asked], "get card " + name)
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (asked.upper(), card))
				got = ask(socks[asker], "add contact %s %s" % (name, card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[asked]:
					raise failed("%s's add contact %s answered %r" % (asker.upper(), name, got))
				started[asked].wait_for(KEPT_RE, "%s keeping %s's request"
				                        % (asked.upper(), asker.upper()), within=30.0)
				expect(socks[asked], asked, "grant request %s %s" % (keys[asker], back), "ok")
			me = ask(socks["d"], "get identity").split()
			if len(me) != 3 or me[0] != "ok":
				raise failed("D's get identity answered %r" % me)
			d_root = me[2]

			# a: the group, made at A, B its admin too.
			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("a: add group crew answered %r" % made)
			gid = made[1]
			expect(socks["a"], "a", "add member crew anna", "ok")
			expect(socks["a"], "a", "add admin crew anna", "ok")
			for rnd in range(ROUNDS):
				for who in ("a", "b"):
					turn(who, "%s-a%d" % (who, rnd))
				rows = ask(socks["b"], "list group").split()[3:]
				if [w.split(",")[3] for w in rows if w.startswith("crew,")] == ["1"]:
					break
			else:
				raise failed("a: B never held crew as its admin: %r" % ask(socks["b"], "list group"))
			print("livecheck: a: A made crew, and B learned it as an admin")

			# b: B ADDS D, every host running and listening.
			heard = {who: subscriber(socks[who], who.upper()) for who in port}
			subs.extend(heard.values())
			expect(socks["b"], "b", "add member crew dan", "ok")
			want = "event roster " + gid
			told = {who: heard[who].wait(want, TOLD_WITHIN) for who in ("b", "a", "d")}
			if None in told.values():
				raise failed("b: B's adding D was told as %r at B, A and D: %r, %r, %r"
				             % (want, heard["b"].lines()[-6:], heard["a"].lines()[-6:],
				                heard["d"].lines()[-6:]))
			if len(members(socks["a"], "a", "crew")) != 3:
				raise failed("b: A heard the roster move and holds %r" % members(socks["a"], "a", "crew"))
			stray = [l for who in port for l in heard[who].lines() if l.startswith("event member")]
			if stray:
				raise failed("b: a group's change was told as a device joining: %r" % stray)
			print("livecheck: b: B's adding D was told at A in %.1f s and at D in %.1f s"
			      % (told["a"], told["d"]))

			# D'S HOST NAMED AT A, so A has a host to tell: one that has named none
			# there learns at its own round, from whoever it asks.
			until = time.monotonic() + 90.0
			while keys["d"][:16] not in ask(socks["a"], "get group crew water"):
				if time.monotonic() > until:
					raise failed("b: D's host never named itself at A: %r"
					             % ask(socks["a"], "get group crew water"))
				time.sleep(1.0)

			# c: A, WITH NO CONTACT FOR D, acts on D by the key its roster lists.
			if d_root not in members(socks["a"], "a", "crew"):
				raise failed("c: A's roster %r does not list D by its key" % members(socks["a"], "a", "crew"))
			got = ask(socks["a"], "add admin crew " + d_root)
			if not got.startswith("ok proposed 1 2"):
				raise failed("c: A's proposing D an admin by key answered %r" % got)
			got = ask(socks["a"], "remove member crew " + d_root)
			if got.strip() != "ok":
				raise failed("c: A's taking D out by key answered %r" % got)
			if d_root in members(socks["a"], "a", "crew"):
				raise failed("c: A took D out and lists %r" % members(socks["a"], "a", "crew"))
			print("livecheck: c: A proposed D an admin, and took D out, by D's key")

			# d: D TOLD IT WAS TAKEN OUT, and its next line refused, saying so.
			took = heard["d"].wait("event removed " + gid, TOLD_WITHIN)
			if took is None:
				raise failed("d: D was taken out and heard %r; A holds %r and said%s\nD said%s"
				             % (heard["d"].lines()[-8:], members(socks["a"], "a", "crew"),
				                tail(started["a"]), tail(started["d"])))
			got = ask(socks["d"], "add message @crew out %s after" % ("d9" * 16))
			if not got.startswith("error") or "taken out" not in got:
				raise failed("d: D's line after being taken out answered %r" % got)
			print("livecheck: d: D heard it was taken out in %.1f s, and its next line was refused: %s"
			      % (took, got[6:]))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for s in subs:
				s.close()
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741: a reaped daemon's pid, handed to
						# another run's daemon of the same binary, is not this run's.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a group's roster, changed by another member, was told as it happened")
	return 0


def tail(d):
	told = [l[-220:] for l in d.log().splitlines() if "taken out" in l or "took out" in l or "fork" in l]
	return "".join("\n  " + l for l in told[-14:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
