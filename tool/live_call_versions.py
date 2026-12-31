#!/usr/bin/env python3
"""A call between a host from before a ring named its group and one from after: sec 2021.

People update one phone at a time, so for a while one end of a call runs a host
from before sec 1984 -- whose ring is 33 bytes shorter, its length held strictly
-- and the other a host from after. fuzzypickles walked it (0.10-014 against a
node at b2a90b8b): the call never rang, either way; the callee got no missed
call, a new caller read "it did not connect", an old one left no trace.

Two stores over loopback, two users who are contacts: A runs the OLD fuzznetd,
B the NEW. Each host's own client is a caller on its socket, and each version's
`fuzznet call-list` reads the other version's host in binary (call_row grew by
the group and then by `reached`, sec 1997).

    o  A (old) rings B (new), twice: B holds each ringing in, and the old
       client's `call-list` on B says so. The first A hangs up while it rings:
       B keeps it as missed, A as its own unanswered. The second B answers: both
       hold it up, A hangs up, and both keep it answered
    n  B (new) rings A (old), twice: A holds each ringing in, and the new
       client's `call-list` on A says so -- an old node's call_row, short of the
       group and `reached`. The first B hangs up while it rings: A keeps it
       missed, B its unanswered, not failed. The second A answers: both up,
       both keep it answered
    p  B (new), started again, has no session with A (old) and asks one with a
       key made for it alone, which A refuses: B says so, asks without, and has
       it (sec 2243)

A group's call to an old host is not rung: its ring keeps the group, and such a
host refuses it (sec 2021). Not tested here.

Against a new host that writes every ring long, or reads only the long one, o or
n never rings; against a client that reads only a whole call_row, n's call-list
says nothing.

BOUNDED FROM INSIDE as live_call.py is: one deadline, each daemon in its own
process group, and every daemon checked gone.

    live_call_versions.py NEW_FUZZNETD NEW_FUZZNET OLD_FUZZNETD OLD_FUZZNET

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

WAIT = 20.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


def until(what, test, wait=WAIT):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.2)


def calls(sock):
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",")[1] for r in got[2:]} if got[:1] == ["ok"] else {}


def history(sock, name):
	"""`list call history NAME` as ID -> (direction, outcome)."""
	got = ask(sock, "list call history %s" % name).split()
	if got[:1] != ["ok"]:
		raise failed("the call history of %s answered %r" % (name, got))
	return {r.split(",")[0]: (r.split(",")[1], r.split(",")[3]) for r in got[2:]}


def call_list(cli, sock):
	"""`fuzznet call-list` on SOCK: its output, and whether it ended 0."""
	r = subprocess.run([cli, "call-list", "--node-socket", sock], capture_output=True, text=True,
	                   timeout=min(15.0, live_trim.left()))
	return r.returncode, r.stdout + r.stderr


def main(argv):
	if len(argv) != 5:
		print("usage: live_call_versions.py NEW_FUZZNETD NEW_FUZZNET OLD_FUZZNETD OLD_FUZZNET",
		      file=sys.stderr)
		return 2
	new_cli, old_cli = os.path.abspath(argv[2]), os.path.abspath(argv[4])

	class run_new:
		pass

	class run_old:
		pass

	run_new.fuzznetd = os.path.abspath(argv[1])
	run_old.fuzznetd = os.path.abspath(argv[3])
	runs = {"a": run_old, "b": run_new}
	cli_of = {"a": old_cli, "b": new_cli}
	base = free_slot(48640, 4, 300, 2)
	port = {"a": str(base), "b": str(base + 1)}
	names = {"a": "ada", "b": "bea"}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		for r in runs.values():
			r.scratch = scratch
			r.started = []
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(runs[who], ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(runs[who], ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				started[who] = daemon(runs[who], who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			card = ask(socks["b"], "get card bea")
			if not card.startswith("ok FZC1:"):
				raise failed("setup: B's get card answered %r" % card)
			got = ask(socks["a"], "add contact bea " + card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["b"]:
				raise failed("setup: A's add contact answered %r" % got)
			until("setup: B never kept A's request",
			      lambda: ask(socks["b"], "grant request %s ada" % keys["a"]) == "ok", 30.0)
			for who in ("a", "b"):
				started[who].wait_for(HOSTS_RE, "%s holding the other's host" % who.upper(),
				                      within=HOSTS_S)

			for phase, frm, to in (("o", "a", "b"), ("n", "b", "a")):
				ver = {"a": "old", "b": "new"}
				# THE FIRST: RUNG, AND HUNG UP WHILE IT RINGS -- missed there.
				rung = ask(socks[frm], "add call %s audio" % names[to]).split()
				if len(rung) != 2 or rung[0] != "ok":
					raise failed("%s: %s's add call answered %r" % (phase, frm.upper(), rung))
				call = rung[1]
				began = time.monotonic()
				until("%s: %s (%s) never held %s's (%s) ring" % (phase, to.upper(), ver[to], frm.upper(), ver[frm]),
				      lambda: calls(socks[to]).get(call) == "ringing-in")
				print("livecheck: %s: %s (%s) rang %s (%s), held ringing in after %.1f s"
				      % (phase, frm.upper(), ver[frm], to.upper(), ver[to], time.monotonic() - began))
				# THE OTHER VERSION'S CLIENT reads the callee's calls in binary.
				rc, said = call_list(cli_of[frm], socks[to])
				line = [ln for ln in said.splitlines() if ln.startswith(call)]
				if rc != 0 or len(line) != 1 or "ringing-in" not in line[0]:
					raise failed("%s: the %s client's call-list on %s (%s) ended %d: %r"
					             % (phase, ver[frm], to.upper(), ver[to], rc, said))
				print("livecheck: %s: the %s client's call-list on the %s host says it rings: %r"
				      % (phase, ver[frm], ver[to], line[0]))
				expect(socks[frm], frm, "set call %s hangup" % call, "ok")
				until("%s: %s still held the call hung up" % (phase, to.upper()),
				      lambda: call not in calls(socks[to]))
				until("%s: %s never kept the call as missed" % (phase, to.upper()),
				      lambda: history(socks[to], names[frm]).get(call) == ("in", "missed"))
				mine = history(socks[frm], names[to]).get(call)
				if not mine or mine[0] != "out" or mine[1] in ("failed", "answered"):
					raise failed("%s: %s kept its call hung up while ringing as %r" % (phase, frm.upper(), mine))
				print("livecheck: %s: hung up ringing: %s keeps it missed, %s as %s"
				      % (phase, to.upper(), frm.upper(), mine[1]))

				# THE SECOND: ANSWERED, up at both ends, then ended.
				rung = ask(socks[frm], "add call %s audio" % names[to]).split()
				if len(rung) != 2 or rung[0] != "ok":
					raise failed("%s: %s's second add call answered %r" % (phase, frm.upper(), rung))
				call = rung[1]
				until("%s: %s never held the second ring" % (phase, to.upper()),
				      lambda: calls(socks[to]).get(call) == "ringing-in")
				expect(socks[to], to, "set call %s answer" % call, "ok")
				until("%s: %s never held the call up" % (phase, frm.upper()),
				      lambda: calls(socks[frm]).get(call) == "up")
				until("%s: %s never held the call up" % (phase, to.upper()),
				      lambda: calls(socks[to]).get(call) == "up")
				expect(socks[frm], frm, "set call %s hangup" % call, "ok")
				until("%s: %s still held the call ended" % (phase, to.upper()),
				      lambda: call not in calls(socks[to]))
				for who, other, way in ((frm, to, "out"), (to, frm, "in")):
					until("%s: %s never kept the call answered" % (phase, who.upper()),
					      lambda: history(socks[who], names[other]).get(call) == (way, "answered"))
				print("livecheck: %s: answered, up at both, ended, and kept answered at both" % phase)

			# p: B HAS TO ASK, started again without the session the two had, sec 2243.
			started.pop("b").stop()
			started["b"] = daemon(run_new, "b", dirs["b"], socks["b"], extra=["--udp-port=" + port["b"]])
			started["b"].wait_for(HOSTS_RE, "B holding A's host again", within=HOSTS_S)
			rung = ask(socks["b"], "add call ada audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("p: B's add call answered %r" % rung)
			call = rung[1]
			until("p: A never held the ring", lambda: calls(socks["a"]).get(call) == "ringing-in")
			expect(socks["a"], "a", "set call %s answer" % call, "ok")
			until("p: B never held the call up", lambda: calls(socks["b"]).get(call) == "up")
			until("p: B has no session the old host takes",
			      lambda: ask(socks["b"], "add frame %s 1 7 1234 0 1 c0ffee" % call)
			      and re.search(r"a session with [0-9a-f]{8}, asked and granted[;,](?! its keys)",
			                    started["b"].log()))
			if not re.search(r"takes no key made for a session alone", started["b"].log()):
				raise failed("p: B did not say that the old host takes no key made for a session alone")
			expect(socks["b"], "b", "set call %s hangup" % call, "ok")
			print("livecheck: p: B, asking, was refused the longer ask, said so, and has a session without")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in ("a", "b"):
				if who in started:
					started[who].stop()
	print("livecheck: an old host and a new rang each other, and each kept what rang")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
