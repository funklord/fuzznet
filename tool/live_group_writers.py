#!/usr/bin/env python3
"""Who wrote each of a group's lines, by their key: sec 2411.

Over loopback, each daemon a machine of its own: alice, who calls two of her contacts
anna, and the two, one and other, all in a group of hers.

    a  a line of each reaches alice: asked who wrote them, each line follows its writer's
       key, though both are named anna; asked as a client of before asks, the same lines
       come with no such row
    b  both vote in a poll of hers, each for another answer, and the command counts two
    c  one is blocked by her key: her line is named by the digits of her key, and the
       other's stays anna's, with her key before it
    d  with OLD given, a fuzznetd of before these rows, the same client is answered by it
       without them: alice's node is started as that one, and the command reads its lines

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_member_contact import HOSTS_RE, binary  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("alice", "one", "other")
AFTER, BY = 151, 198
LINE, WRITER = 0x85, 199


def page(sock, op, conversation):
	"""A conversation's newest lines, newest first: each its writer's key or None as said before
	it, and the row's bytes. The STATUS has to be an ok."""
	name = conversation.encode()
	rows, code, why = binary(sock, bytes([0x0A, op, len(name)]) + name + (50).to_bytes(2, "big") + bytes(49))
	if code:
		raise failed("the lines were refused: %s" % why)
	out, by = [], None
	for r in rows:
		if r[1] == WRITER:
			by = r[2:34].hex()
		elif r[1] == LINE:
			out.append((by, r))
	return out


def main(argv):
	if len(argv) not in (3, 4):
		print("usage: live_group_writers.py PATH_TO_FUZZNETD PATH_TO_FUZZNET [OLD_FUZZNETD]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(58800, 3, 80, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, keys = {}, {}

		def said(who, line):
			try:
				return ask(socks[who], line).strip()
			except OSError:
				return ""

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within):
			began = time.monotonic()
			while not test():
				if time.monotonic() - began > within:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.1)

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "writers-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		try:
			for k in WHO:
				os.mkdir(dirs[k])
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			for k in ("one", "other"):
				does(k, "add contact alice " + does("alice", "get card alice").split(" ", 1)[1])
				until("alice never kept %s's request" % k, lambda: said("alice", "grant request %s %s" % (keys[k], k)) == "ok", 60.0)
			for k in WHO:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			does("alice", "add group kin")
			for k in ("one", "other"):
				does("alice", "add member kin " + k)
			for k in ("one", "other"):
				until("setup: %s has not the group" % k, lambda: said(k, "get epoch kin").endswith(" held"), 100.0)
			for k in ("one", "other"):
				does("alice", "add contact anna " + keys[k])
			print("livecheck: setup: two of alice's contacts are anna, and in a group of hers")

			does("alice", "add message @kin out %s fzn:poll/one%%20Tea?%%0Ayes%%0Ano" % ("90" * 16))
			for k, id_, text in (("one", "a1" * 16, "from%20the%20one"), ("other", "a2" * 16, "from%20the%20other")):
				does(k, "add message @kin out %s %s" % (id_, text))

			def listed(op):
				return [(by, r) for by, r in page(socks["alice"], op, "@kin") if b"from the " in r]

			until("a: the lines never reached alice", lambda: len(listed(BY)) == 2, 90.0)

			def told():
				return {b"from the other" in r: (by, b"anna" in r) for by, r in listed(BY)}

			if told() != {False: (keys["one"], True), True: (keys["other"], True)}:
				raise failed("a: the lines are said to be by %r" % told())
			if [r for _, r in page(socks["alice"], BY, "@kin")] != [r for _, r in page(socks["alice"], AFTER, "@kin")]:
				raise failed("a: a client of before is given other lines")
			if any(by for by, _ in page(socks["alice"], AFTER, "@kin")):
				raise failed("a: a client of before is given a row it does not know")
			print("livecheck: a: each line follows its writer's key, though both are anna")

			poll = [r for _, r in page(socks["alice"], BY, "@kin") if b"fzn:poll/" in r][0][34:50].hex()
			does("one", "add message @kin out %s fzn:vote/%s%%201" % ("b1" * 16, poll))
			does("other", "add message @kin out %s fzn:vote/%s%%202" % ("b2" * 16, poll))
			until("b: the votes never reached alice",
			      lambda: sum(b"fzn:vote/" in r for _, r in page(socks["alice"], BY, "@kin")) == 2, 90.0)
			counted = cli("alice", "message-votes", "--to-group", "kin", "--id", poll)
			if "1. yes: 1 (anna)\n2. no: 1 (anna)" not in counted:
				raise failed("b: two annas who voted are counted as %r" % counted)
			print("livecheck: b: two of one name have a vote each")

			cli("alice", "peer-block", "--name", keys["other"])
			until("c: her line is named as before", lambda: told().get(True) == (keys["other"], False), 30.0)
			if told()[False] != (keys["one"], True) or not any(keys["other"][:16].encode() in r for _, r in listed(BY)):
				raise failed("c: with the other blocked, the lines are by %r" % told())
			print("livecheck: c: one blocked by her key, and her namesake's line stays hers")

			if len(argv) == 4:
				started["alice"].stop()
				run.fuzznetd = os.path.abspath(argv[3])
				up("alice")
				got = cli("alice", "message-votes", "--to-group", "kin", "--id", poll)
				if "Tea?" not in got:
					raise failed("d: a node of before is read as %r" % got)
				# AND HIDES NO NAMESAKE either, which sec 2352 took it to.
				names = [(b"from the other" in r, b"anna" in r) for _, r in page(socks["alice"], AFTER, "@kin") if b"from the " in r]
				if sorted(names) != [(False, True), (True, False)]:
					raise failed("d: a node of before names the two as %r" % names)
				print("livecheck: d: a node of before is read as it was, and names the one blocked alone by her digits")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: who wrote a group's lines: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
