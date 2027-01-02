#!/usr/bin/env python3
"""A group's member who is no contact asked to be one, from the group: sec 2266.

Over loopback, each daemon a machine of its own: alice, whose contacts bob, carol and
dan are in her group and are no contacts of each other's; carol's tablet, which joined
by her phone's code; and dan and bob, who say no address, as a phone at home has none.

    a  bob asks carol: within 40 s on her phone and her tablet, under the name he gives
       himself, with the group the two are in; and while she has not answered, over two
       rounds, he has her as asked and not as one who said yes
    b  she lets him in on her phone: he is told within 60 s, each has the other for a
       contact, a line of his reaches her, and her tablet asks her no more
    c  one in no such group, one who is a contact already, and oneself: each refused in
       words, and nobody added
    d  bob asks dan, and no address names either: dan has it within 60 s, by the group's
       round
    e  dan refuses, and over two rounds is not asked again
    f  dan asks carol, on her phone and her tablet; she refuses on the phone, and within
       60 s the tablet asks her no more, nor over two rounds after; dan asks afresh, and
       both ask her again
    g  carol blocks dan, who is asking, on her phone: gone from the tablet within 60 s, and
       asked afresh he is shown on neither over two rounds; of a line of his and one of
       bob's in the group, one counts as unread on each, bob's
    h  she blocks bob, a contact: one no longer on either, listed as blocked by the name she
       had for him; dan blocked no more, said on the tablet, asks afresh and
       both ask her

Against a daemon that does not carry a request in the group's round, a never sees it on
the tablet and d never at all.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1020.0
WHO = ("alice", "bob", "carol", "tablet", "dan")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")

def binary(sock, msg):
	"""One request in binary: the answers before the STATUS, its code and its words."""
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(min(15.0, live_trim.left()))
	try:
		c.connect(sock)
		c.sendall(len(msg).to_bytes(2, "big") + msg)
		got, rows = b"", []
		while True:
			more = c.recv(65536)
			if not more:
				raise failed("a binary answer was cut short after %d row(s)" % len(rows))
			got += more
			while len(got) >= 2 and len(got) >= 2 + int.from_bytes(got[:2], "big"):
				n = int.from_bytes(got[:2], "big")
				one, got = got[2:2 + n], got[2 + n:]
				if one[0] == 0x13:
					return rows, one[1], one[3:].decode(errors="replace")
				rows.append(one)
	finally:
		c.close()


def member_ask(sock, group, key, name, self_name):
	"""KEY, in GROUP, asked there to be a contact: the STATUS's code and words."""
	_, code, why = binary(sock, b"\x0b\x91" + group + bytes.fromhex(key) + bytes([len(name)]) + name.encode()
	                      + bytes([len(self_name)]) + self_name.encode())
	return code, why


def groups_with(sock, key):
	"""The names of the groups KEY is in with that daemon's person."""
	rows, code, why = binary(sock, b"\x0b\x92" + bytes.fromhex(key))
	if code:
		raise failed("the groups shared were refused: %s" % why)
	return [r[35:35 + r[34]].decode() for r in rows]


def main(argv):
	if len(argv) != 3:
		print("usage: live_member_contact.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(58800, 5, 50, 5)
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
			return time.monotonic() - began

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "memcon-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def requests(who):
			"""Who waits there to be a contact: the name each gives itself, by key."""
			return {r.split(",")[0]: r.split(",")[1] for r in does(who, "list request").split()[2:]}

		def asked(who):
			return [r.split(",")[0] for r in does(who, "list asked").split()[2:]]

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		def contacts(who):
			"""The contacts there, without those gone: each key by its name."""
			return {r.split(",")[0]: r.split(",")[1] for r in does(who, "list contact 0").split()[3:]
			        if not r.endswith((",suspended", ",retired", ",absent"))}

		def has_group(who):
			return said(who, "get epoch kin").endswith(" held")

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			for k in ("alice", "bob", "carol", "dan"):
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			up("tablet")
			does("tablet", "add join " + does("carol", "add invite here").split()[1])
			until("the tablet never joined", lambda: said("tablet", "get identity").split()[2:3] == [keys["carol"]], 60.0)
			does("tablet", "set setting host net/address 127.0.0.1 " + port["tablet"])
			for k in ("bob", "carol", "dan"):
				card = does("alice", "get card alice").split(" ", 1)[1]
				does(k, "add contact alice " + card)
				until("alice never kept %s's request" % k,
				      lambda: said("alice", "grant request %s %s" % (keys[k], k)) == "ok", 60.0)
			does("dan", "remove setting host net/address")
			for k in WHO:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			group = bytes.fromhex(does("alice", "add group kin").split()[1])
			for k in ("bob", "carol", "dan"):
				does("alice", "add member kin " + k)
			does("bob", "remove setting host net/address")
			for k in ("bob", "carol", "tablet", "dan"):
				until("setup: %s has not the group" % k, lambda: has_group(k), 100.0)
			print("livecheck: setup: the group is at all of them")

			code, why = member_ask(socks["bob"], group, keys["carol"], "carol", "Bob B")
			if code:
				raise failed("a: bob could not ask carol: %s" % why)
			for k in ("carol", "tablet"):
				took = until("a: %s has not bob's request" % k, lambda: requests(k).get(keys["bob"]) == "Bob%20B", 40.0)
				print("livecheck: a: at %s after %.1f s" % (k, took))
				if groups_with(socks[k], keys["bob"]) != ["kin"]:
					raise failed("a: %s does not say that bob is in kin with her" % k)
			said_there = cli("carol", "peer-request-list")
			if "proposed-name=Bob B" not in said_there or "in your group kin" not in said_there:
				raise failed("a: fuzznet peer-request-list does not say who asks: %r" % said_there)
			ends = time.monotonic() + 25.0
			while time.monotonic() < ends:
				if asked("bob") != [keys["carol"]] or keys["bob"] in contacts("carol").values():
					raise failed("a: carol has not answered, and bob has %r asked" % asked("bob"))
				time.sleep(0.5)

			does("carol", "grant request %s bob" % keys["bob"])
			until("b: bob is not told that carol said yes", lambda: not asked("bob"), 60.0)
			if contacts("bob").get("carol") != keys["carol"] or contacts("carol").get("bob") != keys["bob"]:
				raise failed("b: the two are not each other's contacts: %r %r" % (contacts("bob"), contacts("carol")))
			does("bob", "add message carol out %s hello%%20there" % ("6d" * 16))
			until("b: bob's line never reached carol", lambda: "hello%20there" in said("carol", "list message bob"), 60.0)
			until("b: the tablet asks carol still", lambda: keys["bob"] not in requests("tablet"), 60.0)
			print("livecheck: b: contacts, a line between them, and the tablet asks no more")

			had = contacts("bob")
			for what, where, key in (("one in no such group", bytes(31) + b"\1", keys["dan"]), ("one not in it", group, "ab" * 32),
			                         ("a contact", group, keys["alice"]), ("himself", group, keys["bob"])):
				code, why = member_ask(socks["bob"], where, key, "zed", "Bob")
				if not code or not why:
					raise failed("c: %s was asked" % what)
				if what == "one not in it" and why != "they are not in that group":
					raise failed("c: %s is refused as %r" % (what, why))
				print("livecheck: c: %s: %s" % (what, why))
			if contacts("bob") != had:
				raise failed("c: somebody refused was added: %r" % contacts("bob"))

			said_there = cli("bob", "group-ask-contact", "--group", "kin", "--peer", keys["dan"], "--name", "dan", "--propose-name", "Bob")
			if "dan is asked to be a contact" not in said_there:
				raise failed("d: bob could not ask dan: %r" % said_there)
			took = until("d: dan has not bob's request", lambda: requests("dan").get(keys["bob"]) == "Bob", 60.0)
			print("livecheck: d: at dan, who says no address, after %.1f s" % took)
			does("dan", "remove request " + keys["bob"])
			ends = time.monotonic() + 25.0
			while time.monotonic() < ends:
				if requests("dan"):
					raise failed("e: dan refused, and is asked again")
				time.sleep(0.5)
			if asked("bob") != [keys["dan"]]:
				raise failed("e: bob reads dan's silence as a yes")

			def dan_asks():
				code, why = member_ask(socks["dan"], group, keys["carol"], "carol", "Dan")
				if code:
					raise failed("f: dan could not ask carol: %s" % why)
				for k in ("carol", "tablet"):
					until("f: %s has not dan's request" % k, lambda: keys["dan"] in requests(k), 60.0)

			dan_asks()
			does("carol", "remove request " + keys["dan"])
			took = until("f: refused on the phone, and the tablet asks still", lambda: not requests("tablet"), 60.0)
			ends = time.monotonic() + 25.0
			while time.monotonic() < ends:
				if requests("tablet") or requests("carol"):
					raise failed("f: carol refused, and is asked again")
				time.sleep(0.5)
			# A SECOND APART AT LEAST, as what is refused is told by when it runs out.
			dan_asks()
			print("livecheck: f: refused on the phone, gone from the tablet after %.1f s, and asked afresh on both" % took)

			def blocked(who):
				return {l.split()[0]: l.split("name=")[1].split()[0] for l in cli(who, "peer-blocked").splitlines() if "name=" in l}

			out = cli("carol", "peer-block", "--name", "Dan")
			if "Dan is blocked" not in out:
				raise failed("g: carol could not block dan: %r" % out)
			if requests("carol"):
				raise failed("g: dan is blocked, and asks still where he was blocked")
			took = until("g: dan is blocked, and asks still on the tablet", lambda: not requests("tablet"), 60.0)
			if blocked("tablet") != {keys["dan"]: "Dan"}:
				raise failed("g: the tablet lists %r as blocked" % blocked("tablet"))
			counted = {k: int(does(k, "get message @kin unread").split()[1]) for k in ("carol", "tablet")}
			time.sleep(1.1)
			told = {k: subscriber(socks[k], k) for k in ("carol", "tablet")}
			code, why = member_ask(socks["dan"], group, keys["carol"], "carol", "Dan")
			if code:
				raise failed("g: dan is told that he is blocked: %s" % why)
			does("dan", "add message @kin out %s from%%20dan" % ("7d" * 16))
			does("bob", "add message @kin out %s from%%20bob" % ("7b" * 16))
			for k in ("carol", "tablet"):
				until("g: %s has not both lines" % k, lambda: "from%20dan" in said(k, "list message @kin")
				      and "from%20bob" in said(k, "list message @kin"), 90.0)
				# WHOSE EACH IS comes a moment after a copy of it from her other device.
				until("g: of two lines, one of them dan's, and %d before, %s counts %r" % (counted[k], k, said(k, "get message @kin unread")),
				      lambda: said(k, "get message @kin unread").split()[1:2] == [str(counted[k] + 1)], 20.0)
			ends = time.monotonic() + 25.0
			while time.monotonic() < ends:
				if requests("tablet") or requests("carol"):
					raise failed("g: dan is blocked, and asks")
				time.sleep(0.5)
			# NOR IS SHE TOLD OF IT, by what a phone shows a notice for.
			for k, t in told.items():
				if "event request " + keys["dan"] in t.lines_within(0.5):
					raise failed("g: dan is blocked, and %s tells of his asking" % k)
			print("livecheck: g: blocked, gone from the tablet after %.1f s, not asked by him again, and his line uncounted" % took)

			out = cli("carol", "peer-block", "--name", "bob")
			if "bob is blocked" not in out or keys["bob"] in contacts("carol").values():
				raise failed("h: bob is blocked, and a contact still: %r" % out)
			until("h: the tablet has bob for a contact", lambda: keys["bob"] not in contacts("tablet").values(), 60.0)
			until("h: the tablet does not know bob blocked", lambda: blocked("tablet") == {keys["dan"]: "Dan", keys["bob"]: "bob"}, 60.0)
			# BY HIS KEY ON BOTH, sec 2297: the tablet keeps the name of a contact taken off elsewhere,
			# and a view hides the words of whoever is listed by a key that is blocked.
			for k in ("carol", "tablet"):
				until("h: %s lists bob's line by the name he had: %s" % (k, said(k, "list message @kin")),
				      lambda: ":%s," % keys["bob"][:16] in said(k, "list message @kin") and ":bob," not in said(k, "list message @kin"), 30.0)
			out = cli("tablet", "peer-unblock", "--name", "Dan")
			if "blocked no more" not in out:
				raise failed("h: dan could not be let ask again: %r" % out)
			until("h: her phone has dan blocked still", lambda: blocked("carol") == {keys["bob"]: "bob"}, 60.0)
			# WHAT HE ASKED WHILE BLOCKED is over, and not shown now that he is not.
			ends = time.monotonic() + 3.0
			while time.monotonic() < ends:
				if requests("tablet") or requests("carol"):
					raise failed("h: what dan asked while he was blocked is shown once he is not")
				time.sleep(0.3)
			code, why = member_ask(socks["dan"], group, keys["carol"], "carol", "Dan")
			if code:
				raise failed("h: dan could not ask again: %s" % why)
			for k in ("carol", "tablet"):
				until("h: dan asks again, and %s does not show it" % k, lambda: keys["dan"] in requests(k), 90.0)
			if blocked("carol") != {keys["bob"]: "bob"}:
				raise failed("h: carol's phone lists %r as blocked" % blocked("carol"))
			print("livecheck: h: a contact blocked is one no longer, and one blocked no more asks again")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "contact/request" in l or "request" in l]
				print("livecheck: %s said of requests:\n  %s" % (who, "\n  ".join(there[-10:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a member asked to be a contact: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
