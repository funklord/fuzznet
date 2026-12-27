#!/usr/bin/env python3
"""A group made, learned, administered and left: `make livecheck`, sec 626.

Three stores over loopback, each a user of one machine with an address. A
is a contact of B and of C, by card as live_pairing.py has it; B and C do
not know each other.

    a  A makes the group family and adds B and C; each learns the group from
       A at its next round -- named `family` there too, the name A gave it
       carried in its CREATE act (sec 837) -- its three members, A its
       admin
    a3 B's roster in binary, by the group's id (sec 1179), is its text
       roster word for word: each member's contact name, or its root key
       where it is none, an admin marked
    b  A makes B an admin, a majority of one; B's next round says so
    b2 A proposes B no admin: `ok proposed 1 2`, a majority of two admins
       being two, and B stands (sec 1012)
    a4 A gives the group another name, in binary, and B and C call it that
       after a round, B's log saying so;
       B, no admin, is refused, and A calls it family again (sec 2142)
    a2 each host names itself in the log, and the epoch's secret is sealed
       to all three, which each come to hold it (sec 627)
    d  A writes a line to the group and B and C file it as A's; C writes one
       and B, which is not C's contact, files it through A, as C's (sec 629)
    dr B's read mark among the group's lines makes A's line `read` (sec 1273)
    du A's line taken back is let go at A and at B, found under B's filed
       id, and the unsend is listed at neither (sec 1284); its edit goes
       with it at both, and none is taken after it (sec 2080)
    d1 A's next line, filed by a running B, raises `event message` naming the
       group at B's subscriber (sec 891)
    d0 `get group family water` at A: B and C each said they hold all of A's
       lines; a further line leaves them behind until they next ask (sec 911)
    e  B shares a note with the group; C, which is not B's contact, pairs
       B's host through the group and pulls the note from B (sec 630)
    e2 A, a contact of C's AND a member, shares a note with the group, and
       C's `list sharer @family` lists A among the group's sharers, as B
       (sec 837): fuzzypickles' group notebook, looking for `group` rows,
       found no member who was a contact as well
    f  B grants a file to the group; C, given its reference, fetches it
       whole from B (sec 631); f0, B lists whom it is shared with -- the
       group, and a contact while granted (sec 1016) -- and, the other way
       round, what each may fetch: A (alice) and C through the group and
       alice by name, and neither once the group's grant is revoked too
       (sec 1028)
    c  C leaves, by an act of its own; A learns it from C at A's next round,
       and the group there has two members
    c2 A and B hold the secret of the epoch C's leave began
    g  B leaves, A deletes family and remakes it under the same name, adds B;
       B learns it, and A's first line in the new group reaches B (sec 1091,
       fuzzypickles' unread-marks scenario)

`--loss P` runs every daemon at FZN_FAULT_LOSS=P, one seed per run, against
a daemon built by `make fuzznetd-faults`: sec 689's scenario bar for groups
(sec 839), with three times the rounds and the time for each wait.

Against a daemon that answers no group sync, phase a never learns the
group; against one whose log takes an act made by a member who is not an
admin, nothing here notices -- group_log_test does.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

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
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_rpc import binary  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 480.0

KEPT_RE = re.compile(r"a contact request from ([0-9a-f]{16}), waiting")
# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_END_RE = ROUND_DONE_RE
PREKEY_HOST = slice(4, 68)
ROUNDS = 4
# HOW LONG B AND C ARE GIVEN TO KEEP A'S CONTACT REQUEST.
KEPT_WAIT = 30.0
PAYLOAD_LEN = 30000
WHOLE_RE = re.compile(r"file [0-9a-f]{8}, (\d+) bytes, whole from (\d+) peer\(s\)")
HELD_RE = re.compile(r"shared notes from \S+ \(\w+\): ([1-9]\d*) listed, 0 fetched, none new")
PULLED_RE = re.compile(r"(\d+) shared note record\(s\) from 127\.0\.0\.1")


def groups(sock, who):
	"""`who`'s groups, as [(name, count)]."""
	reply = ask(sock, "list group")
	words = reply.split()
	if len(words) < 3 or words[0] != "ok":
		raise failed("%s: list group answered %r" % (who, reply))
	return [(w.split(",")[0], int(w.split(",")[1])) for w in words[3:]]


def members(sock, who, name):
	"""`who`'s members of group `name`, as words."""
	reply = ask(sock, "get group " + name)
	words = reply.split()
	if len(words) < 2 or words[0] != "ok":
		raise failed("%s: get group %s answered %r" % (who, name, reply))
	return words[2:]


def epoch(sock, who, name):
	"""`who`'s current epoch of group `name`, and whether it holds its secret."""
	reply = ask(sock, "get epoch " + name)
	words = reply.split()
	if len(words) != 3 or words[0] != "ok" or not words[1].isdigit():
		raise failed("%s: get epoch %s answered %r" % (who, name, reply))
	return int(words[1]), words[2] == "held"


def main(argv):
	global ROUNDS, KEPT_WAIT
	if len(argv) == 4 and argv[2] == "--loss" and argv[3].isdigit():
		# UNDER LOSS a round may miss what it asked for, so each wait has
		# more rounds and the whole more time (sec 839).
		os.environ["FZN_FAULT_LOSS"] = argv[3]
		# NO SEED GIVEN, sec 850: each daemon seeds its loss from its own pid.
		# Given one, every start replayed the same drops, and a script that
		# restarts a daemon each round met the same loss every round.
		ROUNDS *= 3
		KEPT_WAIT = 200.0
		live_trim.DEADLINE = time.monotonic() + 1500.0
	elif len(argv) != 2:
		print("usage: live_groups.py PATH_TO_FUZZNETD [--loss P]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(1100, 4, 200, 4)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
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
			d.wait_for(ROUND_END_RE, "%s's round" % who.upper())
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

			# A asks B and C by their cards; each approves.
			for who, name in (("b", "bob"), ("c", "carol")):
				card = ask(socks[who], "get card " + name)
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (who.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name, card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("A's add contact %s answered %r" % (name, got))
				# A LOST REQUEST IS SENT AGAIN by A's asked pass, a round
				# later: under loss the wait spans more than one (sec 839).
				started[who].wait_for(KEPT_RE, "%s keeping A's request" % who.upper(),
				                      within=KEPT_WAIT)
				expect(socks[who], who, "grant request %s alice" % keys["a"], "ok")

			# a: the group, made at A and learned at B and C.
			# ITS ID ANSWERED, sec 648.
			made = ask(socks["a"], "add group family").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("add group family answered %r, not ok and an id" % made)
			expect(socks["a"], "a", "add member family bob", "ok")
			expect(socks["a"], "a", "add member family carol", "ok")
			if groups(socks["a"], "a") != [("family", 3)]:
				raise failed("a: A's groups are %r" % (groups(socks["a"], "a"),))
			learned = {}
			for rnd in range(ROUNDS):
				for who in ("a", "b", "c"):
					turn(who, "%s-a%d" % (who, rnd))
				for who in ("b", "c"):
					held = groups(socks[who], who)
					if held and held[0][1] == 3:
						learned[who] = held[0][0]
				if len(learned) == 2:
					break
			if len(learned) != 2:
				raise failed("a: after %d rounds the group was learned at %r" % (ROUNDS, learned))
			if learned["b"] != "family" or learned["c"] != "family":
				raise failed("a: B and C named the group %r, not by the name A gave it"
				             % (learned,))
			name = learned["b"]
			got = members(socks["b"], "b", name)
			if "*alice" not in got or len(got) != 3:
				raise failed("a: B's members of the group are %r, not three with A admin" % got)
			# THIS NODE IN ITS OWN GROUP, sec 648: A's `*` entry is A's root, as
			# `get identity` says it.
			me = ask(socks["a"], "get identity").split()
			if len(me) != 3 or me[0] != "ok" or "*" + me[2] not in members(socks["a"], "a", "family"):
				raise failed("a: A's get identity answered %r, and A's members are %r"
				             % (me, members(socks["a"], "a", "family")))
			# a1: A KNOWS IT IS ADMIN, B THAT IT IS NOT, from the listing alone, and the
			# roster reads in pages (sec 927).
			for who, group, flag in (("a", "family", "1"), ("b", name, "0")):
				rows = ask(socks[who], "list group").split()[3:]
				if [w.split(",")[3] for w in rows if w.startswith(group + ",")] != [flag]:
					raise failed("a1: %s's list group gave %r" % (who, rows))
			got = ask(socks["b"], "get group %s member 1" % name).split()
			if got[:3] != ["ok", "3", "1"] or len(got) != 5:
				raise failed("a1: get group member 1 answered %r" % got)
			print("livecheck: a: A made the group, and B and C learned it from A, A its admin")

			# a3: B'S ROSTER IN BINARY, sec 1179, by the id B's groups give: a
			# row read back into the text word -- `*` for an admin, then the
			# contact name, or the root key in hex for a member who is none --
			# is the text roster's, and every row carries the key.
			listed = binary(socks["b"], bytes([0x0D, 0x80]))
			gid = [r[2:34] for r in listed[:-1]
			       if r[:2] == bytes([0x0D, 0x81]) and r[48:48 + r[47]] == name.encode()]
			if len(gid) != 1:
				raise failed("a3: B's groups in binary were %r" % listed)
			rows = binary(socks["b"], bytes([0x0D, 0x82]) + gid[0])
			if not rows or rows[-1][:2] != bytes([0x13, 0]):
				raise failed("a3: B's roster in binary did not end ok: %r" % rows)
			words = sorted(("*" if r[34] else "") + (r[36:36 + r[35]].decode() if r[35] else r[2:34].hex())
			               for r in rows[:-1] if r[:2] == bytes([0x0D, 0x83]))
			if words != sorted(members(socks["b"], "b", name)):
				raise failed("a3: B's roster in binary read %r; in text %r"
				             % (words, members(socks["b"], "b", name)))
			print("livecheck: a3: B's roster in binary is its text roster, each member by key")

			# a4: ANOTHER NAME, sec 2142: asked as a view asks it, `change` of
			# what NAME (11), both names carried.
			def rename(who, was, now):
				return binary(socks[who], bytes([0x0D, 0x84, 11, len(was)]) + was.encode()
				              + bytes([len(now)]) + now.encode())
			refused = rename("b", name, "mine")
			if refused and refused[-1][:2] == bytes([0x13, 0]) or groups(socks["b"], "b")[0][0] != name:
				raise failed("a4: B, no admin, renamed the group: %r" % (refused,))
			for was, now, word in (("family", "Sunday walk", "Sunday%20walk"), ("Sunday walk", "family", "family")):
				got = rename("a", was, now)
				if not got or got[-1][:2] != bytes([0x13, 0]):
					raise failed("a4: A's rename to %s answered %r" % (now, got))
				for rnd in range(ROUNDS):
					if all(groups(socks[w], w)[0][0] == word for w in ("a", "b", "c")):
						break
					for who in ("b", "c"):
						turn(who, "%s-n%d%s" % (who, rnd, word[0]))
				called = {w: groups(socks[w], w)[0][0] for w in ("a", "b", "c")}
				if set(called.values()) != {word}:
					raise failed("a4: renamed %s, the group is called %r" % (word, called))
				if "is called %s from now, as an admin of it said" % now not in started["b"].log():
					raise failed("a4: B's log does not say the group is called %s" % now)
			print("livecheck: a4: A renamed the group, B and C called it so after a round, and B's own rename was refused")

			# a2: each host named in the log, and the epoch's secret sealed to
			# all three (sec 627).
			names = {"a": "family", "b": name, "c": name}
			for rnd in range(ROUNDS):
				got = {who: epoch(socks[who], who, names[who]) for who in port}
				if all(h for _, h in got.values()) and len({e for e, _ in got.values()}) == 1:
					break
				for who in ("a", "b", "c"):
					turn(who, "%s-k%d" % (who, rnd))
			got = {who: epoch(socks[who], who, names[who]) for who in port}
			if not all(h for _, h in got.values()) or len({e for e, _ in got.values()}) != 1:
				raise failed("a2: the epochs held are %r, not one epoch held by all" % (got,))
			first_epoch = got["a"][0]
			print("livecheck: a2: A, B and C each hold epoch %d's secret" % first_epoch)

			# d: a line from A reaches B and C, and one from C reaches B through
			# A, B and C not being contacts (sec 629).
			def has_line(who, text, sender):
				reply = ask(socks[who], "list message @" + names[who])
				return any(item.split(",")[1] == "@%s:%s" % (names[who], sender)
				           and item.endswith("," + text)
				           for item in reply.split()[4:] if item.count(",") >= 8)

			expect(socks["a"], "a", "add message @family out %s from_a" % ("a1" * 16), "ok")
			expect(socks["c"], "c", "add message @%s out %s from_c" % (name, "c1" * 16), "ok")
			want = (("b", "from_a", "alice"), ("c", "from_a", "alice"),
			        ("b", "from_c", keys["c"][:16]))
			for rnd in range(ROUNDS):
				if all(has_line(*w) for w in want):
					break
				for who in ("c", "a", "b"):
					turn(who, "%s-d%d" % (who, rnd))
			missing = [w for w in want if not has_line(*w)]
			if missing:
				told = [l[-200:] for l in started["b"].log().splitlines()
				        if any(w in l for w in ("group", "refused", "node/peer", "messages"))]
				raise failed("d: lines not filed as (host, text, sender): %r; B lists %r%s"
				             % (missing, ask(socks["b"], "list message @" + name),
				                "".join("\n  " + l for l in told[-14:])))
			print("livecheck: d: A's line reached B and C, and C's reached B through A")

			# dr: READ MARKS IN A GROUP, sec 1273: B reads A's line with marks off
			# and A is told nothing; on, B's mark goes among the group's lines
			# and A's line lists `read`; B's conversation shows no mark.
			# BY ITS TEXT, or by the id A lists it under: A's own group lines are
			# listed under the id the members file them by (sec 1285), not the
			# id A wrote.
			def a_state(text):
				for item in ask(socks["a"], "list message @family").split()[4:]:
					f = item.split(",")
					if len(f) > 4 and (item.endswith("," + text) or f[2] == text):
						return f[4]
				return None
			def a_id(text):
				for item in ask(socks["a"], "list message @family").split()[4:]:
					if item.endswith("," + text):
						return item.split(",")[2]
				raise failed("A holds no line %r" % text)
			def b_id(text):
				for item in ask(socks["b"], "list message @" + names["b"]).split()[4:]:
					if item.endswith("," + text):
						return item.split(",")[2]
				raise failed("dr: B holds no line %r" % text)
			expect(socks["b"], "b", "set message @%s read %s" % (names["b"], b_id("from_a")), "ok")
			for rnd in range(2):
				for who in ("b", "a"):
					turn(who, "%s-dr%d" % (who, rnd))
			if a_state("from_a") == "read":
				raise failed("dr: B read A's group line with read marks off, and A was told")
			expect(socks["b"], "b", "set setting host message/read-marks on", "ok")
			expect(socks["a"], "a", "add message @family out %s second_from_a" % ("a2" * 16), "ok")
			for rnd in range(ROUNDS + 2):
				try:
					b_id("second_from_a")
					break
				except failed:
					for who in ("a", "b"):
						turn(who, "%s-dra%d" % (who, rnd))
			expect(socks["b"], "b", "set message @%s read %s" % (names["b"], b_id("second_from_a")), "ok")
			for rnd in range(ROUNDS + 2):
				if a_state("second_from_a") == "read":
					break
				for who in ("b", "a"):
					turn(who, "%s-drb%d" % (who, rnd))
			if a_state("second_from_a") != "read":
				raise failed("dr: B's read mark never made A's line read: A lists %r"
				             % ask(socks["a"], "list message @family")[:400])
			if "fzn:read" in ask(socks["b"], "list message @" + names["b"]) + ask(socks["a"], "list message @family"):
				raise failed("dr: a read mark was listed as a line")
			print("livecheck: dr: read marks off, A was told nothing; on, B's mark made A's group line read, "
			      "and no mark was listed as a line")

			# du: A LINE TAKEN BACK IN A GROUP, sec 1284: with unsend on, A's
			# line let go at A, and at B -- found by the id B filed it under,
			# the hash of A's host and A's id -- once the unsend reaches it.
			def b_state(filed):
				for item in ask(socks["b"], "list message @" + names["b"]).split()[4:]:
					f = item.split(",")
					if len(f) > 4 and f[2] == filed:
						return f[4]
				return None
			expect(socks["a"], "a", "set setting host message/unsend on", "ok")
			expect(socks["b"], "b", "set setting host message/unsend on", "ok")
			expect(socks["a"], "a", "add message @family out %s oops_from_a" % ("a3" * 16), "ok")
			for rnd in range(ROUNDS + 2):
				try:
					b_id("oops_from_a")
					break
				except failed:
					for who in ("a", "b"):
						turn(who, "%s-dua%d" % (who, rnd))
			filed = b_id("oops_from_a")
			shared = a_id("oops_from_a")
			if shared != filed or shared == "a3" * 16:
				raise failed("du: A lists its line as %s and B files it as %s, where one id was wanted"
				             % (shared, filed))
			# AND ITS EDIT, sec 2080: A's line changed before it is taken
			# back -- the new words go with it, at A and at B.
			expect(socks["a"], "a", "add message @family out %s fzn:edit/%s%%20changed_by_a" % ("a4" * 16, shared),
			       "ok")
			for rnd in range(ROUNDS + 2):
				if "changed_by_a" in ask(socks["b"], "list message @" + names["b"]):
					break
				for who in ("a", "b"):
					turn(who, "%s-due%d" % (who, rnd))
			if "changed_by_a" not in ask(socks["b"], "list message @" + names["b"]):
				raise failed("du: A's edit never reached B")
			expect(socks["a"], "a", "remove message @family " + shared, "ok")
			if a_state(shared) != "unsent":
				raise failed("du: A's group line taken back lists as %r at A" % a_state(shared))
			for rnd in range(ROUNDS + 2):
				if b_state(filed) == "unsent":
					break
				for who in ("a", "b"):
					turn(who, "%s-dub%d" % (who, rnd))
			if b_state(filed) != "unsent" or "oops_from_a" in ask(socks["b"], "list message @" + names["b"]):
				raise failed("du: B kept A's group line taken back: B lists %r"
				             % ask(socks["b"], "list message @" + names["b"])[:400])
			if "fzn:unsend" in ask(socks["b"], "list message @" + names["b"]) + ask(socks["a"], "list message @family"):
				raise failed("du: an unsend was listed as a line")
			for who, conversation in (("a", "@family"), ("b", "@" + names["b"])):
				held = ask(socks[who], "list message " + conversation)
				if "changed_by_a" in held or "fzn:edit/" + shared in held:
					raise failed("du: %s kept the edit of A's line taken back: %r" % (who.upper(), held[:400]))
			late = ask(socks["a"], "add message @family out %s fzn:edit/%s%%20too_late" % ("a5" * 16, shared))
			if late.startswith("ok"):
				raise failed("du: A changed its line after taking it back: %r" % late)
			print("livecheck: du: A's group line taken back, let go at A and at B with its edit, the unsend "
			      "listed at neither, and no edit after it")

			# d0: A MEMBER'S HIGH WATER, sec 911: what each host's sync said it
			# holds of A's lines. Asked of A only, so a round of B and C says it.
			def water():
				reply = ask(socks["a"], "get group family water").split()
				if len(reply) < 4 or reply[0] != "ok" or reply[2] != "0":
					raise failed("d0: get group family water answered %r" % reply)
				rows = [r.split(",") for r in reply[4:]]
				if int(reply[1]) != 2 or sorted(r[0] for r in rows) != ["bob", "carol"]:
					raise failed("d0: A's water named %r" % reply)
				return int(reply[3]), {r[0]: r[2] for r in rows}

			def caught_up(tag):
				for rnd in range(ROUNDS):
					mine, said = water()
					if mine and all(v == str(mine) for v in said.values()):
						return mine
					for who in ("b", "c", "a"):
						turn(who, "%s-%s%d" % (who, tag, rnd))
				raise failed("d0: A holds %d of its lines and its members said %r"
				             % water())

			held = caught_up("w")
			expect(socks["a"], "a", "add message @family out %s behind" % ("d0" * 16), "ok")
			turn("a", "a-d0")
			mine, said = water()
			if mine != held + 1 or set(said.values()) - {str(held), str(mine)}:
				raise failed("d0: after one more line A holds %d, they said %r, was %d"
				             % (mine, said, held))
			again = caught_up("x")
			print("livecheck: d0: bob and carol said they hold A's %d line(s), then its %d"
			      % (held, again))

			# d1: A LINE FILED IS TOLD, sec 891: a client counts a group's unread
			# by `event message`. B left running, and subscribed; A's next line
			# is filed by B's own round, and B's subscriber hears of it.
			sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			sub.settimeout(5.0)
			try:
				sub.connect(socks["b"])
				sub.sendall(b"get events\n")
				heard = b""
				while b"\n" not in heard:
					heard += sub.recv(256)
				if not heard.startswith(b"ok events"):
					raise failed("d1: get events answered %r" % heard)
				expect(socks["a"], "a", "add message @family out %s told_to_b" % ("d1" * 16), "ok")
				turn("a", "a-d1")
				until = time.monotonic() + 150.0
				while not has_line("b", "told_to_b", "alice"):
					if time.monotonic() > until:
						raise failed("d1: B never filed A's line")
					time.sleep(1.0)
				sub.settimeout(3.0)
				try:
					while b"event message " not in heard:
						got = sub.recv(4096)
						if not got:
							break
						heard += got
				except socket.timeout:
					pass
				told = [l for l in heard.decode(errors="replace").splitlines()
				        if l.startswith("event message ")]
				if not any(len(l.split()[2]) == 64 for l in told):
					raise failed("d1: B's line was filed and its subscriber heard %r" % heard[-200:])
			finally:
				sub.close()
			print("livecheck: d1: a line filed from another member raised `event message`, naming "
			      "the group")

			# d2: MORE THAN A PAGE AT ONCE, sec 657: A writes 22 lines between
			# two rounds; every one is sealed and reaches B, the oldest two
			# too -- sealing read the newest page of 20 alone.
			def texts_from(who, sender):
				"""Every line `who` files from `sender`, a page at a time."""
				got, at = set(), 0
				while True:
					words = ask(socks[who], "list message @%s %d" % (names[who], at)).split()
					if len(words) < 4 or words[0] != "ok":
						raise failed("d2: %s's listing answered %r" % (who, words[:4]))
					for item in words[4:]:
						if item.count(",") >= 8 \
						   and item.split(",")[1] == "@%s:%s" % (names[who], sender):
							got.add(item.rsplit(",", 1)[1])
					if words[3] == "0" or words[2] == "0":
						return got
					at = int(words[1]) + int(words[2])

			burst = ["burst%02d" % k for k in range(22)]
			for k, text in enumerate(burst):
				expect(socks["a"], "a", "add message @family out %032x %s" % (0xb0 + k, text),
				       "ok")
			for rnd in range(ROUNDS + 2):
				if set(burst) <= texts_from("b", "alice"):
					break
				for who in ("a", "b"):
					turn(who, "%s-d2%d" % (who, rnd))
			missing = sorted(set(burst) - texts_from("b", "alice"))
			if missing:
				raise failed("d2: B never filed %r of A's 22 lines" % (missing,))
			print("livecheck: d2: A wrote 22 lines at once, and B filed every one")

			# e: B shares a note with the group; C, not B's contact, pairs B's
			# host through the group and pulls it from B (sec 630).
			note = ask(socks["b"], "add note top group-note")
			if not note.startswith("ok "):
				raise failed("e: add note answered %r" % note)
			expect(socks["b"], "b", "add share %s @%s" % (note.split()[1], name), "ok")
			pulled = None
			# EVERY RUN OF C SINCE THE SHARE, not its latest alone: sharing
			# with the group is a group act, which starts a follow-up round
			# (sec 1004), so the C still running from phase d may pull the
			# note before the first turn here replaces it -- said in a log
			# no later check read, and from then on C holds the note and
			# each pass lists it and fetches nothing (sec 1116).
			c_runs = [started["c"]] if "c" in started else []
			for rnd in range(ROUNDS):
				for who in ("b", "c"):
					turn(who, "%s-e%d" % (who, rnd))
				c_runs.append(started["c"])
				for d in c_runs:
					# OR HELD ALREADY: told at once now (sec 1758), C may have it
					# from a round no log here covers, and then lists it and
					# fetches nothing in every one that is.
					found = PULLED_RE.search(d.log()) or HELD_RE.search(d.log())
					if found and int(found.group(1)) > 0:
						pulled = found
						if d is not c_runs[-1]:
							print("livecheck: e: C pulled B's note in an earlier run, %s"
							      % d.tag)
						break
				if pulled:
					break
			if not pulled or int(pulled.group(1)) == 0:
				told = [l[-200:] for d in c_runs for l in d.log().splitlines()
				        if any(w in l for w in ("notes", "refused", "node/peer"))]
				# AND B'S SIDE, which C's cannot show: whether B served the
				# share, or refused C, in the rounds C asked it.
				served = [l[-200:] for l in started["b"].log().splitlines()
				          if any(w in l for w in ("share", "group", "refused", "node/peer"))]
				raise failed("e: C pulled nothing B shares with the group%s\n B:%s\n B's "
				             "members: %r; C's: %r"
				             % ("".join("\n  " + l for l in told[-30:]),
				                "".join("\n  " + l for l in served[-12:]),
				                ask(socks["b"], "get group " + name),
				                ask(socks["c"], "get group " + names["c"])))
			print("livecheck: e: B shared a note with the group, and C pulled it from B")

			# e2: A, C's contact and a member, shares with the group too; C's
			# group sharers name A as well as B (sec 837).
			roots = {}
			for who in ("a", "b"):
				me = ask(socks[who], "get identity").split()
				if len(me) != 3 or me[0] != "ok":
					raise failed("e2: %s's get identity answered %r" % (who, me))
				roots[who] = me[2]
			note_a = ask(socks["a"], "add note top a-group-note")
			if not note_a.startswith("ok "):
				raise failed("e2: add note at A answered %r" % note_a)
			expect(socks["a"], "a", "add share %s @family" % note_a.split()[1], "ok")
			listed = ""
			for rnd in range(ROUNDS):
				for who in ("a", "c"):
					turn(who, "%s-e2%d" % (who, rnd))
				listed = ask(socks["c"], "list sharer @" + names["c"])
				if roots["a"] in listed and roots["b"] in listed:
					break
			rows = listed.split()[3:]
			if not listed.startswith("ok ") or sorted(r.split(",")[0] for r in rows) \
			   != sorted([roots["a"], roots["b"]]):
				raise failed("e2: C's list sharer @%s answered %r, not A and B"
				             % (names["c"], listed))
			plain = ask(socks["c"], "list sharer")
			if roots["a"] + ",contact," not in plain:
				raise failed("e2: C's list sharer no longer names A a contact: %r" % plain)
			print("livecheck: e2: A, a contact and a member, shared with the group, and C's "
			      "group sharers named A beside B")

			# f: B grants a file to the group; C, given its reference, fetches
			# it whole from B (sec 631, 6b).
			payload = os.path.join(scratch, "group-file")
			with open(payload, "wb") as f:
				f.write(os.urandom(PAYLOAD_LEN))
			put = ask(socks["b"], "put file " + payload)
			if not put.startswith("ok "):
				raise failed("f: put file answered %r" % put)
			ref = put.split()[1]
			expect(socks["b"], "b", "grant file %s @%s" % (ref[:64], name), "ok")
			# f0: WHOM IT IS SHARED WITH, sec 1016: the group and a contact by
			# name, and the contact no more once revoked.
			def shared_with():
				got = ask(socks["b"], "get file %s shares" % ref[:64]).split()
				if len(got) < 3 or got[0] != "ok":
					raise failed("f0: get file ROOT shares answered %r" % got)
				return sorted((r.split(",")[0], r.split(",")[-1]) for r in got[3:])

			# AND THE OTHER WAY ROUND, sec 1028: what one contact may fetch.
			roots["c"] = ask(socks["c"], "get identity").split()[-1]
			def fetchable(who):
				got = ask(socks["b"], "get file shared %s" % who).split()
				if len(got) < 3 or got[0] != "ok" or int(got[1]) != len(got) - 3:
					raise failed("f0: get file shared %s answered %r" % (who, got))
				return got[3:]

			expect(socks["b"], "b", "grant file %s alice" % ref[:64], "ok")
			if shared_with() != sorted([("contact", "alice"), ("group", name)]):
				raise failed("f0: B's file is shared with %r" % (shared_with(),))
			if ref[:64] not in fetchable("alice") or ref[:64] not in fetchable(roots["c"]):
				raise failed("f0: alice may fetch %r, C %r" % (fetchable("alice"),
				                                               fetchable(roots["c"])))
			expect(socks["b"], "b", "revoke file %s alice" % ref[:64], "ok")
			if shared_with() != [("group", name)]:
				raise failed("f0: revoked, B's file is shared with %r" % (shared_with(),))
			# A, alice to B, is a member too, so may still fetch through the group;
			# the group's grant revoked, neither may, and it is granted again for f.
			if ref[:64] not in fetchable("alice") or ref[:64] not in fetchable(roots["c"]):
				raise failed("f0: revoked, alice may fetch %r, C %r" % (fetchable("alice"),
				                                                        fetchable(roots["c"])))
			expect(socks["b"], "b", "revoke file %s @%s" % (ref[:64], name), "ok")
			if ref[:64] in fetchable("alice") or ref[:64] in fetchable(roots["c"]):
				raise failed("f0: the group's revoked, alice may fetch %r, C %r"
				             % (fetchable("alice"), fetchable(roots["c"])))
			expect(socks["b"], "b", "grant file %s @%s" % (ref[:64], name), "ok")
			print("livecheck: f0: B lists whom its file is shared with, a group and a contact, "
			      "and the contact no more once revoked")
			expect(socks["c"], "c", "fetch file " + ref, "ok")
			whole = None
			# EVERY ONE OF C'S DAEMONS THIS PHASE, searched: a fetch moves in
			# steps (sec 694) and may end after the round's end marker, in a
			# daemon the next turn replaces, whose successor finds the file
			# whole and says nothing -- sec 675's unexplained failure.
			#
			# B UP THROUGHOUT, and each C given time after its round: a fetch
			# steps on after the round's end marker, and turning B every round
			# restarted the one host holding the file in the middle of it. At
			# 20 per cent loss the resends made the fetch outlast that gap in
			# one run of two (sec 839).
			# AND THE C RUNNING WHEN THE FETCH WAS ASKED: asking makes it
			# fresh, and at 20 per cent loss that daemon fetched it whole
			# before the first turn of this phase replaced it -- a run read
			# as failing while the file sat whole in C's store (sec 839).
			c_runs = [started["c"]]
			turn("b", "b-f")
			for rnd in range(ROUNDS):
				turn("c", "c-f%d" % rnd)
				c_runs.append(started["c"])
				until = time.monotonic() + 20.0
				while not whole and time.monotonic() < until:
					for d in c_runs:
						whole = WHOLE_RE.search(d.log())
						if whole:
							break
					if not whole:
						time.sleep(0.5)
				if whole:
					break
				expect(socks["c"], "c", "fetch file " + ref, "ok")
			if not whole or whole.groups() != (str(PAYLOAD_LEN), "1"):
				# WHAT C SAID OF FILES AND DELIVERY, since this phase has
				# failed once in a full livecheck and not since (sec 637).
				said = [l for l in started["c"].log().splitlines()
				        if re.search(r"files|deliver|offered to|unanswered|relay", l)][-12:]
				raise failed("f: C fetched %r of B's file%s" % (
					whole.groups() if whole else None, "".join("\n  " + l for l in said)))
			print("livecheck: f: B granted a file to the group, and C fetched it whole from B")

			# b: B made an admin, a majority of one.
			expect(socks["a"], "a", "add admin family bob", "ok")
			for rnd in range(ROUNDS):
				turn("a", "a-b%d" % rnd)
				turn("b", "b-b%d" % rnd)
				got = members(socks["b"], "b", name)
				if "*" + keys["b"] in got:
					break
			if "*" + keys["b"] not in got:
				raise failed("b: B's members are %r, B not marked admin" % got)
			print("livecheck: b: A made B an admin, and B's round says so")

			# b2: A proposes B no admin, one approval of the two a majority of two
			# admins needs -- said so, and B still one (sec 1012).
			expect(socks["a"], "a", "remove admin family bob", "ok proposed 1 2")
			if "*bob" not in members(socks["a"], "a", "family"):
				raise failed("b2: one admin of two removed B alone")
			print("livecheck: b2: A's removal of B is a proposal, said so, and B stands")

			# c: C leaves; A learns it from C.
			expect(socks["c"], "c", "remove group " + name, "ok")
			if groups(socks["c"], "c"):
				raise failed("c: C still holds %r" % (groups(socks["c"], "c"),))
			# C'S LEAVE MAY LOSE A FORK to A's admin act, which C never
			# had: C's round meets it at A and makes its leave again.
			for rnd in range(ROUNDS):
				turn("a", "a-c%d" % rnd)
				if groups(socks["a"], "a") == [("family", 2)]:
					break
				turn("c", "c-c%d" % rnd)
				if groups(socks["c"], "c"):
					raise failed("c: C holds %r again after a round"
					             % (groups(socks["c"], "c"),))
				turn("a", "a-c%db" % rnd)
				if groups(socks["a"], "a") == [("family", 2)]:
					break
			if groups(socks["a"], "a") != [("family", 2)]:
				told = [l[-170:] for l in started["a"].log().splitlines()
				        if any(w in l for w in ("group", "refused", "node/peer", "contact"))]
				raise failed("c: A's groups are %r, C's leave not learned%s"
				             % (groups(socks["a"], "a"), "".join("\n  " + l for l in told[-12:])))
			redone = any("lost a fork" in d.log() for d in started.values())
			print("livecheck: c: C left, and A learned it from C%s"
			      % (" -- the leave lost a fork to A's admin act and was made again"
			         if redone else ""))

			# c2: A and B hold the epoch C's leave began; C was never given it.
			for rnd in range(ROUNDS):
				got = {who: epoch(socks[who], who, names[who]) for who in ("a", "b")}
				if all(h for _, h in got.values()) and got["a"][0] == got["b"][0] > first_epoch:
					break
				turn("a", "a-k2%d" % rnd)
				turn("b", "b-k2%d" % rnd)
			got = {who: epoch(socks[who], who, names[who]) for who in ("a", "b")}
			if not (all(h for _, h in got.values()) and got["a"][0] == got["b"][0] > first_epoch):
				raise failed("c2: after C left the epochs held are %r" % (got,))
			print("livecheck: c2: A and B hold epoch %d's secret, begun by C's leave"
			      % got["a"][0])

			# g: A GROUP REMADE UNDER ITS OLD NAME, fuzzypickles' unread-marks scenario
			# (sec 1091): B leaves, A deletes family and makes a new one of the same
			# name, adds B, and B learns it; A's first line in it reaches B.
			expect(socks["b"], "b", "remove group family", "ok")
			expect(socks["a"], "a", "remove group family", "ok")
			made = ask(socks["a"], "add group family").split()
			if made[:1] != ["ok"] or len(made) != 2:
				raise failed("g: the remade add group family answered %r" % made)
			new_id = made[1]
			expect(socks["a"], "a", "add member family bob", "ok")
			# BY ITS ID, which no older group of the name can answer for.
			def b_holds_new():
				return ask(socks["b"], "get group " + new_id).startswith("ok")
			for rnd in range(ROUNDS):
				if b_holds_new():
					break
				turn("a", "a-g%d" % rnd)
				turn("b", "b-g%d" % rnd)
			if not b_holds_new():
				raise failed("g: B never learned the remade family %s: B holds %r"
				             % (new_id[:16], groups(socks["b"], "b")))
			expect(socks["a"], "a", "add message @family out %s first_in_new" % ("e1" * 16), "ok")
			def b_has_first():
				reply = ask(socks["b"], "list message @" + new_id)
				return any(item.endswith(",first_in_new") for item in reply.split()[4:])
			for rnd in range(ROUNDS):
				if b_has_first():
					break
				turn("a", "a-g2%d" % rnd)
				turn("b", "b-g2%d" % rnd)
			if not b_has_first():
				raise failed("g: B never filed A's first line in the remade family %s; B holds %r"
				             % (new_id[:16], groups(socks["b"], "b")))
			# AND ITS NAME IS THE NEW GROUP'S, not the old one B left.
			if not ask(socks["b"], "list message @family").count(",first_in_new"):
				raise failed("g: at B @family is not the remade group: B holds %r"
				             % (groups(socks["b"], "b"),))
			print("livecheck: g: A remade family under its old name, and its first line reached B")

			# h: FUZZYPICKLES' SEQUENCE EXACTLY (its 0503Z): the member leaves, the
			# admin removes it as well and deletes, makes the group again under the
			# name, adds the member back and writes. The member must file that first
			# line, and the admin must not get the group it left back.
			old_id = new_id
			expect(socks["b"], "b", "remove group family", "ok")
			expect(socks["a"], "a", "remove member family bob", "ok")
			expect(socks["a"], "a", "remove group family", "ok")
			made = ask(socks["a"], "add group family").split()
			if made[:1] != ["ok"] or len(made) != 2:
				raise failed("h: the remade add group family answered %r" % made)
			new_id = made[1]
			expect(socks["a"], "a", "add member family bob", "ok")
			for rnd in range(ROUNDS):
				if b_holds_new():
					break
				turn("a", "a-h%d" % rnd)
				turn("b", "b-h%d" % rnd)
			if not b_holds_new():
				raise failed("h: B never learned the remade family %s: B holds %r"
				             % (new_id[:16], groups(socks["b"], "b")))
			expect(socks["a"], "a", "add message @family out %s first_in_h" % ("e2" * 16), "ok")
			def b_has_h():
				reply = ask(socks["b"], "list message @" + new_id)
				return any(item.endswith(",first_in_h") for item in reply.split()[4:])
			for rnd in range(ROUNDS):
				if b_has_h():
					break
				turn("a", "a-h2%d" % rnd)
				turn("b", "b-h2%d" % rnd)
			if not b_has_h():
				raise failed("h: B never filed A's first line in the remade family %s; B holds "
				             "%r, epoch at B %r, at A %r; A's water %r"
				             % (new_id[:16], groups(socks["b"], "b"),
				                ask(socks["b"], "get epoch " + new_id),
				                ask(socks["a"], "get epoch " + new_id),
				                ask(socks["a"], "get group %s water" % new_id)))
			if ask(socks["a"], "get group " + old_id).startswith("ok"):
				raise failed("h: A holds the family it left again: A holds %r"
				             % (groups(socks["a"], "a"),))
			print("livecheck: h: the admin removed the member, remade family, and its first "
			      "line reached B; A did not get the old family back")
			# i: SCRATCH GIVEN BACK AND TAKEN AGAIN (sec 1828), where the
			# faults build is told a short idleness: A frees its idle group
			# copies, and a group asked after still answers.
			if os.environ.get("FZN_TUNE_SCRATCH_IDLE_MS"):
				given = None
				for _ in range(20):
					time.sleep(1)
					given = re.search(r"gave back (\d+) KiB of idle scratch", started["a"].log())
					if given:
						break
				if not given:
					raise failed("i: A never gave back its idle scratch")
				if not ask(socks["a"], "get group " + new_id).startswith("ok"):
					raise failed("i: A's group did not answer after its copy was freed")
				print("livecheck: i: A gave back %s KiB of idle scratch and still answered"
				      % given.group(1))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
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
	print("livecheck: a group was made, learned by its members, administered and left")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
