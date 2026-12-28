#!/usr/bin/env python3
"""A group reached through a member's second host, and a member removed:
`make livecheck`, secs 641 to 643 and 649.

Four stores over loopback. A is a contact of B and of C, as live_groups.py
has them; B2 is a second device of B's user, joined to B's estate by verbs
(sec 638). C is not B's contact.

    a  A makes the group family of A, B and C; B, B2 and C learn it --
       B2 from B, so B names itself in the group's log before B2 does --
       and C's share pass comes to ask all three member hosts, A's, B's and
       B2's
    a3 B grants a contact since retired -- C's user -- level 0 (sec 1226),
       and the group its user's location stream at level 1; B2, which
       writes it, serves C that level -- a stream grant being the user's
       (sec 660), carried to B2 as an estate setting. B2, with no authority
       over the estate's settings, grants its own stream alone: `ok host`
    b  B is stopped. B2 writes a note and shares it with the group; C,
       which learns B2's place in the log through A and lists B first for
       B's user, pulls the note from B2 into B's user's tree
    c  A is stopped too. B2, a host of B's user, whom A made an admin,
       sets the group's backfill off; C takes the act from B2 itself
    d  B2 writes a line to the group; C files it, as B's user's, from B2
    e  A, back, removes C; C learns its own removal from A and no longer
       lists the group
    e2 A's next line reaches B2, and C's whole store never holds its text;
       B2's does, so the search finds what is there (sec 884)
    e3 a note B2 shares with the group after that reaches A and not C
    a4 last: B makes dora a contact and B2 grants her its position; B
       removes her, and B2, learning it, takes the grant back (sec 1244)

Against a daemon that syncs a group's log only with contacts' hosts and
the estate's, phase c never takes B2's act: nobody else is up to carry it;
against one that asks a group's lines the same way, phase d never files
B2's line; against one that serves a removed member nothing, phase e
never sees C learn its removal.
Against a daemon that asks one host per member -- the first its group
lists, as sec 630 did -- C asks two hosts and phase a fails; and were it
let through, phase b would never pull B2's note: B is the one asked, and B
is gone.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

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
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST, groups, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1000.0

ROUNDS = 6
TAKEN_RE = re.compile(r"group pass: (\d+) act\(s\) taken")
ASKED_RE = re.compile(r"group share pass: (\d+) member host\(s\) asked")
TITLE = "b2-note"


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_hosts.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	# THE ROSTER SWEPT ONE A TURN, sec 2163: a4's removed contact is past the first
	# turn, as she is past 256 on a large estate. Only a faults build reads it.
	os.environ["FZN_TUNE_GONE_A_TURN"] = "1"
	base = free_slot(32000, 4, 150, 4)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2), "b2": str(base + 3)}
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
			d.wait_for(ROUND_DONE_RE, "%s's round" % who.upper(), within=60.0)
			return d

		try:
			keys = {}
			for who in ("a", "b", "c"):
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			os.mkdir(dirs["b2"])
			for who in port:
				up(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")

			# B2 JOINS B's estate by verbs, as live_join.py has it.
			got = ask(socks["b2"], "get prekey").split()
			if len(got) != 2 or got[0] != "ok":
				raise failed("setup: B2's get prekey answered %r" % got)
			card = ask(socks["b"], "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("setup: B's add peer answered %r" % card)
			card_path = os.path.join(scratch, "card")
			with open(card_path, "w") as f:
				f.write(card[1] + "\n")
			joined = ask(socks["b2"], "add join %s 127.0.0.1 %s" % (card_path, port["b"]))
			if not joined.startswith("ok "):
				raise failed("setup: B2's add join answered %r" % joined)
			deadline = time.monotonic() + 20.0
			while time.monotonic() < deadline:
				try:
					if ask(socks["b2"], "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			else:
				raise failed("setup: B2's socket did not come back after the join")

			# A asks B and C by their cards; each approves.
			for who, name in (("b", "bob"), ("c", "carol")):
				card = ask(socks[who], "get card " + name)
				if not card.startswith("ok FZC1:"):
					raise failed("setup: get card at %s answered %r" % (who.upper(), card))
				got = ask(socks["a"], "add contact %s %s" % (name, card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("setup: A's add contact %s answered %r" % (name, got))
				started[who].wait_for(KEPT_RE, "%s keeping A's request" % who.upper())
				expect(socks[who], who, "grant request %s alice" % keys["a"], "ok")
			# B2 SAYS ITS USER IS B's, sec 648: its host key is its own, its
			# root B's -- the case `get prekey` cannot answer.
			b_id = ask(socks["b"], "get identity").split()
			b2_id = ask(socks["b2"], "get identity").split()
			b2_host = b2_id[1] if len(b2_id) == 3 else ""
			if len(b2_id) != 3 or b2_id[0] != "ok" or b2_id[2] != b_id[2] \
			   or b2_id[1] == b2_id[2]:
				raise failed("setup: B said %r and B2 %r, not one root and B2's own host"
				             % (b_id, b2_id))
			print("livecheck: setup: B2 joined B's estate, and A is B's and C's contact")

			# a: the group, learned at B, B2 and C, every host named in its log
			# -- B before B2, so B is the host a one-host pass asks.
			# ITS ID ANSWERED, sec 648.
			made = ask(socks["a"], "add group family").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("add group family answered %r, not ok and an id" % made)
			expect(socks["a"], "a", "add member family bob", "ok")
			expect(socks["a"], "a", "add member family carol", "ok")
			# B AN ADMIN, a majority of one, so B2 can act for B's user in c.
			expect(socks["a"], "a", "add admin family bob", "ok")
			name = None
			order = ("a", "b", "c", "b2")
			for rnd in range(ROUNDS):
				for who in order:
					turn(who, "%s-a%d" % (who, rnd))
				held = {who: groups(socks[who], who) for who in ("b", "b2", "c")}
				if all(h and h[0][1] == 3 for h in held.values()):
					name = held["c"][0][0]
					break
			if not name:
				raise failed("a: the group was learned at %r"
				             % ({w: groups(socks[w], w) for w in ("b", "b2", "c")},))
			got = members(socks["c"], "c", name)
			if len(got) != 3:
				raise failed("a: C's members of the group are %r" % got)
			# a2: C KNOWS B2 among the group's hosts -- its share pass asks A's,
			# B's and B2's. Waited for while B still runs: with B gone, nothing
			# carries B2's place in the log to C (A knows B's devices from B),
			# and a fork can make B2 name itself again late.
			asked = 0
			for rnd in range(ROUNDS):
				for who in ("a", "b", "b2", "c"):
					turn(who, "%s-k%d" % (who, rnd))
				got = ASKED_RE.findall(started["c"].log())
				asked = int(got[-1]) if got else 0
				if asked >= 3:
					break
			if asked < 3:
				raise failed("a2: C's share pass asks %d member host(s), not A's, B's and "
				             "B2's%s" % (asked, tail(started["c"], ("group",))))
			print("livecheck: a: B, B2 and C learned the group, and C asks all three "
			      "member hosts")

			# a3: A STREAM GRANT IS THE USER'S, sec 660: B, its estate's root,
			# grants the group B's user's location at level 1; B2, which writes
			# the stream, serves it to C at that level -- the grant reached B2
			# as an estate setting. B2, a member with no authority over the
			# estate's settings, grants its own alone, and says so.
			b2_name = groups(socks["b2"], "b2")[0][0]
			b_name = groups(socks["b"], "b")[0][0]
			expect(socks["b2"], "b2", "grant stream location @%s 2" % b2_name, "ok host")
			expect(socks["b2"], "b2", "revoke stream location @%s" % b2_name, "ok host")
			# AND A GRANT TO A CONTACT SINCE RETIRED, sec 1226: B makes C's user
			# a contact, grants it level 0 -- finer than the group's 1 -- and
			# removes it, as fuzzypickles' removed-contact-stays-removed does
			# in the removal's race. C, served by B2 through the group, gets
			# the group's level and not the retired contact's.
			c_root = ask(socks["c"], "get identity").split()[2]
			expect(socks["b"], "b", "add contact cara " + c_root, "ok")
			expect(socks["b"], "b", "grant stream location cara 0", "ok")
			expect(socks["b"], "b", "remove contact cara", "ok")
			expect(socks["b"], "b", "grant stream location @%s 1" % b_name, "ok")
			got = ask(socks["b2"], "add stream location aa01 bb01 cc01")
			if not got.startswith("ok "):
				raise failed("a3: B2's add stream answered %r" % got)
			mine = []
			for rnd in range(ROUNDS):
				for who in ("b2", "b", "c"):
					turn(who, "%s-s%d" % (who, rnd))
				# THE FETCH RUNS AT THE LOOP'S NEXT TURN: waited for in C's log,
				# C left running, as live_pairing.py waits for it.
				before = started["c"].log().count("stream fetch:")
				expect(socks["c"], "c", "fetch stream location @" + name, "ok")
				deadline = time.monotonic() + 30.0
				while time.monotonic() < deadline \
				      and started["c"].log().count("stream fetch:") == before:
					time.sleep(0.3)
				listed = ask(socks["c"], "list stream location").split()
				mine = [r for r in listed[1:] if r.startswith(b2_host[:16] + ",")]
				if mine:
					break
			if [r.split(",", 1)[1].split(",", 2)[0] + "," + r.rsplit(",", 1)[1] for r in mine] \
			   != ["1,bb01"]:
				raise failed("a3: C holds %r of B2's stream, not level 1 by B's grant" % mine)
			print("livecheck: a3: B granted the group its user's location, and B2 served it")

			# b: B gone; B2 shares a note with the group; C pulls it from B2.
			started.pop("b").stop()
			note = ask(socks["b2"], "add note top " + TITLE)
			if not note.startswith("ok "):
				raise failed("b: B2's add note answered %r" % note)
			expect(socks["b2"], "b2", "add share %s @%s" % (note.split()[1], b2_name), "ok")
			found = False
			for rnd in range(ROUNDS):
				# A TOO: B2's act naming it reaches C only through A, C's
				# one contact -- group acts go to a contact's hosts and the
				# estate's, never to a member's host (sec 626).
				for who in ("b2", "a", "c"):
					turn(who, "%s-b%d" % (who, rnd))
				if pulled(socks["c"], TITLE):
					found = True
					break
			if not found:
				raise failed("b: C never holds B2's note; C's sharers %r%s"
				             % (ask(socks["c"], "list sharer").strip(),
				                tail(started["c"], ("group", "received", "refused", "node/peer"))))
			print("livecheck: b: with B gone, C pulled B2's note from B2")

			# c: A gone too; B2, for B's user an admin, sets the group's
			# backfill off, and C takes the act -- from B2, the only host of
			# the group still up, which is neither C's contact nor its
			# estate's (sec 642).
			started.pop("a").stop()
			expect(socks["b2"], "b2", "set group %s backfill 0" % b2_name, "ok")
			# HELD AT C, asked of C rather than read from one daemon's log: since
			# sec 1004 B2's act starts a round, and C -- still up from b -- may
			# take it before the turns below restart it with a fresh log.
			def c_holds_it():
				return ask(socks["c"], "get group %s backfill" % name).strip() == "ok 0"

			deadline = time.monotonic() + 15.0
			while not c_holds_it() and time.monotonic() < deadline:
				time.sleep(0.5)
			taken = c_holds_it()
			for rnd in range(ROUNDS):
				if taken:
					break
				for who in ("b2", "c"):
					turn(who, "%s-c%d" % (who, rnd))
				taken = c_holds_it() or TAKEN_RE.search(started["c"].log())
			if not taken:
				raise failed("c: with A and B gone, C took no act of B2's%s"
				             % tail(started["c"], ("group",)))
			print("livecheck: c: with A and B gone, C took B2's act from B2 itself")

			# d: still with A and B gone, B2 writes a line to the group and C
			# files it as B's user's -- asked of B2 itself (sec 643).
			def has_line(text):
				reply = ask(socks["c"], "list message @" + name)
				return any(item.split(",")[1] == "@%s:%s" % (name, keys["b"][:16])
				           and item.endswith("," + text)
				           for item in reply.split()[4:] if item.count(",") >= 8)

			expect(socks["b2"], "b2", "add message @%s out %s from_b2" % (b2_name, "d2" * 16),
			       "ok")
			filed = False
			for rnd in range(ROUNDS):
				for who in ("b2", "c"):
					turn(who, "%s-d%d" % (who, rnd))
				if has_line("from_b2"):
					filed = True
					break
			if not filed:
				raise failed("d: C never files B2's line; C lists %r; B2's epoch %r%s"
				             % (ask(socks["c"], "list message @" + name).strip(),
				                ask(socks["b2"], "get epoch " + b2_name).strip(),
				                tail(started["c"], ("group", "lines", "refused", "denied"))))
			print("livecheck: d: with A and B gone, C filed B2's line, as B's user's")

			# e: A back, removes C; C learns its own removal from A and stops
			# holding itself a member (sec 649) -- before, a removed member
			# was served nothing, its removal included.
			up("a", "a-e")
			expect(socks["a"], "a", "remove member family carol", "ok")
			gone = False
			for rnd in range(ROUNDS):
				for who in ("a", "c"):
					turn(who, "%s-e%d" % (who, rnd))
				if not groups(socks["c"], "c"):
					gone = True
					break
			if not gone:
				raise failed("e: C, removed, still holds %r%s"
				             % (groups(socks["c"], "c"), tail(started["c"], ("group",))))
			print("livecheck: e: A removed C, and C learned its removal from A")

			# e2: WHAT COMES AFTER IS NOT C'S, sec 884: A's next line reaches B2,
			# a member still, and C's whole store never holds its text.
			after = "after_the_removal"
			expect(socks["a"], "a", "add message @family out %s %s" % ("e2" * 16, after), "ok")
			reached = False
			for rnd in range(ROUNDS):
				for who in ("a", "b2", "c"):
					turn(who, "%s-e2%d" % (who, rnd))
				if after in ask(socks["b2"], "list message @" + b2_name):
					reached = True
					break
			if not reached:
				raise failed("e2: A's line never reached B2, so C's silence proves nothing%s"
				             % tail(started["b2"], ("group", "lines")))
			for who in ("a", "c"):
				turn(who, "%s-e2z" % who)

			def holds(store):
				for at, _, files in os.walk(store):
					for f in files:
						try:
							with open(os.path.join(at, f), "rb") as data:
								if after.encode() in data.read():
									return os.path.join(at, f)
						except OSError:
							pass
				return None

			if holds(dirs["c"]):
				raise failed("e2: C, removed, holds the later line in %s" % holds(dirs["c"]))
			if not holds(dirs["b2"]):
				raise failed("e2: B2's store does not hold the line: the search proves nothing")
			print("livecheck: e2: A's line after the removal reached B2, and nothing in C's store "
			      "holds it")

			# e3: NOR A LATER NOTE: B2 shares one with the group; A, a member, pulls
			# it, and C, removed, does not. A's pull is what makes C's silence mean
			# anything: C's rounds ran beside it.
			later = "shared-after-the-removal"
			made = ask(socks["b2"], "add note top " + later)
			if not made.startswith("ok "):
				raise failed("e3: B2's add note answered %r" % made)
			expect(socks["b2"], "b2", "add share %s @%s" % (made.split()[1], b2_name), "ok")
			reached = False
			for rnd in range(ROUNDS):
				for who in ("b2", "a", "c"):
					turn(who, "%s-e3%d" % (who, rnd))
				if pulled(socks["a"], later):
					reached = True
					break
			if not reached:
				raise failed("e3: A never pulled B2's later note, so C's silence proves nothing%s"
				             % tail(started["a"], ("group", "received", "refused")))
			turn("c", "c-e3z")
			if pulled(socks["c"], later):
				raise failed("e3: C, removed, pulled a note shared after its removal")
			print("livecheck: e3: a note shared after the removal reached A and not C")

			# a4, LAST: A REMOVAL LEARNED TAKES BACK WHAT WAS GRANTED, sec 1244: B
			# makes dora a contact; B2 learns her and grants her its position
			# on its own slot; B removes her; B2, learning the removal, takes
			# its grant back rather than keeping it for a dora added again. Last,
			# since its restarts of B and B2 upset C's later reach of B2.
			dora = "d2" * 32
			dora_at_b2 = "c_" + dora[:8]
			turn("b", "b-a4")  # stopped since b
			expect(socks["b"], "b", "add contact dora " + dora, "ok")
			got = ""
			for rnd in range(ROUNDS):
				for who in ("b", "b2"):
					turn(who, "%s-d%d" % (who, rnd))
				# BY THE USER'S NAME FOR HER, carried to the estate's hosts
				# (sec 699), or the name a contact arrives with.
				for name in ("dora", dora_at_b2):
					got = ask(socks["b2"], "grant stream location %s 1" % name)
					if got in ("ok", "ok host"):
						break
				if got in ("ok", "ok host"):
					break
			else:
				raise failed("a4: B2 never learned dora to grant her: %r" % got)
			expect(socks["b"], "b", "remove contact dora", "ok")
			# B2'S LOG KEPT BEFORE EACH RESTART: it may learn the removal from
			# B while B takes its turn, and a turn starts B2 afresh.
			said = ""
			for rnd in range(ROUNDS):
				for who in ("b", "b2"):
					if who == "b2":
						said += started["b2"].log()
					turn(who, "%s-e%d" % (who, rnd))
				said += started["b2"].log()
				if "its position grant taken back" in said:
					break
			else:
				raise failed("a4: B2 learned dora's removal and kept its grant")
			print("livecheck: a4: B2, learning a contact removed, took back what it granted")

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
	print("livecheck: a group was reached through a member's second host")
	return 0


def pulled(sock, title):
	"""Whether `title` is in some sharer's tree held at `sock`."""
	words = ask(sock, "list sharer").split()
	for row in words[3:]:
		key = row.split(",")[0]
		if title in ask(sock, "list shared %s top" % key):
			return True
	return False


def tail(d, words):
	told = [l[-200:] for l in d.log().splitlines() if any(w in l for w in words)]
	return "".join("\n  " + l for l in told[-12:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
