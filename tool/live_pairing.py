#!/usr/bin/env python3
"""Two strangers become contacts by a card: `make livecheck`, sec 619.

Three stores over loopback, each a user of one machine with an address:
A asks, B is asked, C asks and is turned away.

    a  B shows its card (`get card bob`); A adds B by it (`add contact bob
       FZC1:...`), which sends B a request in a sealed box; B lists one
       request, from A's root, with A's card's name; A lists B as asked,
       in text and binary (sec 1986)
    b2 read marks (sec 1269): off by default, B's reading tells A nothing;
       on, A's line lists `read`, a fresh read within seconds; one
       conversation's own choice, off, holds over the default
    b  B approves it (`grant request ROOT alice`); B's round pairs A's host
       and offers B's, which is A's answer; A writes a line to B and it is
       delivered, and B files it under A's root; A lists nobody as asked
    b3 unsend (sec 1284): with it on at both ends, A's line taken back is
       let go at A and at B, and the unsend is listed at neither; its edit
       goes with it at both, and none is taken after it (sec 2080)
    c  C asks too; said again, it keeps the time it was first received (sec
       1799); B rejects it (`remove request ROOT`) and lists none -- and
       still none after C's next round sends it again (sec 858)
    c2 C asks again; B grants it and removes C before C's round hears B: the
       request C says again is not shown again (sec 1799)
    d  A asks where it is seen (`fetch address`); B, its one peer, says
       127.0.0.1 (sec 621)
    e  A's `list leg` shows its leg to B measured -- a latency, requests
       answered, bytes received (sec 631)
    e2 the same in binary (sec 1183): a summary, then A's legs by the text
       listing's addresses, B's measured, then an ok
    f  A writes an app stream at three levels; B is given nothing until A
       grants it level 1, and then that level of each record (sec 632)
    g  A adds a fix, `add location`, and lists it exact; B, granted level
       1, fetches it and lists it on the 0.01 degree grid, marked coarse --
       never A's exact position (sec 676)
    g2 granted level 0, B lists A's next fix exact; level 2, on the 0.1
       degree grid; revoked, B is given no fix after (sec 766)
    g3 B, not following, takes no fix it did not ask for; following
       (`location/follow`, sec 1240), it takes A's next without asking
    h  A puts a sticker pack and sends B a line carrying a sticker's
       reference; B's node wants the pack and fetches it from A, which
       granted it to B as the line went out, and B comes to list its
       stickers (sec 682); fetched is not saved, until B keeps it with `add
       sticker REF` (sec 683)
    hb the same in binary (sec 1248): the pack's stickers listed, let go,
       kept again by its reference, an unknown root refused in words
    h2 A puts a file and sends it to B as an attachment (`add message bob
       out ID attach ROOT NAME`), the line's text fuzznet's reference; B
       holds nothing until it asks, then fetches by the whole reference
       from A, which granted it as the line went out, and exports A's bytes
       (sec 794)
    h3 the file B fetched is in B's library catalogue by the line's name,
       its kind and its conversation, B its holder (sec 1574); the file A
       sent is in A's (sec 1576)

`--skew S` runs A S seconds ahead and B S behind, by faketime (sec 767):
the asker and the asked 2S apart.

Against a daemon that drops every box, phase a lists no request; against
one whose approval does not hand over to the contact round, phase b
delivers nothing.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_rpc import binary  # noqa: E402

# EVERY WAIT GROWS WITH THE LOSS, sec 767, as journey 4's scripts' do (sec
# 756): a contact request's box and a round's asks are sent again each
# round, and at 20 per cent a wait sized for no loss ended before the
# round that would have carried them.
LOSS = int(os.environ.get("FZN_FAULT_LOSS", "0") or 0)


def within(base):
	"""A wait of `base` seconds at no loss, six more a point of loss."""
	return base + 6.0 * LOSS


# A ROUND, 60 s: a lost request box is sent again the round after.
ROUND_S = 60.0


def a_round_more(base):
	"""`within(base)`, and under any loss a round more."""
	return within(base) + (ROUND_S + 5.0 if LOSS else 0.0)


# AND A ROUND MORE for phase c's resend, sec 858, and two for c and c2's,
# sec 1799.
live_trim.DEADLINE = time.monotonic() + 960.0 + 40.0 * LOSS

KEPT_RE = re.compile(r"a contact request from ([0-9a-f]{16}), waiting")
REFUSED_AGAIN_RE = re.compile(r"a refused request from ([0-9a-f]{16}), sent again")
# DELIVERED, OR SETTLED (sec 767): an offer whose answer was lost is made
# again, and B, holding the line already, answers SETTLED -- held by every
# device of B's -- which is more than delivered, not less.
OFFERED_RE = re.compile(r"line\(s\) offered to 127\.0\.0\.1: "
                        r"(1 delivered|0 delivered, 1 settled)")
# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_END_RE = ROUND_DONE_RE
LINE = "51" * 16
LINE2 = "52" * 16
LINE3 = "53" * 16
LINE4 = "54" * 16
LINE5 = "55" * 16
LINE6 = "56" * 16
LINE7 = "57" * 16
LINE8 = "58" * 16
PREKEY_HOST = slice(4, 68)


def requests(sock, who):
	"""`who`'s waiting requests, as [(root, name)]."""
	reply = ask(sock, "list request")
	words = reply.split()
	if len(words) < 2 or words[0] != "ok":
		raise failed("%s: list request answered %r" % (who, reply))
	return [tuple(w.split(",")[:2]) for w in words[2:]]


def main(argv):
	skew = 0
	if len(argv) == 4 and argv[2] == "--skew" and argv[3].isdigit():
		skew = int(argv[3])
	elif len(argv) != 2:
		print("usage: live_pairing.py PATH_TO_FUZZNETD [--skew S]", file=sys.stderr)
		return 2
	skews = {}
	if skew:
		if not shutil.which("faketime"):
			print("livecheck: pairing SKIPPED -- --skew needs faketime on PATH")
			return 0
		skews = {"a": "+%ds" % skew, "b": "-%ds" % skew}
		print("livecheck: setup: A runs %d s ahead and B %d s behind" % (skew, skew))

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(8000, 4, 500, 4)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who], fake=skews.get(who),
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def down(who):
			started.pop(who).stop()

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], skews.get(who))
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    skews.get(who))[PREKEY_HOST]
			for who in port:
				up(who, who + "1")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")

			# NOBODY TO ASK YET, said so (sec 653): A has no contact or sibling.
			got = ask(socks["a"], "fetch address").strip()
			if not got.startswith("ok 0 no "):
				raise failed("setup: A's fetch address with nobody to ask answered %r" % got)

			# a: A asks B by B's card.
			card = ask(socks["b"], "get card bob")
			if not card.startswith("ok FZC1:"):
				raise failed("a: get card answered %r" % card)
			card = card.split(" ", 1)[1].strip()
			got = ask(socks["a"], "add contact bob " + card)
			if got.strip() != "ok " + keys["b"]:
				raise failed("a: add contact by card answered %r" % got)
			started["b"].wait_for(KEPT_RE, "B keeping A's request", a_round_more(30.0))
			held = requests(socks["b"], "b")
			if held != [(keys["a"], "-")]:
				raise failed("a: B's requests are %r, not A's alone" % (held,))
			# AND IN BINARY, sec 1169: the one row, A's root, no name given,
			# then an ok.
			got = binary(socks["b"], bytes([0x0B, 0x85]))
			if len(got) != 2 or got[0][:2] != bytes([0x0B, 0x86]) or got[0][2:34].hex() != keys["a"] \
			   or got[0][42] != 0 or got[1][:2] != bytes([0x13, 0]):
				raise failed("a: B's requests in binary were %r" % got)
			# AND A SAYS IT WAITS ON B, sec 1986: `list asked` names B's root
			# and the request's expiry, ahead of now; the same in binary.
			got = ask(socks["a"], "list asked").split()
			if len(got) != 3 or got[:2] != ["ok", "1"] or got[2].split(",")[0] != keys["b"] \
			   or not got[2].split(",")[1].isdigit() or int(got[2].split(",")[1]) <= time.time() - skew:
				raise failed("a: A's list asked answered %r" % (got,))
			expires = int(got[2].split(",")[1])
			got = binary(socks["a"], bytes([0x0B, 0xAA]))
			if len(got) != 2 or got[0][:2] != bytes([0x0B, 0xAB]) or got[0][2:34].hex() != keys["b"] \
			   or int.from_bytes(got[0][34:42], "big") != expires or got[1][:2] != bytes([0x13, 0]):
				raise failed("a: A's users asked in binary were %r" % got)
			print("livecheck: a: A asked B by B's card, and B holds A's request, in text and"
			      " binary alike; A lists B as asked, in both")

			# b: B approves; the round pairs them; a line goes.
			# A ROOT THAT ASKED NOTHING is an error, a word the reply
			# vocabulary has (sec 646): it said `absent`, which none read.
			nobody = "00" * 31 + "07"
			expect(socks["b"], "b", "remove request " + nobody,
			       "error no request from that root")
			expect(socks["b"], "b", "grant request %s nobody" % nobody,
			       "error no request from that root")
			expect(socks["b"], "b", "grant request %s alice" % keys["a"], "ok")
			if requests(socks["b"], "b"):
				raise failed("b: B's request was still listed once approved")
			for who in ("b", "a"):
				down(who)
				d = up(who, who + "2")
				d.wait_for(ROUND_END_RE, "%s's round" % who.upper())
			expect(socks["a"], "a", "add message bob out %s hello%%20bob" % LINE, "ok")
			try:
				started["a"].wait_for(OFFERED_RE, "A's delivery to B", within(30.0))
			except failed:
				# A ROUND MORE at each, the pairing taking one to settle; and
				# under loss, more (sec 767).
				for extra in range(1 + LOSS // 5):
					for who in ("b", "a"):
						down(who)
						d = up(who, "%s3-%d" % (who, extra))
						d.wait_for(ROUND_END_RE, "%s's round" % who.upper(), within(30.0))
					try:
						started["a"].wait_for(OFFERED_RE, "A's delivery to B", within(30.0))
						break
					except failed:
						if extra == LOSS // 5:
							raise
			reply = ask(socks["b"], "list message " + keys["a"])
			if LINE not in reply or "hello%20bob" not in reply:
				raise failed("b: B holds %r under A's root" % reply)
			# ANSWERED, sec 1986: B's offer was A's answer, so A waits on nobody.
			got = ask(socks["a"], "list asked").split()
			if got != ["ok", "0"]:
				raise failed("b: A's list asked once B answered is %r" % (got,))
			print("livecheck: b: approved, the two paired by the round, and A's line "
			      "delivered to B under A's root; A no longer lists B as asked")

			# b2: READ MARKS, sec 1269: off by default -- B reads A's line and A
			# is told nothing; turned on, A's line reads `read`; and a
			# conversation's own choice, off, holds whatever the default says.
			def state_at_a(line):
				for row in ask(socks["a"], "list message bob").split()[4:]:
					f = row.split(",")
					if len(f) > 4 and f[2] == line:
						return f[4]
				return None
			def waited(test, what, limit):
				until = time.monotonic() + limit
				while not test():
					if time.monotonic() > until:
						raise failed("b2: %s; A lists %r" % (what, ask(socks["a"], "list message bob")))
					time.sleep(1.0)
			expect(socks["b"], "b", "set message alice read " + LINE, "ok")
			# A ROUND OF B'S AND MORE, BY THE CLOCK: `wait_for` finds the first
			# round's end in the whole log, so it waited for nothing.
			time.sleep(70.0)
			if state_at_a(LINE) == "read":
				raise failed("b2: B read A's line with read marks off, and A was told")
			expect(socks["b"], "b", "set setting host message/read-marks on", "ok")
			waited(lambda: state_at_a(LINE) == "read", "A's line never read `read` once B told", within(130.0))
			# A NEW LINE READ IS TOLD SOON, not at the next timed round.
			expect(socks["a"], "a", "add message bob out %s second" % LINE4, "ok")
			waited(lambda: LINE4 in ask(socks["b"], "list message " + keys["a"]),
			       "A's second line never reached B", within(130.0))
			expect(socks["b"], "b", "set message alice read " + LINE4, "ok")
			began = time.monotonic()
			waited(lambda: state_at_a(LINE4) == "read", "A's second line never read `read`", within(70.0))
			soon = time.monotonic() - began
			if soon > 20.0:
				raise failed("b2: a read was told %.0f s after, at a timed round, not soon" % soon)
			# AND ONE CONVERSATION'S OWN CHOICE, off, over the default's on.
			expect(socks["b"], "b", "set setting host message/read/%s off" % keys["a"][:48], "ok")
			expect(socks["a"], "a", "add message bob out %s third" % LINE5, "ok")
			waited(lambda: LINE5 in ask(socks["b"], "list message " + keys["a"]),
			       "A's third line never reached B", within(130.0))
			expect(socks["b"], "b", "set message alice read " + LINE5, "ok")
			# A ROUND OF B'S AND MORE, BY THE CLOCK: `wait_for` finds the first
			# round's end in the whole log, so it waited for nothing.
			time.sleep(70.0)
			if state_at_a(LINE5) == "read":
				raise failed("b2: a conversation turned off was still told read")
			print("livecheck: b2: read marks off by default, told once on (%.0f s after a read), "
			      "and held off for one conversation over the default" % soon)

			# b3: A LINE TAKEN BACK, sec 1284: with unsend on at both ends, A's
			# line let go at A, and at B once the unsend reaches it -- the
			# unsend itself listed at neither.
			def state_of(sock, who, line):
				for row in ask(sock, "list message " + who).split()[4:]:
					f = row.split(",")
					if len(f) > 4 and f[2] == line:
						return f[4]
				return None
			def no_unsend(sock, who):
				return "fzn:unsend/" not in ask(sock, "list message " + who)
			expect(socks["a"], "a", "set setting host message/unsend on", "ok")
			expect(socks["b"], "b", "set setting host message/unsend on", "ok")
			expect(socks["a"], "a", "add message bob out %s oops" % LINE6, "ok")
			waited(lambda: LINE6 in ask(socks["b"], "list message " + keys["a"]),
			       "A's line to take back never reached B", within(130.0))
			# AND ITS EDIT, sec 2080: changed before it is taken back, the
			# new words go with it, at A and at B.
			expect(socks["a"], "a", "add message bob out %s fzn:edit/%s%%20oops_changed" % (LINE7, LINE6), "ok")
			waited(lambda: "oops_changed" in ask(socks["b"], "list message " + keys["a"]),
			       "A's edit of the line to take back never reached B", within(130.0))
			expect(socks["a"], "a", "remove message bob " + LINE6, "ok")
			if state_of(socks["a"], "bob", LINE6) != "unsent":
				raise failed("b3: A's line taken back lists as %r at A" % state_of(socks["a"], "bob", LINE6))
			waited(lambda: state_of(socks["b"], keys["a"], LINE6) == "unsent",
			       "B never let A's line go", within(130.0))
			if not no_unsend(socks["a"], "bob") or not no_unsend(socks["b"], keys["a"]):
				raise failed("b3: an unsend was listed as a line")
			for who, conversation in (("a", "bob"), ("b", keys["a"])):
				held = ask(socks[who], "list message " + conversation)
				if "oops_changed" in held or LINE7 in held:
					raise failed("b3: %s kept the edit of A's line taken back: %r" % (who.upper(), held[:400]))
			late = ask(socks["a"], "add message bob out %s fzn:edit/%s%%20too_late" % (LINE8, LINE6))
			if late.startswith("ok"):
				raise failed("b3: A changed its line after taking it back: %r" % late)
			print("livecheck: b3: a line taken back, let go at both ends with its edit, the unsend listed at "
			      "neither, and no edit after it")

			# c: C asks; B turns it away.
			got = ask(socks["c"], "add contact bob " + card)
			if not got.startswith("ok "):
				raise failed("c: C's add contact answered %r" % got)
			deadline = time.monotonic() + a_round_more(20.0)
			while time.monotonic() < deadline:
				held = requests(socks["b"], "b")
				if held:
					break
				time.sleep(0.2)
			if held != [(keys["c"], "-")]:
				raise failed("c: B's requests are %r, not C's alone" % (held,))
			# SAID AGAIN BY C'S NEXT ROUND, its first time kept (sec 1799): a
			# list ordered by it moved under a person choosing a row.
			first = [w.split(",")[2] for w in ask(socks["b"], "list request").split()[2:]]
			c_hex = keys["c"][:16]
			# EITHER WORDING: the first says it waits, each after that that it is held already.
			kept_c = "a contact request from %s, " % c_hex
			times = started["b"].log().count(kept_c)
			deadline = time.monotonic() + a_round_more(ROUND_S + 20.0)
			while time.monotonic() < deadline and started["b"].log().count(kept_c) == times:
				time.sleep(0.5)
			if started["b"].log().count(kept_c) == times:
				raise failed("c: C's request was not said again within a round")
			again = [w.split(",")[2] for w in ask(socks["b"], "list request").split()[2:]]
			if again != first:
				raise failed("c: C's request said again moved its received time: %r, then %r" % (first, again))
			print("livecheck: c: C's request said again keeps the time it was first received")
			expect(socks["b"], "b", "remove request " + keys["c"], "ok")
			if requests(socks["b"], "b"):
				raise failed("c: a rejected request was still listed")
			# SENT AGAIN BY C'S NEXT ROUND, and not shown again: fuzzypickles saw
			# a refusal last 67 s (sec 858).
			started["b"].wait_for(REFUSED_AGAIN_RE, "C's refused request sent again",
			                      a_round_more(ROUND_S + 20.0))
			if requests(socks["b"], "b"):
				raise failed("c: a refused request sent again was listed again")
			print("livecheck: c: C asked too, B turned it away, and C's request sent again "
			      "was not shown again")
			# c2: C ASKS AGAIN, a new ask; B grants it and removes C before C's
			# round hears B, and C's request said again is not shown (sec
			# 1799): it came back, unasked, after a removal.
			expect(socks["c"], "c", "remove contact bob", "ok")
			got = ask(socks["c"], "add contact bob " + card)
			if not got.startswith("ok "):
				raise failed("c2: C's second add contact answered %r" % got)
			deadline = time.monotonic() + a_round_more(20.0)
			while time.monotonic() < deadline and not requests(socks["b"], "b"):
				time.sleep(0.2)
			if requests(socks["b"], "b") != [(keys["c"], "-")]:
				raise failed("c2: C's new ask was not shown")
			expect(socks["b"], "b", "grant request %s carol" % keys["c"], "ok")
			expect(socks["b"], "b", "remove contact carol", "ok")
			refused = len(started["b"].log().split("a refused request from " + c_hex))
			deadline = time.monotonic() + a_round_more(ROUND_S + 20.0)
			while time.monotonic() < deadline \
			      and len(started["b"].log().split("a refused request from " + c_hex)) == refused:
				time.sleep(0.5)
			if requests(socks["b"], "b"):
				raise failed("c2: a request granted, its contact removed, came back: %r"
				             % (requests(socks["b"], "b"),))
			print("livecheck: c2: a request granted and its contact removed is not shown again "
			      "when said again")

			# d: where A is seen, asked of the contact it now has (sec 621).
			# HOW MANY IT WILL ASK, sec 653: B at least.
			got = ask(socks["a"], "fetch address").split()
			if len(got) != 2 or got[0] != "ok" or not got[1].isdigit() or got[1] == "0":
				raise failed("d: A's fetch address answered %r, not a count of hosts" % got)
			# ASKED AGAIN when nothing came within 10 s, three asks at most
			# (sec 767): one ask and its resends are lost together at 20 per
			# cent now and then, and a user asks again.
			deadline = time.monotonic() + within(20.0)
			again = time.monotonic() + 10.0
			asks = 1
			seen = []
			while time.monotonic() < deadline:
				seen = ask(socks["a"], "get address").split()
				if len(seen) >= 3 and seen[1] != "0":
					break
				if time.monotonic() > again and asks < 3:
					ask(socks["a"], "fetch address")
					asks += 1
					again = time.monotonic() + 10.0
				time.sleep(0.2)
			if len(seen) != 4 or seen[:3] != ["ok", "1", "1"] \
			   or not seen[3].startswith(keys["b"][:16] + ",127.0.0.1,"):
				raise failed("d: A's get address answered %r" % (seen,))
			print("livecheck: d: B told A it sees A at 127.0.0.1")

			# e: the leg to B measured at A, sec 631.
			links = ask(socks["a"], "list leg").split()
			to_b = [l.split(",") for l in links[3:] if l.startswith("127.0.0.1:%s," % port["b"])]
			if len(links) < 3 or links[0] != "ok" or len(to_b) != 1 or to_b[0][1] == "-" \
			   or int(to_b[0][3]) == 0 or int(to_b[0][6]) == 0 or int(to_b[0][8]) == 0:
				raise failed("e: A's list leg answered %r, without B measured" % (links,))
			# PAGED, sec 777: the same links from FROM 0, and from 1 one fewer --
			# by address, since their counters move between asks.
			page = ask(socks["a"], "list leg 0").split()
			later = ask(socks["a"], "list leg 1").split()
			def hosts(rows):
				return [r.split(",")[0] for r in rows]
			if page[:1] != ["ok"] or page[3] != "0" or hosts(page[4:]) != hosts(links[3:]) \
			   or later[3] != "1" or hosts(later[4:]) != hosts(links[4:]):
				raise failed("e: A's list leg 0 and 1 answered %r and %r, not %r paged"
				             % (page, later, links))
			if not ask(socks["a"], "list leg x").startswith("malformed "):
				raise failed("e: list leg x was not malformed")
			# AND WHAT A CONNECTION PAGE SHOWS, sec 1210: asked and answered
			# lately, B reached at it, a cost, no budget; then a budget of one
			# byte, said spent.
			f = to_b[0]
			# AND SEC 1910'S WAY after them, `-` for a leg that is its own address.
			if len(f) != 19 or f[18] != "-" or f[9] == "-" or f[10] == "-" or f[13] != "1" or f[14] == "-" \
			   or int(f[14]) < int(f[1]) or f[15] != "0" or f[17] != "86400000":
				raise failed("e: A's leg to B lacked sec 1210's figures: %r" % (f,))
			expect(socks["a"], "a", "set setting host net/budget 1", "ok")
			f = [l.split(",") for l in ask(socks["a"], "list leg").split()[3:]
			     if l.startswith("127.0.0.1:%s," % port["b"])][0]
			if f[15] != "1" or int(f[16]) < 1:
				raise failed("e: a budget of one byte was not said spent: %r" % (f,))
			expect(socks["a"], "a", "remove setting host net/budget", "ok")
			print("livecheck: e: A measured its leg to B: %s ms, %s of %s asked answered, "
			      "in use, costing %s ms, a budget said spent" % (to_b[0][1], to_b[0][6], to_b[0][5], to_b[0][14]))

			# e2: THE LEGS IN BINARY, sec 1183: the summary first, then a row
			# a leg -- the text listing's addresses, since counters move
			# between asks -- B's measured and in use, with no budget over a
			# day's window (sec 1210), and an ok to end it.
			got = binary(socks["a"], bytes([0x0C, 0x80]))
			rows = [m for m in got[1:-1] if m[:2] == bytes([0x0C, 0x82])]
			addrs = [m[3:3 + m[2]].decode() for m in rows]
			mine = [m for m in rows if m[3:3 + m[2]].decode() == "127.0.0.1:%s" % port["b"]]
			if not got or got[0][:2] != bytes([0x0C, 0x81]) or got[-1][:2] != bytes([0x13, 0]) \
			   or sorted(addrs) != sorted(hosts(links[3:])) or len(mine) != 1 \
			   or mine[0][3 + mine[0][2]] != 1:
				raise failed("e2: A's legs in binary were %r; in text %r" % (got, links))
			at = 3 + mine[0][2] + 1 + 64
			# AND SEC 1910'S WAY, its length 0 for a leg that is its own address.
			if len(mine[0]) != at + 58 or mine[0][at + 57] != 0 or mine[0][at + 24] != 1 \
			   or int.from_bytes(mine[0][at + 33:at + 41], "big") != 0 \
			   or int.from_bytes(mine[0][at + 49:at + 57], "big") != 86400000:
				raise failed("e2: A's leg to B in binary lacked sec 1210's figures: %r" % (mine[0],))
			print("livecheck: e2: A's %d leg(s) in binary as in text, B's measured and in use" % len(rows))

			# f: an app stream, sec 632. A writes two records at three levels;
			# B, not granted, is given nothing; granted level 1, B holds A's
			# records at that level alone.
			for rec in ("aa01 bb01 cc01", "aa02 bb02 cc02"):
				got = ask(socks["a"], "add stream location " + rec)
				if not got.startswith("ok "):
					raise failed("f: add stream answered %r" % got)

			def held_at_b():
				reply = ask(socks["b"], "list stream location").split()
				if not reply or reply[0] != "ok":
					raise failed("f: B's list stream answered %r" % reply)
				return [r for r in reply[1:] if r.startswith(keys["a"][:16] + ",")]

			def fetch_once():
				before = started["b"].log().count("stream fetch:")
				expect(socks["b"], "b", "fetch stream location alice", "ok")
				deadline = time.monotonic() + within(20.0)
				while time.monotonic() < deadline \
				      and started["b"].log().count("stream fetch:") == before:
					time.sleep(0.2)

			# FETCHED AGAIN UNTIL `held` IS TRUE, sec 767: at 20 per cent a
			# fetch's answer and its resends are lost together now and then
			# ("1 host(s) asked, 0 record(s) taken"), and a user fetches
			# again. With nothing to wait for -- a grant not yet given, one
			# revoked -- it fetches as often as it would have tried, so an
			# absence is shown by as many answers as a presence.
			def fetched(held=None):
				tries = 1 + LOSS // 5
				for i in range(tries if held is None else 3 * tries):
					fetch_once()
					if held is not None and held():
						return

			fetched()
			if held_at_b():
				raise failed("f: B, not granted, holds %r" % held_at_b())
			# WHAT B MAY READ, as A answers it (sec 645): nothing, then level 1.
			expect(socks["a"], "a", "get stream location bob", "ok none")
			expect(socks["a"], "a", "grant stream location bob 1", "ok")
			got = ask(socks["a"], "list stream location granted")
			if got != "ok 1 0 bob,1":
				raise failed("list stream location granted answered %r" % got)
			expect(socks["a"], "a", "get stream location bob", "ok 1")
			time.sleep(2.5)
			fetched(lambda: len(held_at_b()) == 2)
			got = held_at_b()
			if [r.split(",", 1)[1].split(",", 2)[0] + "," + r.rsplit(",", 1)[1] for r in got] \
			   != ["1,bb01", "2,bb02"]:
				raise failed("f: B holds %r of A's stream, not level 1 of both records" % got)
			print("livecheck: f: B was given nothing of A's stream until granted, then level 1")

			# g: a fix, sec 676, the third record of A's `location` stream: A
			# lists it as given, B at the level it was granted. The two app
			# records before it are no fixes, and neither side lists them.
			# LOCATION ON, sec 774: a supplied fix is kept only so, as the
			# sampler's; gpsd aimed at a port where nothing listens.
			for key, value in (("location/gpsd", "127.0.0.1 1"), ("location/enabled", "on")):
				expect(socks["a"], "a", "set setting host %s %s" % (key, value), "ok")
			got = ask(socks["a"], "add location 59.3293230 18.0685810 alt 31 bearing 90 "
			                      "acc 5 9 vacc 20 at 1792600000")
			if got != "ok 3":
				raise failed("g: add location answered %r" % got)
			reply = ask(socks["a"], "list location").split()
			rows = [r.split(",") for r in reply[1:]]
			if reply[:1] != ["ok"] or len(rows) != 1 or rows[0][1] != "3" \
			   or rows[0][3:] != ["59.3293230", "18.0685810", "1792600000", "31", "90", "5", "9",
			                      "20", "0", "-"]:
				raise failed("g: A lists %r, not its fix exact" % reply)
			time.sleep(2.5)
			fetched(lambda: any(r.startswith(keys["a"][:16] + ",")
			                    for r in ask(socks["b"], "list location").split()[1:]))
			reply = ask(socks["b"], "list location").split()
			rows = [r.split(",") for r in reply[1:] if r.startswith(keys["a"][:16] + ",")]
			if len(rows) != 1 or rows[0][3:6] != ["59.3300000", "18.0700000", "1792600000"] \
			   or rows[0][11] != "1":
				raise failed("g: B lists %r of A's fixes, not one on the coarse grid" % reply)
			print("livecheck: g: A's fix listed exact at A, and on the 0.01 degree grid at B")

			# g2: EACH LEVEL, AND THE GRANT REVOKED (sec 766, sec 689's journey
			# 5). A record held is not fetched again, so each level is shown
			# with a fix of its own: level 0, exact; level 2, the 0.1 degree
			# grid; revoked, the next fix never reaches B.
			def b_fix(seq):
				reply = ask(socks["b"], "list location").split()
				return [r.split(",") for r in reply[1:]
				        if r.startswith(keys["a"][:16] + ",") and r.split(",")[1] == seq]

			def add_fix(seq, held=True):
				got = ask(socks["a"], "add location 59.3293230 18.0685810 acc 5 5 at 1792600%03d"
				                      % seq)
				if got != "ok %d" % seq:
					raise failed("g2: add location answered %r, not record %d" % (got, seq))
				time.sleep(2.5)
				fetched((lambda: b_fix(str(seq))) if held else None)
				return b_fix(str(seq))

			expect(socks["a"], "a", "grant stream location bob 0", "ok")
			rows = add_fix(4)
			if len(rows) != 1 or rows[0][3:5] != ["59.3293230", "18.0685810"] or rows[0][11] != "0":
				raise failed("g2: granted level 0, B lists %r of record 4, not it exact" % rows)
			expect(socks["a"], "a", "grant stream location bob 2", "ok")
			rows = add_fix(5)
			if len(rows) != 1 or rows[0][3:5] != ["59.3000000", "18.1000000"] or rows[0][11] != "1":
				raise failed("g2: granted level 2, B lists %r of record 5, not it on the 0.1 "
				             "degree grid" % rows)
			expect(socks["a"], "a", "revoke stream location bob", "ok")
			expect(socks["a"], "a", "get stream location bob", "ok none")
			rows = add_fix(6, held=False)
			if rows:
				raise failed("g2: revoked, B still holds A's record 6: %r" % rows)
			print("livecheck: g2: B listed A's fixes exact at level 0, on the 0.1 degree grid at "
			      "level 2, and was given none once revoked")

			# g3: POSITIONS FOLLOWED, sec 1240: granted again, and B following
			# with `location/follow`, A's next fix reaches B with B never
			# asking -- where before it waited for a `fetch stream`.
			expect(socks["a"], "a", "grant stream location bob 0", "ok")
			got = ask(socks["a"], "add location 59.3293230 18.0685810 acc 5 5 at 1792600007")
			if got != "ok 7":
				raise failed("g3: add location answered %r, not record 7" % got)
			# NOT FOLLOWING, the default: past the follow's 30 s, nothing taken
			# that B did not ask for.
			time.sleep(35.0)
			if b_fix("7"):
				raise failed("g3: not following, B took A's record 7 unasked")
			expect(socks["b"], "b", "set setting host location/follow on", "ok")
			deadline = time.monotonic() + within(80.0)
			while time.monotonic() < deadline and not b_fix("7"):
				time.sleep(1.0)
			if not b_fix("7"):
				raise failed("g3: following, B never came to hold A's record 7")
			print("livecheck: g3: not following, B took nothing unasked; following, it took A's next "
			      "fix without asking for it")

			# h: a sticker, sec 682. A's pack, its reference sent as a line's
			# text (escaped, as every text is), and B fetching the pack it
			# names from A, who granted it as the line went out.
			packdir = os.path.join(run.scratch, "pack")
			os.makedirs(os.path.join(packdir, "art"))
			art = os.urandom(3000)
			with open(os.path.join(packdir, "art", "wave.png"), "wb") as f:
				f.write(art)
			spec = os.path.join(packdir, "cats.spec")
			with open(spec, "w") as f:
				f.write("name cats\nsticker 1 static\ndescription a cat waving\n"
				        "keyword see you\nkeyword see you later\n"
				        "inline png 128 128 art/wave.png\n")
			got = ask(socks["a"], "put sticker " + spec).split()
			if len(got) != 2 or got[0] != "ok":
				raise failed("h: put sticker answered %r" % got)
			# THE SEARCH WHILE TYPING, sec 1272: the kept pack's sticker for a
			# phrase half typed, and nothing for a line with none of it.
			found = ask(socks["a"], "list sticker match ok see y").split()
			if len(found) != 4 or found[1] != "1" or not found[3].startswith(got[1][:64] + ",1,"):
				raise failed("h: the kept sticker was not found for its phrase half typed: %r" % found)
			if ask(socks["a"], "list sticker match the weather").split()[:2] != ["ok", "0"]:
				raise failed("h: a line with none of a sticker's words found it")
			# ANSWERING A LINE, sec 1321: the line answered finds the sticker
			# before a word is typed, and a typed word that fits it scores
			# above the answered line alone.
			answered = ask(socks["a"], "list sticker answer ok%20see%20you ").split()
			if len(answered) != 4 or answered[1] != "1" or not answered[3].startswith(got[1][:64] + ",1,"):
				raise failed("h: the sticker was not found for the line answered: %r" % answered)
			both = ask(socks["a"], "list sticker answer ok%20see%20you see you").split()
			if len(both) != 4 or int(both[3].split(",")[2]) <= int(answered[3].split(",")[2]):
				raise failed("h: typed words did not lead the line answered: %r, %r" % (both, answered))
			print("livecheck: h0: the kept pack's sticker found for its phrase half typed, %s"
			      % found[3].split(",")[2])
			# THE ORIGINAL TEST SET, sec 1277: built (a version 4 pack, its
			# phrases past version 3's room), kept, and found by its phrases.
			test_set = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
			                        "sticker", "fixture", "test-set", "test-set.spec")
			put = ask(socks["a"], "put sticker " + test_set).split()
			if len(put) != 2 or put[0] != "ok":
				raise failed("h0: the test set did not build: %r" % put)
			for typed, meant in (("ok be there in five", "running"), ("thanks so much", "thanks"),
			                     ("good nig", "asleep"), ("congrats!!", "confetti")):
				rows = ask(socks["a"], "list sticker match " + typed).split()[3:]
				if not rows or not rows[0].startswith(put[1][:64] + ",") or meant not in rows[0]:
					raise failed("h0: %r did not find the test set's sticker for it first: %r" % (typed, rows[:2]))
			print("livecheck: h0: the original test set built, kept, and found first by four lines typed")
			ref = ask(socks["a"], "get sticker %s 1" % got[1])
			if not ref.startswith("ok fzn:sticker/"):
				raise failed("h: get sticker answered %r" % ref)
			ref = ref[3:]
			fields = ref.split("/")
			whole = fields[1] + fields[2] + "%016x" % int(fields[3])
			if not ask(socks["b"], "list sticker " + whole).startswith("error"):
				raise failed("h: B held A's pack before any line named it")
			expect(socks["a"], "a", "add message bob out %s %s"
			       % (LINE2, ref.replace("%", "%25").replace(" ", "%20")), "ok")
			until = time.monotonic() + 150.0
			while not ask(socks["b"], "list sticker " + whole).startswith("ok 1 0 "):
				if time.monotonic() > until:
					raise failed("h: B never fetched the pack its line names: %r, B's "
					             "messages %r" % (ask(socks["b"], "list sticker " + whole),
					                              ask(socks["b"], "list message "
					                                  + keys["a"])[:300]))
				time.sleep(2.0)
			out = os.path.join(run.scratch, "wave.out")
			if ask(socks["b"], "get sticker %s 1 inline %s" % (whole, out)) != "ok 4 128 128":
				raise failed("h: B could not draw the sticker it fetched")
			with open(out, "rb") as f:
				if f.read() != art:
					raise failed("h: the sticker B drew is not A's art")
			# RECEIVING IS NOT SAVING; keeping is B's act, sec 683.
			if ask(socks["b"], "list sticker") != "ok 0 0":
				raise failed("h: a pack fetched for a line was saved unasked")
			if not ask(socks["b"], "add sticker " + "00" * 64 + "%016x" % 100) \
			       .startswith("error that pack is not here"):
				raise failed("h: a pack not here was kept")
			got = ask(socks["b"], "add sticker " + whole).split()
			if len(got) < 2 or got[0] != "ok" or got[1] != fields[1]:
				raise failed("h: add sticker answered %r" % got)
			listed = ask(socks["b"], "list sticker").split()
			if listed[:3] != ["ok", "1", "0"] or not listed[3].startswith(fields[1] + ",") \
			   or ",cats,1," not in listed[3]:
				raise failed("h: B's collection is %r after keeping the pack" % listed)
			print("livecheck: h: a line carrying a sticker made B fetch A's pack, granted as "
			      "it went out, and draw it; fetched was not saved until B kept it")

			# hb: THE SAME IN BINARY, sec 1248: the pack's stickers a row each,
			# then ok; let go and kept again by its whole reference, kept
			# answered with its root; a root nobody keeps refused in words.
			root = bytes.fromhex(fields[1])
			got = binary(socks["b"], bytes([0x16, 0x82]) + root)
			if len(got) != 2 or got[0][:2] != bytes([0x16, 0x83]) or int.from_bytes(got[0][2:10], "big") != 1 \
			   or got[0][38:38 + got[0][37]] != b"a cat waving" or got[1][:2] != bytes([0x13, 0]):
				raise failed("hb: the pack's stickers in binary answered %r" % got)
			got = binary(socks["b"], bytes([0x16, 0x86]) + root)
			if got != [bytes([0x13, 0, 0])] or ask(socks["b"], "list sticker") != "ok 0 0":
				raise failed("hb: letting the pack go in binary answered %r, and B lists %r"
				             % (got, ask(socks["b"], "list sticker")))
			got = binary(socks["b"], bytes([0x16, 0x84]) + bytes.fromhex(whole))
			if len(got) != 2 or got[0][:2] != bytes([0x16, 0x85]) or got[0][2:34] != root \
			   or got[1][:2] != bytes([0x13, 0]) or not ask(socks["b"], "list sticker").startswith("ok 1 0 "):
				raise failed("hb: keeping the pack in binary answered %r" % got)
			got = binary(socks["b"], bytes([0x16, 0x86]) + bytes(32))
			if len(got) != 1 or got[0][:2] != bytes([0x13, 3]):
				raise failed("hb: letting go a pack nobody keeps answered %r" % got)
			print("livecheck: hb: in binary, the pack's stickers listed, let go, kept again by "
			      "its reference, and a pack nobody keeps refused in words")

			# A MESSAGE OF TWO LINES, sec 1775, as it was written.
			expect(socks["a"], "a", "add message bob out %s Storgatan%%205%%0a111%%2022" % ("2a" * 16), "ok")
			until = time.monotonic() + 120.0
			while "Storgatan%205%0a111%2022" not in ask(socks["b"], "list message " + keys["a"]):
				if time.monotonic() > until:
					raise failed("h2: a message of two lines reads %r"
					             % ask(socks["b"], "list message " + keys["a"])[:300])
				time.sleep(1.0)

			# h2: a file sent as an attachment, sec 794. Its reference is
			# fuzznet's, written from the file A holds; B is not made to fetch
			# it, and fetches it by the reference once it asks.
			payload = os.path.join(run.scratch, "holiday")
			sent = os.urandom(5000)
			with open(payload, "wb") as f:
				f.write(sent)
			put = ask(socks["a"], "put file " + payload).split()
			if len(put) < 2 or put[0] != "ok":
				raise failed("h2: put file answered %r" % put)
			root = put[1][:64]
			expect(socks["a"], "a", "add message bob out %s attach %s holiday%%20photo.jpg"
			       % (LINE3, root), "ok")
			until = time.monotonic() + 120.0
			attached = None
			while attached is None:
				listing = ask(socks["b"], "list message " + keys["a"])
				at = listing.find("fzn:file/" + root + "/")
				if at >= 0:
					attached = listing[at:].split(",")[0].split(" ")[0]
					break
				if time.monotonic() > until:
					raise failed("h2: B never filed the attachment's line: %r" % listing[:300])
				time.sleep(2.0)
			text = attached.replace("%20", " ")
			head, name = text.split(" ", 1)
			fields = head.split("/")
			if name != "holiday photo.jpg" or len(fields) != 4 or int(fields[3]) != len(sent):
				raise failed("h2: the line's reference reads %r" % text)
			if root in ask(socks["b"], "list file"):
				raise failed("h2: B fetched an attachment nobody asked for")
			expect(socks["b"], "b", "fetch file %s%s%016x" % (fields[1], fields[2],
			                                                 int(fields[3])), "ok")
			until = time.monotonic() + 120.0
			while ask(socks["b"], "get file %s check" % root).strip() != "ok intact":
				if time.monotonic() > until:
					raise failed("h2: B never fetched the attachment: %r"
					             % ask(socks["b"], "get file " + root))
				time.sleep(2.0)
			out = os.path.join(run.scratch, "holiday.out")
			expect(socks["b"], "b", "get file %s%s%016x %s" % (fields[1], fields[2],
			                                                  int(fields[3]), out), "ok")
			with open(out, "rb") as f:
				if f.read() != sent:
					raise failed("h2: the file B exported is not the file A attached")
			# AS A PICTURE IS READ, sec 1767: that it is whole, and then a slice
			# of it, by its root alone.
			here = ask(socks["b"], "get file " + root).split()
			if here[:1] != ["ok"] or "whole" not in here or str(len(sent)) not in here:
				raise failed("h2: the file B has whole is said as %r" % here)
			piece = os.path.join(run.scratch, "holiday.piece")
			expect(socks["b"], "b", "get file %s 1000 3000 %s" % (root, piece), "ok whole")
			with open(piece, "rb") as f:
				if f.read() != sent[1000:4000]:
					raise failed("h2: a slice of the attachment is not that of the file")
			print("livecheck: h2: A attached a file, its reference written by fuzznet; B "
			      "fetched it by that reference only when asked, and holds A's bytes")
			# h3: RECEIVED, IN THE LIBRARY, sec 1574: the file B fetched is in
			# its catalogue by the name A's line gave it, with the kind that
			# name says and A's conversation as where it came from -- and B,
			# holding it, is its holder.
			until = time.monotonic() + 30.0
			want = {("name", "holiday%20photo.jpg"), ("kind", "image/jpeg"), ("from", keys["a"])}
			while True:
				rows = ask(socks["b"], "list catalog " + root).split()
				said = set((r.split(",")[1], r.split(",")[2]) for r in rows
				           if r.count(",") == 3 and keys["b"].startswith(r.split(",")[3]))
				if want <= said:
					break
				if time.monotonic() > until:
					raise failed("h3: B's catalogue of the received file reads %r" % rows)
				time.sleep(1.0)
			holders = ask(socks["b"], "get catalog " + root).split()
			# AN ISSUER BY THE FIRST EIGHT BYTES of its key, as fuzznetd names one.
			if len(holders) != 3 or holders[:2] != ["ok", "1"] or not keys["b"].startswith(holders[2]):
				raise failed("h3: the received file's holders read %r" % holders)
			# AND SENT, sec 1576: A, which sent it, has it in its library by the
			# same name, B's conversation where it went, A its holder.
			rows = ask(socks["a"], "list catalog " + root).split()
			said = set((r.split(",")[1], r.split(",")[2]) for r in rows
			           if r.count(",") == 3 and keys["a"].startswith(r.split(",")[3]))
			if not {("name", "holiday%20photo.jpg"), ("kind", "image/jpeg"), ("from", keys["b"])} <= said:
				raise failed("h3: A's catalogue of the file it sent reads %r" % rows)
			print("livecheck: h3: the received file in B's library by its line's name, its "
			      "kind and its conversation, B its holder; the sent one in A's")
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
	print("livecheck: two strangers became contacts by a card, and a third was turned away")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
