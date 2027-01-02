#!/usr/bin/env python3
"""Any device of a user delivers to any host of a contact: `make livecheck`,
sec 614.

Four stores over loopback, two users of two machines each: S, a root, with
S2 joined to it; R, a root, with R2 joined to it. S grants R the contact
capability and R accepts the card -- the one pairing a contact relation
starts with. S and S2 each set `net/address`, S at metric 10 and S2 at 20,
and S's estate advertises.

    a  R's round offers R and R2 to S and takes S's hosts; S2, restarted,
       takes R's devices from S and pairs them; R2, which was never paired
       with anybody of S's, takes S's hosts from R. R2 writes a line to S:
       it is delivered, and S files it IN under R's root -- the user, not
       the device that sent it; S2 names R `rory`, as S named it, the
       name being the user's (sec 699). A login S keeps for R lets R2 in
       (sec 1835)
    b  S restarted under `policy messages drop`, R2 restarted with S's
       manifest now held: its next line is refused by S, the host of lower
       metric, and held by S2, which files it under R's root too
    c  S keeps messages again: each of S and S2 settles the line it filed
       once the other holds it, and R2, offering both again, is answered
       settled and marks them so (sec 615)
    d  R2, given an address so R hears it, writes a line while S's estate
       is down, then falls silent past R's `archive/gone`: R takes the line
       over and delivers it once S is back (sec 616)
    e  R, given an address so S reaches it, revokes R2 (sec 776): S drops
       R2 by R's record, S2 in its first pass by the record S passes on
       (sec 780) -- listed no more,
       paired no more -- and a line R2 writes reaches neither; R withdraws,
       and R2's next offer is taken and its line delivered
    f  R3, a third device of R's, offers itself to S; R makes R2 an admin
       and R2 votes R3 revoked. At R's k of 2 one admin is not enough, and
       S, given R's records and k, keeps R3; once R sets k to 1, R drops it
       and so does S, on a vote R never signed (sec 781); and S2, with R
       down, drops it by the estate rows S passes on (sec 782), though R2,
       down while R set k, answers its old k of 2 (sec 799). Before the
       vote, S writes to R, and R settles the line without waiting for R3,
       a member it knows and never hears, once R3 is silent past R's
       `archive/gone` from R's first asking (secs 615, 616, 802)

Against a daemon that carries no contact devices, R2 has no host to offer
to and phase a waits in vain; against one that files under the sending
device, phase a's listing under R's root is empty.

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
import live_trim  # noqa: E402

# FOUR DAEMONS RESTARTED IN TURN, phases c and d most of all, take longer
# than the 240 s the other checks are held to; still one deadline.
live_trim.DEADLINE = time.monotonic() + 900.0

OFFERED_RE = re.compile(r"(\d+) line\(s\) offered to 127\.0\.0\.1: (\d+) delivered, "
                        r"(\d+) settled, (\d+) refused, (\d+) unanswered")
# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_END_RE = ROUND_DONE_RE
PASS_RE = re.compile(r"contact pass: (\d+) contact\(s\) asked, (\d+) kept from members, "
                     r"(\d+) paired, (\d+) host\(s\) to deliver to")
LINE_1 = "41" * 16
LINE_2 = "42" * 16
LINE_3 = "43" * 16
LINE_4 = "44" * 16
LINE_5 = "45" * 16
LINE_6 = "46" * 16
PREKEY_HOST = slice(4, 68)


def lines(sock, who, key):
	"""`who`'s lines with `key`, as {id: (direction, state, text)}."""
	reply = ask(sock, "list message " + key)
	head = reply.split("\n", 1)[0].split(" ")
	if len(head) < 4 or head[0] != "ok":
		raise failed("%s: list message answered %r" % (who, reply))
	out = {}
	for row in reply.split(" ", 4)[4:] if head[2] != "0" else []:
		for line in row.split(" "):
			f = line.split(",", 8)
			if len(f) == 9:
				out[f[2]] = (f[3], f[4], f[8])
	return out


def estate_lines(socks, key):
	"""What S's estate holds under `key`, S and S2 together. A HOST'S OPENED
	COPY WINS over another's unopened one -- empty text, its key not yet
	carried to that member: S files a delivered line under its own key, and
	S2 may reconcile the line a round before the key (measured, phase d failing
	about one run in four when S2's copy overwrote S's)."""
	out = {}
	for who in ("s", "s2"):
		for k, v in lines(socks[who], who, key).items():
			if k not in out or not out[k][2]:
				out[k] = v
	return out


def said(*ds):
	"""What each daemon said about contacts, routing and delivery, last lines."""
	out = []
	for d in ds:
		lines_ = [l for l in d.log().splitlines()
		          if any(w in l for w in ("messages/deliver", "contact", "routing", "node/peer",
		                                  "refused"))]
		out += ["\n  %s: %s" % (d.tag, l[-200:]) for l in lines_[-8:]]
	return "".join(out)


def passes(d):
	return [tuple(int(g) for g in m.groups()) for m in PASS_RE.finditer(d.log())]


def offers(d):
	return [tuple(int(g) for g in m.groups()) for m in OFFERED_RE.finditer(d.log())]


def main(argv):
	if len(argv) != 2:
		print("usage: live_contacts.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(10000, 5, 500, 5)
	port = {"s": str(base), "s2": str(base + 1), "r": str(base + 2), "r2": str(base + 3),
	        "r3": str(base + 4)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		names = ("s", "s2", "r", "r2", "r3")
		dirs = {k: os.path.join(scratch, k) for k in names}
		socks = {k: os.path.join(sock_dir, k) for k in names}
		for d in dirs.values():
			os.mkdir(d)
		args = {
			"s": ["--udp-port=" + port["s"]],
			"s2": ["--udp-port=" + port["s2"], "--root-at", "127.0.0.1", port["s"]],
			"r": ["--udp-port=" + port["r"]],
			"r2": ["--udp-port=" + port["r2"], "--root-at", "127.0.0.1", port["r"]],
			"r3": ["--udp-port=" + port["r3"], "--root-at", "127.0.0.1", port["r"]],
		}
		started = {}

		def up(who, tag, extra=()):
			started[who] = daemon(run, tag, dirs[who], socks[who], extra=args[who] + list(extra))
			return started[who]

		def down(who):
			started.pop(who).stop()

		try:
			keys = {}
			for root, member in (("s", "s2"), ("r", "r2"), ("r", "r3")):
				if member != "r3":
					command(run, ["--fuzznet-dir=" + dirs[root], "--new-root"], None)
				keys[root] = command(run, ["--fuzznet-dir=" + dirs[root], "--prekey"],
				                     None)[PREKEY_HOST]
				prekey = command(run, ["--fuzznet-dir=" + dirs[member], "--prekey"], None)
				keys[member] = prekey[PREKEY_HOST]
				card = command(run, ["--fuzznet-dir=" + dirs[root], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[member], "--accept=" + card, "--join"],
				        None)
			r_prekey = command(run, ["--fuzznet-dir=" + dirs["r"], "--prekey"], None)

			# S's estate: addresses, metrics, advertised; the contact and its card.
			s = up("s", "s1")
			s2 = up("s2", "s2a")
			# A MEMBER'S SETTING once its first round is over: it is allowed by the
			# grant that round brings, and a round answers mid-way (sec 637).
			s2.wait_for(ROUND_END_RE, "S2's first round")
			expect(socks["s2"], "s2", "set setting host net/address 127.0.0.1 " + port["s2"],
			       "ok")
			expect(socks["s2"], "s2", "set setting host net/metric 20", "ok")
			down("s2")
			expect(socks["s"], "s", "set setting host net/address 127.0.0.1 " + port["s"], "ok")
			expect(socks["s"], "s", "set setting host net/metric 10", "ok")
			expect(socks["s"], "s", "set setting estate routing/advertise 1", "ok")
			expect(socks["s"], "s", "add contact rory " + keys["r"], "ok")
			card = ask(socks["s"], "grant share rory " + r_prekey)
			if not card.startswith("ok "):
				raise failed("grant share answered %r" % card)
			card_path = os.path.join(scratch, "card")
			with open(card_path, "w") as f:
				f.write(card.split(" ", 1)[1])
			s2 = up("s2", "s2b")
			s2.wait_for(PASS_RE, "S2's round")
			down("s")
			s = up("s", "s2nd")
			s.wait_for(PASS_RE, "S's round")

			# a: R offers its devices; S2 and R2 learn from their members.
			r = up("r", "r1")
			expect(socks["r"], "r", "add contact sam " + keys["s"], "ok")
			# FOR PHASE d: a device of R's silent 3 s is gone. R hears R2 only
			# once R2 has an address, which is phase d's.
			expect(socks["r"], "r", "set setting estate archive/gone 3s", "ok")
			expect(socks["r"], "r", "add received sam 127.0.0.1 %s %s" % (port["s"], card_path),
			       "ok")
			# R2 once, so its prekey reaches R in R2's estate stream.
			r2 = up("r2", "r2pre")
			r2.wait_for(PASS_RE, "R2's first round")
			down("r2")
			down("r")
			r = up("r", "r2nd")
			r.wait_for(PASS_RE, "R's contact pass")
			if passes(r)[0][0] != 1:
				raise failed("a: R's pass asked %d contact(s), not S%s"
				             % (passes(r)[0][0], said(r, s)))
			down("s2")
			s2 = up("s2", "s2c")
			s2.wait_for(PASS_RE, "S2's contact pass")
			# IN WHICHEVER OF ITS FIRST ROUNDS: beside others, the first passed before S had answered.
			end = time.monotonic() + 90.0
			while not any(got[1] >= 2 and got[2] >= 2 for got in passes(s2)):
				if time.monotonic() > end:
					raise failed("a: S2 kept and paired of R's devices from S, by its passes: %r" % passes(s2))
				time.sleep(0.2)
			# LISTED AS KEPT, sec 645: R's two hosts under R, its user -- by
			# name at S, and by R's key at S2, which names nobody R.
			for who, line in (("s", "list device rory"), ("s2", "list device " + keys["r"])):
				listed = ask(socks[who], line).split()
				if len(listed) < 3 or listed[:3] != ["ok", "2", "0"] \
				   or {row.split(",")[0] for row in listed[3:]} != {keys["r"], keys["r2"]}:
					raise failed("a: %s's %s answered %r, not R's and R2's hosts"
					             % (who.upper(), line, listed))
			# AND BY S'S NAME FOR IT, sec 699: the estate's, not one host's.
			listed = ask(socks["s2"], "list contact").split()
			if "rory," + keys["r"] not in listed:
				raise failed("a: S2's list contact answered %r, not R named rory" % listed)
			r2 = up("r2", "r2a")
			got = r2.wait_for(PASS_RE, "R2's contact pass")
			if int(got.group(4)) != 2:
				raise failed("a: R2 holds %s host(s) of S to deliver to, not S and S2"
				             % got.group(4))
			expect(socks["r2"], "r2", "add message %s out %s from%%20r2" % (keys["s"], LINE_1),
			       "ok")
			# WHICHEVER HOST FIRST: R2 holds no manifest of S's yet, so the
			# order is the store's. Every offer is answered and one holds.
			r2.wait_for(re.compile(r"line\(s\) offered to 127\.0\.0\.1: 1 delivered"),
			            "R2's delivery")
			if any(o[4] for o in offers(r2)):
				raise failed("a: an offer of R2's went unanswered: %r%s"
				             % (offers(r2), said(r2, s, s2)))
			filed = estate_lines(socks, keys["r"])
			for who in ("s", "s2"):
				if lines(socks[who], who, keys["r2"]):
					raise failed("a: %s filed R2's line under R2, a device, not its user"
					             % who.upper())
			# SETTLED ALREADY where R2 was told of it before it was asked here.
			if filed.get(LINE_1) not in (("in", "-", "from%20r2"), ("in", "settled", "from%20r2")):
				raise failed("a: S and S2 hold %r under R's root" % (filed,))
			# AND LET IN AS ROOT R'S, sec 1835: a login given to the contact is
			# any of their devices'.
			expect(socks["s"], "s", "set login config fuzznet:" + keys["r"], "ok")
			got = ask(socks["s"], "ask login config key " + keys["r2"])
			if not got.startswith("ok admit fuzznet:%s kept " % keys["r"]):
				raise failed("a: R2, a device of the contact R, let in by their login, was answered %r" % got)
			print("livecheck: a: R2, paired by nobody of S's, delivered a line to S's "
			      "estate, filed under R's root")

			# b: S keeps none; S2, of higher metric, takes it.
			down("s")
			s = up("s", "s3", ["--log-rule=policy messages drop"])
			down("r2")
			r2 = up("r2", "r2b")
			r2.wait_for(PASS_RE, "R2's contact pass")
			expect(socks["r2"], "r2", "add message %s out %s again" % (keys["s"], LINE_2), "ok")
			r2.wait_for(re.compile(r"line\(s\) offered to 127\.0\.0\.1: 1 delivered"),
			            "R2's delivery to S2")
			# REFUSED BY S FIRST, whatever else R2 offered: its restart also
			# offers the first line again for settlement (sec 615).
			if not any(o[3] for o in offers(r2)):
				raise failed("b: R2's offers were %r, none refused by S%s"
				             % (offers(r2), said(r2, s, s2)))
			filed = lines(socks["s2"], "s2", keys["r"])
			# SETTLED ALREADY where S2 told of it before it was asked here.
			if filed.get(LINE_2) not in (("in", "-", "again"), ("in", "settled", "again")):
				raise failed("b: S2 holds %r under R's root" % (filed,))
			print("livecheck: b: S, keeping none, refused; S2, next by metric, held the line")

			# c: settlement. Each host settles the line it filed once the
			# other holds it; R2's next round, offering both again, is
			# answered settled. Hosts restarted in turn, so each round pulls
			# what the other took; a few turns at most.
			down("s")
			s = up("s", "s4")
			states = {}
			for turn in range(4):
				for who in ("s2", "s"):
					down(who)
					d = up(who, "%s-c%d" % (who, turn))
					d.wait_for(ROUND_END_RE, "%s's round" % who.upper())
				down("r2")
				r2 = up("r2", "r2-c%d" % turn)
				r2.wait_for(ROUND_END_RE, "R2's round")
				held = lines(socks["r2"], "r2", keys["s"])
				states = {k: held.get(k, ("", "", ""))[1] for k in (LINE_1, LINE_2)}
				if set(states.values()) == {"settled"}:
					break
			if set(states.values()) != {"settled"}:
				raise failed("c: after %d turns R2's lines are %r%s"
				             % (turn + 1, states, said(r2, started["s"], started["s2"])))
			print("livecheck: c: both lines settled at S's estate, and R2 was told so in "
			      "%d turn(s)" % (turn + 1))

			# d: a writer gone (sec 616). R2, given an address so R hears
			# it, writes a line while S's estate is down; R2 then falls
			# silent past R's `archive/gone`, and R takes the line over and
			# delivers it once S is back.
			down("s")
			down("s2")
			expect(socks["r2"], "r2", "set setting host net/address 127.0.0.1 " + port["r2"],
			       "ok")
			expect(socks["r2"], "r2", "add message %s out %s orphaned" % (keys["s"], LINE_3),
			       "ok")
			r2.wait_for(re.compile(r"line\(s\) offered to 127\.0\.0\.1: 0 delivered, 0 settled, "
			                       r"0 refused, 1 unanswered"), "R2's offer to nobody")
			down("r2")
			r2 = up("r2", "r2-d")
			r2.wait_for(ROUND_END_RE, "R2's round, pushing the line to R")
			down("r")
			r = up("r", "r-d1")
			# 60 S, NOT 30: with S's estate down R's round spends a deadline on
			# each of S's hosts, then on the relays it may try, its own among
			# them since sec 697 -- measured at 28 s and climbing.
			r.wait_for(ROUND_END_RE, "R's round, hearing R2", within=60.0)
			down("r")
			down("r2")
			time.sleep(4.0)
			for who in ("s", "s2"):
				d = up(who, "%s-d" % who)
				d.wait_for(ROUND_END_RE, "%s's round" % who.upper())
			r = up("r", "r-d2")
			got = r.wait_for(re.compile(r"line\(s\) offered to 127\.0\.0\.1: 1 delivered"),
			                 "R's delivery of R2's line")
			filed = estate_lines(socks, keys["r"])
			if filed.get(LINE_3, ("", "", ""))[2] != "orphaned":
				raise failed("d: S's estate holds %r%s" % (filed, said(r)))
			# AND THE MEMBER THAT RECONCILED IT UNOPENED OPENS IT once its next
			# round carries S's key: an empty line is a round late, not lost.
			down("s2")
			s2 = up("s2", "s2-d2")
			s2.wait_for(ROUND_END_RE, "S2's round, taking S's key")
			if lines(socks["s2"], "s2", keys["r"]).get(LINE_3, ("", "", ""))[2] != "orphaned":
				raise failed("d: S2 holds %r after a round with S%s"
				             % (lines(socks["s2"], "s2", keys["r"]).get(LINE_3), said(s2)))
			print("livecheck: d: R took over the line R2 wrote and fell silent on, and "
			      "delivered it")

			# e: a device its owner revoked (sec 776). R needs an address for S
			# to ask it anything; its next round offers itself with it.
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			said_ = ask(socks["r"], "revoke peer " + keys["r2"])
			if not said_.startswith("ok " + keys["r2"]):
				raise failed("e: R's revoke peer answered %r" % said_)
			down("r")
			r = up("r", "r-e1")
			r.wait_for(PASS_RE, "R's round, offering itself with its address")
			dropped_re = re.compile(r"a device its owner revoked was dropped: " + keys["r2"])
			first_pass_re = re.compile(r"contact pass: (\d+) contact\(s\) asked, .* (\d+) "
			                           r"device\(s\) dropped as revoked")
			for who in ("s", "s2"):
				down(who)
				d = up(who, "%s-e1" % who)
				# S2 FROM ITS MEMBER, sec 780: it reaches R only a pass after it
				# learns R's host from S, so its first pass drops R2 by the record
				# S passes on, asking no contact itself.
				if who == "s2":
					got = d.wait_for(first_pass_re, "S2's first contact pass")
					if int(got.group(2)) != 1:
						raise failed("e: S2's first pass, %s contact(s) asked, dropped %s, "
						             "not R2 by the record S passed on"
						             % (got.group(1), got.group(2)))
				# 150 S, A ROUND AND MORE: before sec 780, S2 dropped R2 only when
				# it asked R itself, a pass after learning R's host from S, 60 s
				# on (8 of 8 runs past a 60 s wait). It drops it in its first pass
				# now; the room stays for a lost exchange.
				d.wait_for(dropped_re, "%s dropping R2" % who.upper(), within=150.0)
				line = "list device rory" if who == "s" else "list device " + keys["r"]
				listed = ask(socks[who], line).split()
				if {row.split(",")[0] for row in listed[3:]} != {keys["r"]}:
					raise failed("e: %s's %s answered %r, R2 still among R's hosts"
					             % (who.upper(), line, listed))
				if keys["r2"] in ask(socks[who], "list peer"):
					raise failed("e: %s still serves R2 as a peer" % who.upper())
			# R's VOTE DREW A LINE at R2's head, so R holds a cut of R2's and
			# answers S with R2's act log (sec 783): S's pass took entries.
			acts_re = re.compile(r"(\d+) act log entr\(ies\) taken")
			if not any(int(m.group(1)) > 0 for m in acts_re.finditer(started["s"].log())):
				raise failed("e: S took no entry of R2's act log from R")
			# AND R'S RECORDS ASKED OF R ITSELF, sec 1005: from 2026-11-03 R answered
			# that question as a CALL it refused, S read no page and went on, and S
			# dropped R2 all the same by the paths beside it -- so nothing failed.
			direct_re = re.compile(r"(\d+) revocation\(s\) from contacts' own hosts")
			if not any(int(m.group(1)) > 0 for m in direct_re.finditer(started["s"].log())):
				raise failed("e: S took none of R's records from R itself")
			r2 = up("r2", "r2-e1")
			r2.wait_for(PASS_RE, "R2's contact pass")
			expect(socks["r2"], "r2", "add message %s out %s revoked" % (keys["s"], LINE_4),
			       "ok")
			# A ROUND BEGUN AND ENDED WITH THE LINE HERE, and it at nobody's: S and S2 answer R2
			# nothing, so a round that found them silent twice offers it to neither (sec 2235).
			had = r2.log().count("a round's end")
			until = time.monotonic() + 160.0
			while r2.log().count("a round's end") < had + 2 and time.monotonic() < until:
				time.sleep(0.5)
			if r2.log().count("a round's end") < had + 2:
				raise failed("e: R2 had no two rounds with its line%s" % said(r2))
			if re.search(r"line\(s\) offered to 127\.0\.0\.1: [1-9]\d* delivered", r2.log()):
				raise failed("e: R2, revoked, delivered a line%s" % said(r2))
			for who in ("s", "s2"):
				if LINE_4 in lines(socks[who], who, keys["r"]):
					raise failed("e: %s filed a line R2 wrote once revoked" % who.upper())
			got = ask(socks["s"], "ask login config key " + keys["r2"])
			if not got.startswith("ok refuse "):
				raise failed("e: R2, revoked by its owner, is let in by R's login at S: %r" % got)
			print("livecheck: e: R revoked R2, and S's estate dropped it and took no line "
			      "of it")
			said_ = ask(socks["r"], "remove revocation " + keys["r2"])
			if not said_.startswith("ok"):
				raise failed("e: R's remove revocation answered %r" % said_)
			down("r2")
			down("s")
			s = up("s", "s-e2")
			s.wait_for(PASS_RE, "S's round, taking R's withdrawal")
			r2 = up("r2", "r2-e2")
			expect(socks["r2"], "r2", "add message %s out %s restored" % (keys["s"], LINE_5),
			       "ok")
			r2.wait_for(re.compile(r"line\(s\) offered to 127\.0\.0\.1: [1-9]\d* delivered"),
			            "R2's delivery, restored", within=180.0)
			filed = estate_lines(socks, keys["r"])
			if filed.get(LINE_5, ("", "", ""))[2] != "restored":
				raise failed("e: S's estate holds %r once R withdrew%s" % (filed, said(r2, s)))
			print("livecheck: e: R withdrew, and R2's next line was delivered")


			# f: an admin's vote (sec 781). R3, paired to R at the start and down
			# until now, offers itself to S; R makes R2 an admin, and R2 votes R3
			# revoked. Whether one admin's vote is R's estate's decision is R's
			# k: S, asking R for its estate's records and k, must agree with R
			# on each side of a change of k -- on a vote R did not sign.
			r3 = up("r3", "r3-f")
			until = time.monotonic() + 150.0
			while time.monotonic() < until:
				listed = ask(socks["s"], "list device rory").split()
				if keys["r3"] in {row.split(",")[0] for row in listed[3:]}:
					break
				time.sleep(1.0)
			else:
				raise failed("f: S never listed R3 among R's devices: %r%s"
				             % (listed, said(r3, s)))
			# AND S2, from S, so phase f's end can show S2 dropping it -- S2 kept
			# down meanwhile, or it drops R3 asking R itself.
			until = time.monotonic() + 150.0
			while time.monotonic() < until:
				listed = ask(socks["s2"], "list device " + keys["r"]).split()
				if keys["r3"] in {row.split(",")[0] for row in listed[3:]}:
					break
				time.sleep(1.0)
			else:
				raise failed("f: S2 never listed R3 among R's devices: %r" % listed)
			# f0: SETTLEMENT PAST A MEMBER NEVER HEARD (sec 802). Before sec 802 a
			# member R never heard was never judged gone, and every line R filed
			# waited on it for ever. Now R's first asking starts its silence, and
			# past R's `archive/gone` of 3 s the line settles over R2 alone.
			# R3 IS STOPPED FOR IT, sec 1036: with no address it was never heard
			# while it ran, until R's sibling round took the way its hellos keep
			# open -- since then R hears it, and the line settled with none gone,
			# leaving sec 802 unasked. Stopped, R3 is a member R cannot hear, which
			# is what this phase is about; it starts again after, and takes the
			# line from R as it pulls.
			# WHICHEVER OF R's HOSTS S DELIVERS TO files the line and settles it.
			down("r3")
			expect(socks["s"], "s", "add message rory out %s to%%20r" % LINE_6, "ok")
			settled_re = re.compile(r"\d+ line\(s\) weighed over \d+ member\(s\), [1-9]\d* gone "
			                        r"not waited for: [1-9]\d* settled")
			until = time.monotonic() + 300.0
			filer = None
			while filer is None and time.monotonic() < until:
				for who in ("r", "r2"):
					if settled_re.search(started[who].log()):
						filer = who
						break
				else:
					time.sleep(1.0)
			if filer is None:
				raise failed("f0: neither R nor R2 settled S's line without R3%s"
				             % said(started["r"], started["r2"]))
			held = lines(socks[filer], filer, keys["s"]).get(LINE_6, ("", "", ""))
			if held[0] != "in" or held[1] != "settled":
				raise failed("f0: %s holds S's line as %r" % (filer.upper(), held))
			print("livecheck: f0: %s settled S's line, R3 known, never heard and judged gone"
			      % filer.upper())
			r3 = up("r3", "r3-f0")
			# DOWN FROM HERE TO THE PHASE'S END, so the only way R2's vote and
			# R's new k can reach it is through S.
			down("s2")
			granted = ask(socks["r"], "grant admin " + keys["r2"]).split()
			if len(granted) < 2 or granted[0] != "ok":
				raise failed("f: R's grant admin answered %r" % granted[:2])
			admin_path = os.path.join(scratch, "admin-r2")
			with open(admin_path, "w") as f:
				f.write(" ".join(granted[1:]) + "\n")
			expect(socks["r2"], "r2", "set admin " + admin_path, "ok %d" % (len(granted) - 1))
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if any(e.startswith("admin,") for e in ask(socks["r2"],
					                                            "list capability").split()[2:]):
						break
				except OSError:
					pass
				time.sleep(0.3)
			else:
				raise failed("f: R2 does not hold admin after set admin")
			said_ = ask(socks["r2"], "revoke peer " + keys["r3"])
			if not said_.startswith("ok " + keys["r3"]):
				raise failed("f: R2's revoke peer answered %r" % said_)
			# R HOLDS THE VOTE once R2's journal reaches it: R2's round pushes it.
			down("r2")
			r2 = up("r2", "r2-f")
			r2.wait_for(ROUND_END_RE, "R2's round, pushing its vote")
			# AT R'S k OF 2 -- fuzznetd's default -- ONE ADMIN IS NOT ENOUGH, in
			# R's estate and so at S: S takes R's records and its k, and keeps R3.
			dropped_r3 = re.compile(r"a device its owner revoked was dropped: " + keys["r3"])
			down("s")
			s = up("s", "s-f1")
			got = s.wait_for(first_pass_re, "S's contact pass at k 2")
			if dropped_r3.search(s.log()) or int(got.group(2)) != 0:
				raise failed("f: S dropped R3 on one admin's vote at R's k of 2")
			if not any(e.startswith(keys["r3"] + ",") and e.endswith(",1")
			           for e in ask(socks["r"], "list grant").split()):
				raise failed("f: R's grant to R3 fell on one admin's vote at k 2")
			# AT k 1, set by R as a root: R's estate drops R3 on that vote, and
			# S, given R's setting, does too -- on a vote R never signed. R2 is
			# down while R sets it, so it holds the old k of 2 (sec 799).
			down("r2")
			expect(socks["r"], "r", "set quorum 1", "ok 1")
			until = time.monotonic() + 120.0
			while time.monotonic() < until:
				r3_grant = [e for e in ask(socks["r"], "list grant").split()
				            if e.startswith(keys["r3"] + ",")]
				if r3_grant and r3_grant[0].endswith(",0"):
					break
				time.sleep(0.5)
			else:
				raise failed("f: R's grant to R3 still stands at k 1: %r" % r3_grant)
			down("s")
			s = up("s", "s-f2")
			s.wait_for(dropped_r3, "S dropping R3 on R2's vote at k 1", within=300.0)
			listed = ask(socks["s"], "list device rory").split()
			if keys["r3"] in {row.split(",")[0] for row in listed[3:]}:
				raise failed("f: S still lists R3: %r" % listed)
			print("livecheck: f: R2, made admin, revoked R3: kept at k 2, and at R's k of 1 "
			      "S dropped R3 on that vote")
			# AND S2 FROM S, secs 782 and 799: R and R3 down, and R2 up alone
			# -- down while R set k, and now unable to pull it, so it answers
			# its old k of 2, heard after S's 1. S2 started again asks R2, and
			# still drops R3: R's setting of k, which S passes on, is the
			# estate's k whatever a host says. Before sec 799, the k heard
			# last won, and S2 kept R3.
			for who in ("r", "r3"):
				down(who)
			r2 = up("r2", "r2-f2")
			s2 = up("s2", "s2-f")
			got = s2.wait_for(first_pass_re, "S2's first contact pass, R2 alone up")
			if int(got.group(1)) < 1 or int(got.group(2)) != 1:
				raise failed("f: S2's first pass, R2 alone up, asked %s contact(s) and dropped "
				             "%s, not R3 at R's k of 1" % (got.group(1), got.group(2)))
			listed = ask(socks["s2"], "list device " + keys["r"]).split()
			if keys["r3"] in {row.split(",")[0] for row in listed[3:]}:
				raise failed("f: S2 still lists R3: %r" % listed)
			print("livecheck: f: S2, asking only R2 and its old k of 2, dropped R3 at the k of "
			      "1 R set, passed on by S")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			if os.environ.get("LIVE_DEBUG"):
				import shutil
				dst = os.environ["LIVE_DEBUG"]
				for name in os.listdir(scratch):
					if name.startswith("log-"):
						shutil.copytree(os.path.join(scratch, name), os.path.join(dst, name),
						                dirs_exist_ok=True)
					elif name.endswith(".err"):
						shutil.copy(os.path.join(scratch, name), dst)
			if os.environ.get("LIVE_DEBUG") and "s2" in started:
				print("S2 list peer: %r" % ask(socks["s2"], "list peer")[:900])
				print("keys: %r" % {k: v[:16] for k, v in keys.items()})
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
	print("livecheck: a member delivered to a contact's hosts it learned through its estate, "
	      "in metric order")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
