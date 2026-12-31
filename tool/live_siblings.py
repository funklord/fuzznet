#!/usr/bin/env python3
"""Siblings reach one another, by pairing and address: `make livecheck`, sec 579.

Three stores over loopback. A makes a root; B and C join A's estate with
grants they can pass on, and pull from A (`--root-at`). Neither is paired
with the other, and A, which has no pull peers, fetches from neither.

    a  C puts a file. B and C start in turns: each carries its prekey in
       its estate stream, pairs the other once the other's prekey arrives
       through A, and logs the grant; each then takes its pairing to the
       other from that grant -- "1 pairing(s) taken" at both
    b  C is up with no address set. B asks for the file: its round passes,
       and the file is still not whole -- a pairing without an address
       reaches nobody, and A holds none of it
    c  C sets `net/address` to where it listens and is restarted, so its
       round carries the setting to A. B, restarted, fetches the file whole
       from one peer, and exports the same bytes C put; A
       still holds none of it, so the peer was C

    e  A is stopped. C sets one of its own host cells and restarts; B,
       whose --root-at reaches nobody, reads C's value, which it can only
       have taken from C, as a round's pull peer (sec 586)
    e2 B unlinks C (`remove sibling KEY`, sec 1595), and lists it unlinked;
       C sets the cell again, and B's round, asking C nothing, still reads
       the old value; B links C again (`add sibling KEY`) and its next
       round reads the new one
    e3 A unlinks C for the estate (`host/unlinked` on C's cell, sec 1606):
       B, which never unlinked C, takes the word, lists C unlinked and asks
       it nothing; cleared at A, B takes C's value again

    f  pieces placed on a host that went away, moved (sec 601): each host
       logs into small segments, B archives its own, and with the estate's
       `archive/erasure` at 1+1 cuts each over the three hosts; a keeper
       other than B is stopped, `archive/gone` set to 3s, and once it has
       been silent that long B rebuilds each of its pieces and places it on
       the one host keeping none, which then holds it
    g  the gone keeper comes back: B's round pushes it the signed release
       of each piece moved off it, and it lets those pieces go (sec 602)
    h  the estate's routing manifest (sec 611): A, the root, signs one
       listing C's address at the default metric; C sets its `net/metric`
       to 7, A signs the next generation, and B -- a member, not a signer
       -- takes it from a peer and holds C at metric 7
    i  who holds a setting (sec 811): with A, B and C up, A sets the
       estate's `holders/x`, and once B's round has talked to both, B's
       `list setting-holders holders/x` has A and C at that version. C is
       stopped, A sets it again, and after B's next round A holds the new
       version while C, heard before and not since, reads 0 -- behind
    j  a host's records (sec 814): B adds a record, and after B's round A --
       which pulls from nobody -- and C list it under B's host, pushed to
       them by B; and all three, asked who is responsible for one key
       (sec 820), answer the same three hosts in the same order; and with
       C subscribed to its events, A writes a stream record and C, asked
       to fetch the stream, is told `event stream` and the name in hex (sec 821)

Against a daemon that carries no prekeys, or pairs no siblings, phase a
fails waiting for the pairings; against one that never asks a sibling,
phase c does; against one that asks siblings for files alone, phase e.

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
from live_rejoin import (ROUND_DONE_RE, COUNTED_RE, OWN_ARCHIVED_RE, RECONCILE_RE,  # noqa: E402
                         command, daemon, expect, free_slot)
from live_trim import ask, failed  # noqa: E402
from live_events import subscriber  # noqa: E402
import live_trim  # noqa: E402

# PHASES i AND j EACH WAIT OUT ONE OF B's ROUNDS, a minute in this build.
live_trim.DEADLINE = time.monotonic() + 600.0

TAKEN_RE = re.compile(r"(\d+) sibling\(s\) paired, (\d+) pairing\(s\) taken")
WHOLE_RE = re.compile(r"file [0-9a-f]{8}, (\d+) bytes, whole from (\d+) peer\(s\)")
# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_END_RE = ROUND_DONE_RE
ROUNDS = 6
PAYLOAD_LEN = 200000


def took(d):
	"""Whether `d` has logged a pairing taken from a sibling's grant."""
	return any(int(m.group(2)) > 0 for m in TAKEN_RE.finditer(d.log()))


def held(sock, tag, root):
	"""The `get file ROOT` answer's state word at `sock`, or "none"."""
	reply = ask(sock, "get file " + root)
	if not reply.startswith("ok "):
		return "none"
	words = reply.split()
	if len(words) < 5:
		raise failed("%s: get file answered %r" % (tag, reply))
	return words[4]


def main(argv):
	if len(argv) != 2:
		print("usage: live_siblings.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	# PAST FUZZYPICKLES' FIXED PORTS, 29800 to 31000: its suite runs on this
	# machine beside this one (sec 892).
	port_a = str(free_slot(47000, 1, 2000, 1))
	port_c = str(free_slot(49000, 1, 2000, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ("a", "b", "c")}
		socks = {k: os.path.join(sock_dir, k) for k in ("a", "b", "c")}
		for d in dirs.values():
			os.mkdir(d)
		payload = os.path.join(scratch, "payload")
		with open(payload, "wb") as f:
			f.write(os.urandom(PAYLOAD_LEN))
		out = os.path.join(scratch, "out")
		b_args = ["--root-at", "127.0.0.1", port_a]
		c_args = ["--udp-port=" + port_c, "--root-at", "127.0.0.1", port_a]
		try:
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			keys = {}
			for who in ("b", "c"):
				prekey = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)
				keys[who] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[who], "--accept=" + card, "--join"], None)

			a = daemon(run, "a1", dirs["a"], socks["a"], extra=["--udp-port=" + port_a])
			try:
				# a: the pairings, both ways.
				ref = None
				taken = {"b": False, "c": False}
				for rnd in range(ROUNDS):
					for who, args in (("c", c_args), ("b", b_args)):
						d = daemon(run, "%s%d" % (who, rnd), dirs[who], socks[who], extra=args)
						try:
							if ref is None and who == "c":
								reply = ask(socks["c"], "put file " + payload)
								if not reply.startswith("ok "):
									raise failed("a: put file answered %r" % reply)
								ref = reply.split()[1]
							d.wait_for(RECONCILE_RE, "reconcile pass")
						finally:
							d.stop()
						# READ AFTER THE STOP: a pairing is said a few ms past the
						# reconcile line, and once taken it is never said again.
						taken[who] = taken[who] or took(d)
					if all(taken.values()):
						break
				if not all(taken.values()):
					raise failed("a: after %d rounds each, a pairing taken at B %s, at C %s"
					             % (ROUNDS, taken["b"], taken["c"]))
				root = ref[:64]
				print("livecheck: a: B and C paired each other through the estate in %d "
				      "round(s)" % (rnd + 1))

				# b: no address, no reach.
				c = daemon(run, "cb", dirs["c"], socks["c"], extra=c_args)
				try:
					c.wait_for(RECONCILE_RE, "C's reconcile pass")
					b = daemon(run, "bb", dirs["b"], socks["b"], extra=b_args)
					try:
						rec = b.wait_for(RECONCILE_RE, "B's reconcile pass")
						expect(socks["b"], "b", "fetch file " + ref, "ok")
						# ITS ROUND OVER FIRST, whose last step fetches what
						# was asked meanwhile (sec 637): what B holds is then
						# what an attempt with no address for C could get.
						b.settled(rec)
						d_round = b.log().count("reconcile pass")
						state = held(socks["b"], "b", root)
						if state == "whole" or WHOLE_RE.search(b.log()):
							raise failed("b: B fetched the file with no address for C (%s, "
							             "%d pass(es))" % (state, d_round))
					finally:
						b.stop()
					if held(socks["a"], "a", root) != "none":
						raise failed("b: A holds the file, so a fetch from A would prove "
						             "nothing about C")

					# c: the address, and the file. Written into C's stream; C
					# restarted, so its first round pushes it to A, before B.
					expect(socks["c"], "c", "set setting host net/address 127.0.0.1 " + port_c,
					       "ok")
				finally:
					c.stop()
				c = daemon(run, "cc", dirs["c"], socks["c"], extra=c_args)
				try:
					c.wait_for(RECONCILE_RE, "C's reconcile pass")
					b = daemon(run, "bc", dirs["b"], socks["b"], extra=b_args)
					try:
						got = b.wait_for(WHOLE_RE, "the file whole")
						if got.groups() != (str(PAYLOAD_LEN), "1"):
							raise failed("c: B's file was %s bytes from %s peer(s)"
							             % got.groups())
						expect(socks["b"], "b", "get file %s %s" % (ref, out), "ok")
					finally:
						b.stop()
				finally:
					c.stop()
				with open(payload, "rb") as f1, open(out, "rb") as f2:
					if f1.read() != f2.read():
						raise failed("c: the file B exported is not the one C put")
				if held(socks["a"], "a", root) != "none":
					raise failed("c: A came to hold the file, so the peer may have been A")
			finally:
				a.stop()
			print("livecheck: b: with no address for C, B's fetch did not complete")
			print("livecheck: c: with C's address set, B fetched the file whole from C alone")

			# e: the root away. C sets one of its host cells and restarts; B,
			# whose --root-at reaches nobody, takes it from C (sec 586).
			c = daemon(run, "ce", dirs["c"], socks["c"], extra=c_args)
			try:
				# THE ROUND FIRST: it waits on the root, which is away, and
				# the node answers nothing until it has gone round -- the
				# history pass is the last of it that waits on a peer.
				c.wait_for(ROUND_END_RE, "C's round")
				expect(socks["c"], "c", "set setting host x/away 1", "ok")
			finally:
				c.stop()
			c = daemon(run, "ce2", dirs["c"], socks["c"], extra=c_args)
			try:
				c.wait_for(ROUND_END_RE, "C's round")
				b = daemon(run, "be", dirs["b"], socks["b"], extra=b_args)
				try:
					b.wait_for(ROUND_END_RE, "B's round")
					expect(socks["b"], "b", "get setting host=%s x/away" % keys["c"],
					       "ok host 1")
				finally:
					b.stop()
			finally:
				c.stop()
			print("livecheck: e: with the root away, B took C's setting from C")

			# e2: C UNLINKED AT B, sec 1595: B's round asks C nothing, so a
			# value C sets is not taken -- C's own round went before B was up,
			# so nothing pushed it either -- and B lists C as unlinked; linked
			# again, B's next round takes it.
			def c_sets(tag, value):
				c = daemon(run, tag, dirs["c"], socks["c"], extra=c_args)
				try:
					c.wait_for(ROUND_END_RE, "C's round")
					expect(socks["c"], "c", "set setting host x/away %s" % value, "ok")
				finally:
					c.stop()

			def b_reads(tag, then=None):
				c = daemon(run, tag + "c", dirs["c"], socks["c"], extra=c_args)
				try:
					c.wait_for(ROUND_END_RE, "C's round")
					b = daemon(run, tag + "b", dirs["b"], socks["b"], extra=b_args)
					try:
						b.wait_for(ROUND_END_RE, "B's round")
						got = ask(socks["b"], "get setting host=%s x/away" % keys["c"]).strip()
						if then:
							then()
						return got
					finally:
						b.stop()
				finally:
					c.stop()

			b = daemon(run, "be2", dirs["b"], socks["b"], extra=b_args)
			try:
				b.wait_for(ROUND_END_RE, "B's round")
				expect(socks["b"], "e2", "remove sibling " + keys["c"],
				       "ok unlinked here only; it is not revoked")
				expect(socks["b"], "e2", "remove sibling " + "00" * 32,
				       "error no such host of this estate")
				listed = ask(socks["b"], "list sibling")
				if keys["c"] + "," not in listed or ",unlinked," not in listed:
					raise failed("e2: B's listing does not name C unlinked: %r" % listed[:300])
			finally:
				b.stop()
			c_sets("ce3", "2")
			got = b_reads("e2u")
			if got != "ok host 1":
				raise failed("e2: with C unlinked, B read C's setting as %r, not still 1" % got)
			got = b_reads("e2r", lambda: expect(socks["b"], "e2", "add sibling " + keys["c"], "ok"))
			got = b_reads("e2l")
			if got != "ok host 2":
				raise failed("e2: linked again, B read C's setting as %r, not 2" % got)
			print("livecheck: e2: C unlinked at B was asked nothing and listed unlinked; "
			      "linked again, B took C's new setting")

			# e3: C UNLINKED BY THE ESTATE, sec 1606: A sets C's
			# `host/unlinked`; B, which never unlinked C itself, takes the
			# word from A, lists C unlinked and asks C nothing; the word
			# cleared at A, B's next round takes C's value again.
			def a_then_b(tag, at_a, at_b=None):
				a = daemon(run, tag + "a", dirs["a"], socks["a"], extra=["--udp-port=" + port_a])
				try:
					a.wait_for(ROUND_END_RE, "A's round")
					at_a()
					b = daemon(run, tag + "b", dirs["b"], socks["b"], extra=b_args)
					try:
						b.wait_for(ROUND_END_RE, "B's round")
						if at_b:
							at_b()
					finally:
						b.stop()
				finally:
					a.stop()

			def b_says_unlinked(want):
				got = ask(socks["b"], "get setting host=%s host/unlinked" % keys["c"]).strip()
				listed = ask(socks["b"], "list sibling")
				shown = keys["c"] + "," in listed and ",unlinked," in listed
				# `ok RANK VALUE`: the setter's rank, then the value.
				said = got.startswith("ok ") and got.split()[-1] == "on"
				if said != want or shown != want:
					raise failed("e3: B read C's host/unlinked as %r and listed C %s, wanting %s"
					             % (got, "unlinked" if shown else "linked",
					                "unlinked" if want else "linked"))

			a_then_b("e3", lambda: expect(socks["a"], "e3",
			                              "set setting host=%s host/unlinked on" % keys["c"], "ok"),
			         lambda: b_says_unlinked(True))
			c_sets("ce4", "3")
			got = b_reads("e3u")
			if got != "ok host 2":
				raise failed("e3: with C unlinked by the estate, B read C's setting as %r, not still 2"
				             % got)
			a_then_b("e3r", lambda: expect(socks["a"], "e3",
			                               "remove setting host=%s host/unlinked" % keys["c"], "ok"),
			         lambda: b_says_unlinked(False))
			got = b_reads("e3l")
			if got != "ok host 3":
				raise failed("e3: linked again by the estate, B read C's setting as %r, not 3" % got)
			print("livecheck: e3: C unlinked by the estate, at A, was asked nothing by B and listed "
			      "unlinked there; linked again at A, B took C's new setting")

			# f: pieces moved off a gone keeper, sec 601.
			logs = {k: os.path.join(scratch, "log-" + k) for k in ("a", "b", "c")}
			small = ["--log-segment=4096"]
			a_args = ["--udp-port=" + port_a]

			def up(who, tag, rules=()):
				args = {"a": a_args, "b": b_args, "c": c_args}[who]
				return daemon(run, tag, dirs[who], socks[who],
				              extra=args + small + ["--log-rule=" + r for r in rules],
				              log_dir=logs[who])

			def b_round(tag, others, rules=(), wait=ROUND_END_RE):
				"""B's first round with `others` up, each through its own round
				first; the match of `wait` in B's log."""
				ds = []
				try:
					for who in others:
						ds.append(up(who, tag + who))
						ds[-1].wait_for(ROUND_END_RE, who.upper() + "'s round")
					b = up("b", tag + "b", rules)
					try:
						return b.wait_for(wait, tag)
					finally:
						b.stop()
				finally:
					for d in ds:
						d.stop()

			def packed(d):
				return [n for n in (os.listdir(d) if os.path.isdir(d) else [])
				        if n.endswith(".log.zst")]

			def closed(d):
				return [n for n in (os.listdir(d) if os.path.isdir(d) else [])
				        if n.endswith(".log") and n.count(".") >= 3]

			a = up("a", "af-set")
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				expect(socks["a"], "f", "set setting estate archive/erasure 1+1", "ok")
			finally:
				a.stop()
			f_runs = 0
			while not closed(logs["b"]) and not packed(logs["b"]):
				f_runs += 1
				if f_runs > 8:
					raise failed("f: eight runs and B closed no segment")
				b_round("f%d" % f_runs, ("a", "c"))
			time.sleep(11)
			b_round("f-pack", ("a", "c"), ["archive * count 0"], OWN_ARCHIVED_RE)
			archive = os.path.join(logs["b"], "archive")
			fossils = packed(archive)
			if not fossils:
				raise failed("f: B archived none of its segments")
			# CUT, PLACED AND COUNTED: a round to cut and push, one to count.
			b_round("f-cut", ("a", "c"))
			b_round("f-count", ("a", "c"), wait=COUNTED_RE)

			def placements():
				"""Each of B's cut records, as (id hex, [keeper hex, ...])."""
				d = os.path.join(archive, "pieces")
				out = []
				for n in sorted(os.listdir(d)):
					if n.endswith(".cut"):
						with open(os.path.join(d, n), "rb") as f:
							rec = f.read()
						k, m = rec[33], rec[34]
						out.append((n[:64], [rec[35 + 32 * i:67 + 32 * i].hex()
						                     for i in range(k + m)]))
				return out

			def who(key):
				return "b" if key == keys["b"] else "c" if key == keys["c"] else "a"

			before = placements()
			if len(before) != len(fossils):
				raise failed("f: %d fossil(s) and %d cut record(s)" % (len(fossils), len(before)))
			# THE GONE ONE: a keeper other than B, C where it keeps any.
			kept_by = {w for _, ks in before for w in map(who, ks)} - {"b"}
			gone = "c" if "c" in kept_by else "a"
			others = tuple(w for w in ("a", "c") if w != gone)
			a = up("a", "af-gone")
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				expect(socks["a"], "f", "set setting estate archive/gone 3s", "ok")
			finally:
				a.stop()
			# B HEARS THE SETTING with every host up, then the keeper goes.
			b_round("f-hear", ("a", "c"))
			time.sleep(4)
			got = b_round("f-move", others, wait=COUNTED_RE)
			after = placements()
			moved = [(i, n) for (i, ks0), (_, ks1) in zip(before, after)
			         for n, (k0, k1) in enumerate(zip(ks0, ks1)) if k0 != k1]
			want = sum(1 for _, ks in before for k in ks if who(k) == gone)
			if int(got.group(5)) != want or len(moved) != want or any(
			        who(k) == gone for _, ks in after for k in ks):
				raise failed("f: %s keeps %d piece(s); B moved %s, its records moved %d, and "
				             "%s still keeps %d" % (gone.upper(), want, got.group(5),
				                                    len(moved), gone.upper(),
				                                    sum(1 for _, ks in after for k in ks
				                                        if who(k) == gone)))
			# AND THE NEW KEEPER HOLDS EACH, under its name.
			for fid, n in moved:
				keeper = who(dict(after)[fid][n])
				path = os.path.join(logs[keeper], "archive", "pieces", "%s.%d.piece" % (fid, n))
				if not os.path.isfile(path):
					raise failed("f: piece %d of %.8s moved to %s, which does not hold it"
					             % (n, fid, keeper.upper()))
			print("livecheck: f: %s gone, B moved its %d piece(s) to the host keeping none"
			      % (gone.upper(), want))

			# g: the gone keeper back, its moved pieces released, sec 602.
			stale = [os.path.join(logs[gone], "archive", "pieces", "%s.%d.piece" % (fid, n))
			         for fid, n in moved]
			if not all(os.path.isfile(p) for p in stale):
				raise failed("g: %s does not hold the pieces moved off it to begin with"
				             % gone.upper())
			b_round("g", ("a", "c"))
			if any(os.path.isfile(p) for p in stale):
				raise failed("g: back, %s still holds %d of the %d piece(s) moved off it"
				             % (gone.upper(), sum(map(os.path.isfile, stale)), len(stale)))
			print("livecheck: g: %s back, it let go of the %d piece(s) B released"
			      % (gone.upper(), len(stale)))

			# h: the routing manifest, signed by the root and taken by a
			# member, sec 611.
			def routing(who):
				reply = ask(socks[who], "get routing")
				return reply.split() if reply.startswith("ok ") else [reply]

			entry_c = "127.0.0.1:%s:" % port_c
			a = up("a", "ah1")
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				got = routing("a")
				if len(got) < 5 or not got[1].isdigit() or entry_c + "100" not in got[4:]:
					raise failed("h: A's routing manifest is %r, without C at metric 100"
					             % (got,))
				first = int(got[1])
			finally:
				a.stop()
			c = up("c", "ch")
			try:
				c.wait_for(ROUND_END_RE, "C's round")
				expect(socks["c"], "h", "set setting host net/metric 7", "ok")
			finally:
				c.stop()
			# C AGAIN, so its round carries the setting to A; then A signs.
			b_round("h2", ("a", "c"))
			# A FIRST: its round applies C's setting and signs; then B's asks.
			a = up("a", "ah3")
			b = None
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				b = up("b", "bh3")
				b.wait_for(ROUND_END_RE, "B's round")
				got = routing("b")
				if len(got) < 5 or not got[1].isdigit() or int(got[1]) <= first \
				   or entry_c + "7" not in got[4:]:
					raise failed("h: B holds %r, not a generation past %d with C at metric 7"
					             % (got, first))
			finally:
				if b:
					b.stop()
				a.stop()
			print("livecheck: h: A signed the routing manifest at generation %d, and B took "
			      "generation %s with C's metric from a peer" % (first, got[1]))

			# i: who holds a setting, sec 811.
			def holders(tag):
				"""B's answer: its version, and each device's HELD by host key."""
				reply = ask(socks["b"], "list setting-holders holders/x")
				words = reply.split()
				if len(words) < 5 or words[0] != "ok" or not words[1].isdigit():
					raise failed("%s: B's list setting-holders answered %r" % (tag, reply))
				holding = {}
				for item in words[5:]:
					host, version, at = item.split(",")
					holding[host] = (int(version), int(at))
				return int(words[1]), holding

			def rounds(d):
				return len(ROUND_END_RE.findall(d.log()))

			a = up("a", "ai")
			c = b = None
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				a_host = ask(socks["a"], "get identity").split()[1]
				expect(socks["a"], "i", "set setting estate holders/x 1", "ok")
				c = up("c", "ci")
				c.wait_for(ROUND_END_RE, "C's round")
				c_host = ask(socks["c"], "get identity").split()[1]
				b = up("b", "bi")
				b.wait_for(ROUND_END_RE, "B's round")
				first, holding = holders("i")
				if not first or holding.get(a_host, (0, 0))[0] != first \
				   or holding.get(c_host, (0, 0))[0] != first or not holding[c_host][1]:
					raise failed("i: B lists %r at version %d, not A and C holding it"
					             % (holding, first))
				c.stop()
				c = None
				expect(socks["a"], "i2", "set setting estate holders/x 2", "ok")
				seen = rounds(b)
				until = time.monotonic() + 150.0
				while rounds(b) <= seen:
					if time.monotonic() > until or live_trim.left() < 1.0:
						raise failed("i: B ran no round after C stopped")
					time.sleep(0.5)
				second, holding2 = holders("i2")
				if second <= first or holding2.get(a_host, (0, 0))[0] != second \
				   or holding2.get(c_host, (1, 0))[0] != 0 or holding2[c_host][1] != holding[c_host][1]:
					raise failed("i: B lists %r at version %d, not A at it and C behind, "
					             "heard at %d" % (holding2, second, holding[c_host][1]))
			finally:
				for d in (b, c, a):
					if d:
						d.stop()
			print("livecheck: i: B saw A and C hold version %d; with C stopped, A holds %d "
			      "and C, last heard at %d, reads 0" % (first, second, holding[c_host][1]))

			# j: a host's records, sec 814.
			def records(who):
				# THIS SCRIPT'S ALONE: the first page of every record held ends before
				# B's where B's key sorts after A's, as it does every other run.
				reply = ask(socks[who], "list record under seen/")
				if not reply.startswith("ok "):
					raise failed("j: %s's list record answered %r" % (who.upper(), reply))
				return reply.split()[4:]

			a = up("a", "aj")
			c = b = None
			try:
				a.wait_for(ROUND_END_RE, "A's round")
				c = up("c", "cj")
				c.wait_for(ROUND_END_RE, "C's round")
				b = up("b", "bj")
				b.wait_for(ROUND_END_RE, "B's first round")
				b_host = ask(socks["b"], "get identity").split()[1]
				expect(socks["b"], "j", "add record seen/wlan0/aa-bb station%20one", "ok")
				until = time.monotonic() + 150.0
				want = b_host + ",seen/wlan0/aa-bb,"
				while not (any(r.startswith(want) for r in records("a"))
				           and any(r.startswith(want) for r in records("c"))):
					if time.monotonic() > until or live_trim.left() < 1.0:
						raise failed("j: B's record did not reach A and C: A %r, C %r"
						             % (records("a"), records("c")))
					time.sleep(0.5)
				# WHO IS RESPONSIBLE, sec 820: one answer on every host.
				answers = {}
				for who in ("a", "b", "c"):
					reply = ask(socks[who], "list responsible job/1")
					words = reply.split()
					if len(words) < 5 or words[0] != "ok":
						raise failed("j: %s's list responsible answered %r" % (who.upper(), reply))
					answers[who] = words[5:]
				if len(answers["a"]) != 3 or answers["a"] != answers["b"] \
				   or answers["a"] != answers["c"]:
					raise failed("j: who is responsible differs between hosts: %r" % answers)
				# A WATCHER TOLD, sec 821: B's stream record reaches C's
				# subscriber as an event, not a poll.
				watcher = subscriber(socks["c"], "j")
				try:
					if not watcher.first.startswith("ok"):
						raise failed("j: C's get events answered %r" % watcher.first)
					# A WRITES IT: C reaches A at its address; B, which only
					# pulls, has none C could ask.
					reply = ask(socks["a"], "add stream monitor 0102")
					if not reply.startswith("ok"):
						raise failed("j: A's add stream answered %r" % reply)
					until = time.monotonic() + 60.0
					told = False
					while not told:
						reply = ask(socks["c"], "fetch stream monitor")
						if not reply.startswith("ok"):
							raise failed("j: C's fetch stream answered %r" % reply)
						deadline = time.monotonic() + 5.0
						while time.monotonic() < deadline and not told:
							try:
								told = watcher.line() == "event stream " + "monitor".encode().hex()
							except failed:
								break
						if not told and (time.monotonic() > until or live_trim.left() < 1.0):
							raise failed("j: C's subscriber was not told of A's stream record; "
							             "C lists %r, A lists %r"
							             % (ask(socks["c"], "list stream monitor"),
							                ask(socks["a"], "list stream monitor")))
				finally:
					watcher.close()
			finally:
				for d in (b, c, a):
					if d:
						d.stop()
			print("livecheck: j: B's record, pushed in B's round, listed by A and C under "
			      "B's host; all three name the same hosts responsible for one key, in order; "
			      "A's stream record reached C's subscriber as an event")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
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
	print("livecheck: siblings reached one another by pairing and address")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
