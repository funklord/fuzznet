#!/usr/bin/env python3
"""An estate's round by sums, and its root's host in turns: sec 2075.

Twelve stores over loopback: R a root and eleven members joined to it, each
pulling from R (`--root-at`) and setting its address, rounds of 3 s and turns
of three siblings (FZN_TUNE_SIBLINGS_A_ROUND), so each member's ten siblings
take four turns. Run against `make fuzznetd-faults`' daemon.

    a  every member comes to ask each of its siblings
    b  over twelve of each member's rounds, the estate standing still: what
       the journal and the members cost a member a round, which named every
       stream and every member each time (sec 2067), is bounded by
       SUMS_KIB; and the root's host, asked by every member every round, is
       asked about as often as a sibling -- in its turn, about one round in
       four here
    c  every member but one stopped: the one left reaches nothing but the
       root's host, and asks it every round
    d  the members' first turns of the root's host, all begun together, are set
       apart by their keys: not the same number of rounds on for each (sec 2141)

Against a daemon whose exchanges name everything, or whose members ask the
root's host every round, phase b fails.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0

MEMBERS = 11
NAMED = "named this program's machine"
ROUND_S = "3"
TURN = "3"
WINDOW_ROUNDS = 12
# KiB a member a round of the journal and the members together, standing
# still: sums, and a bucket now and then. 3.0 measured 2026-12-31 on a machine
# at load 160, once what a start sends is over; 12.0 allowed for that burst.
SUMS_KIB = 6.0
# THE ROOT'S HOST ASKED against a sibling, by requests on its leg: asked every
# round it is asked about three times as often as a sibling in turns of three
# among ten; in its turn, about as often.
ROOT_RATIO = 2.0
ASKED_RE = re.compile(r"a sibling in this round's turn: 127\.0\.0\.1 port (\d+)")
ROUND_END_RE = re.compile(r"a round's end, \d+ ms")
FIRST_TURN_RE = re.compile(r"the root's host asked next in (\d+) round\(s\) by this host's key")
ROOT_ASKED = "the root's host asked this round"
ROOT_RESTS = "the root's host rests this round"


def answering(sock):
	"""Whether the daemon answers yet: a socket bound and not yet listened on
	refuses the connection."""
	try:
		return ask(sock, "status").startswith("ok ")
	except OSError:
		return False


def transfer(sock):
	"""Bytes up and down by family, from `get transfer` (sec 685)."""
	words = ask(sock, "get transfer").split()
	out = {}
	if words and words[0] == "ok":
		for row in words[1:]:
			parts = row.split(",")
			if len(parts) == 3:
				out[parts[0]] = int(parts[1]) + int(parts[2])
	return out


def asked_by_port(sock):
	"""Requests asked on each leg, by its port, from `list leg` (sec 631),
	every page: `ok TOTAL UNMEASURED FROM HOST:PORT,LATENCY,LOSS,OBS,AGE,ASKED,...`."""
	out, at = {}, 0
	while True:
		words = ask(sock, "list leg %d" % at).split()
		if len(words) < 4 or words[0] != "ok":
			return out
		rows = words[4:]
		for row in rows:
			parts = row.split(",")
			if len(parts) >= 6 and ":" in parts[0]:
				port = int(parts[0].rsplit(":", 1)[1])
				out[port] = out.get(port, 0) + int(parts[5])
		at += len(rows)
		if not rows or at >= int(words[1]):
			return out


def main(argv):
	if len(argv) != 2:
		print("usage: live_estate_sums.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	os.environ["FZN_TUNE_SIBLINGS_A_ROUND"] = TURN
	who = ["r"] + ["m%02d" % i for i in range(MEMBERS)]
	members = who[1:]
	base = free_slot(36000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}
		keys = {}

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			# A MACHINE OF ITS OWN each: programs of one tell all, over some minutes, whom they heard on it.
			os.environ["FZN_MACHINE_ID"] = "sums-" + k
			started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)

		def asked(k):
			return {int(p) for p in ASKED_RE.findall(started[k].log())}

		def rounds(k):
			return len(ROUND_END_RE.findall(started[k].log()))

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in members:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
			for k in who:
				# A START ON A LOADED MACHINE, the NAS at load 150 among others.
				until = time.monotonic() + 120.0
				while not answering(socks[k]):
					if time.monotonic() > until:
						raise failed("%s: not answering" % k)
					time.sleep(0.2)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")

			# a: each member's turns come round its ten siblings.
			began = time.monotonic()
			until = began + 300.0
			while True:
				short = {k: sorted({port[m] for m in members if m != k} - asked(k)) for k in members}
				short = {k: v for k, v in short.items() if v}
				if not short:
					break
				if time.monotonic() > until:
					raise failed("a: after %.0f s, members not yet asking all ten siblings: %s"
					             % (time.monotonic() - began,
					                ", ".join("%s never %s" % kv for kv in sorted(short.items()))))
				time.sleep(1.0)
			print("livecheck: a: each of %d members asked all %d siblings in turns of %s, in %.0f s"
			      % (MEMBERS, MEMBERS - 1, TURN, time.monotonic() - began))

			# b: standing still, over twelve rounds of every member's.
			# EACH HOST NAMES ITS MACHINE a minute after its start, and that goes to all, once: what is
			# measured begins when all have, and nobody has had a record of another's for a while.
			until = time.monotonic() + 300.0
			quiet, had = time.monotonic(), None
			while time.monotonic() - quiet < 15.0:
				if time.monotonic() > until:
					raise failed("b: records moved still 300 s after every member had asked every other")
				now = {k: started[k].log().count(" record(s) from ") for k in who}
				if now != had or not all(NAMED in started[k].log() for k in who):
					quiet, had = time.monotonic(), now
				time.sleep(1.0)
			x0 = {k: transfer(socks[k]) for k in members}
			j0 = {k: asked_by_port(socks[k]) for k in members}
			r0 = {k: rounds(k) for k in members}
			until = time.monotonic() + 40 * float(ROUND_S) + 60.0
			while any(rounds(k) - r0[k] < WINDOW_ROUNDS for k in members):
				if time.monotonic() > until:
					raise failed("b: members did not run %d rounds: %r"
					             % (WINDOW_ROUNDS, {k: rounds(k) - r0[k] for k in members}))
				time.sleep(1.0)
			x1 = {k: transfer(socks[k]) for k in members}
			j1 = {k: asked_by_port(socks[k]) for k in members}
			costs, ratios = {}, {}
			for k in members:
				n = max(1, rounds(k) - r0[k])
				moved = sum(x1[k].get(f, 0) - x0[k].get(f, 0) for f in ("journal", "members"))
				costs[k] = moved / 1024.0 / n
				to_root = j1[k].get(port["r"], 0) - j0[k].get(port["r"], 0)
				siblings = [j1[k].get(port[m], 0) - j0[k].get(port[m], 0) for m in members if m != k]
				mean = sum(siblings) / float(len(siblings))
				ratios[k] = to_root / mean if mean > 0 else float(to_root)
			worst = max(costs.values())
			print("livecheck: b: the journal and the members, KiB a member a round: median %.1f, max %.1f "
			      "(bound %.1f)" % (sorted(costs.values())[len(costs) // 2], worst, SUMS_KIB))
			ratio = sorted(ratios.values())[len(ratios) // 2]
			print("livecheck: b: the root's host asked against a sibling, by requests: median %.1f, "
			      "max %.1f (bound %.1f)" % (ratio, max(ratios.values()), ROOT_RATIO))
			if worst > SUMS_KIB:
				raise failed("b: the journal and the members cost a member %.1f KiB a round, past %.1f: "
				             "an exchange names everything still" % (worst, SUMS_KIB))
			if ratio > ROOT_RATIO:
				raise failed("b: the root's host was asked %.1f times as often as a sibling, past %.1f: "
				             "asked every round still" % (ratio, ROOT_RATIO))

			# c: one member left beside the root's host.
			left = members[0]
			for k in members[1:]:
				started[k].stop()
			# SIX OF ITS OWN ROUNDS, NOT EIGHTEEN SECONDS: the root's host
			# rests while a sibling answered within FZND_ROOT_REST_ROUNDS
			# rounds begun, and a round asking ten silent siblings runs
			# longer than its 3 s on a loaded machine -- a fixed sleep there
			# left m00 still in that window, resting rightly, in one run of
			# four beside other work. Counted by the line each round's start
			# says of the root's host, asked or resting.
			began = time.monotonic()
			mark = len(started[left].log())
			until = began + 60 * float(ROUND_S)
			while True:
				said = started[left].log()[mark:]
				if said.count(ROOT_ASKED) + said.count(ROOT_RESTS) >= 6:
					break
				if time.monotonic() > until:
					raise failed("c: %s began %d rounds alone in %.0f s"
					             % (left, said.count(ROOT_ASKED) + said.count(ROOT_RESTS),
					                time.monotonic() - began))
				time.sleep(1.0)
			settled = time.monotonic() - began
			mark = len(started[left].log())
			while True:
				said = started[left].log()[mark:]
				asked_root, rested = said.count(ROOT_ASKED), said.count(ROOT_RESTS)
				if asked_root + rested >= 5:
					break
				if time.monotonic() > until:
					raise failed("c: %s began %d rounds alone after its first six"
					             % (left, asked_root + rested))
				time.sleep(1.0)
			# ASKED FOR WANT OF A SIBLING, not in a turn that came round.
			lonely = said.count(ROOT_ASKED + ": no sibling answered lately")
			if rested or lonely < asked_root:
				raise failed("c: alone with the root's host, %s asked it in %d of its last %d rounds, "
				             "%d for want of a sibling, and let it rest in %d"
				             % (left, asked_root, asked_root + rested, lonely, rested))
			print("livecheck: c: alone with the root's host, %s asked it in each of its last %d rounds, "
			      "after six rounds alone in %.0f s" % (left, asked_root, settled))

			# d: their first turns, as each said it once.
			first = {k: FIRST_TURN_RE.search(started[k].log()) for k in members}
			waits = {k: int(m.group(1)) for k, m in first.items() if m}
			if len(waits) != len(members) or len(set(waits.values())) < 2:
				raise failed("d: %d of %d members set their first turn of the root's host apart, by %s round(s)"
				             % (len(waits), len(members), sorted(waits.values())))
			print("livecheck: d: the members' first turns of the root's host came after %s rounds"
			      % sorted(waits.values()))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: an estate's rounds by sums, its root's host in turns")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
