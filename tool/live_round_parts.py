#!/usr/bin/env python3
"""A round's parts said, its waits apart from its own work: sec 2108.

Four stores over loopback: R a root and three members joined to it, each
pulling from R (`--root-at`) and setting its address, rounds of 3 s. M2 answers
a reconciliation's digest 1500 ms late (FZN_TUNE_RECONCILE_LATE_MS, the fault
build's), so its siblings' reconciliation waits for it in turn each round.
Run against `make fuzznetd-faults`' daemon.

    a  every round's parts, at M0 and M1, add up to the round's own time
       ("a round's end, N ms"), within 50 ms and 2 per cent: no part of a
       round goes unnamed
    b  M0's rounds name M2's lateness as reconciliation's wait, not its own
       work: in each of its last rounds that waited 1200 ms or more on it,
       reconciliation's own time stays under 700 ms

Against a daemon that drops the wait between two steps, a fails; against one
that counts a step's waits in turn as its own work, b fails -- at 300 hosts
the second read as 11 to 14 s of reconciliation's own work a round.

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

live_trim.DEADLINE = time.monotonic() + 240.0

ROUND_S = "3"
LATE_MS = 1500
# ROUNDS LOOKED AT once every member has asked M2.
ROUNDS = 6
PARTS_RE = re.compile(r"a round's parts, (\d+) ms: ([^\n]*)")
PART_RE = re.compile(r"([a-z-]+) (\d+)\+(\d+)")
REST_RE = re.compile(r"(\d+) ms the rest$")
LATE_SAID = "answered %d ms late" % LATE_MS


def answering(sock):
	try:
		return ask(sock, "status").startswith("ok ")
	except OSError:
		return False


def parts_of(text):
	"""Each round's parts: (total, {step: (own, waited)}, rest)."""
	out = []
	for m in PARTS_RE.finditer(text):
		rest = REST_RE.search(m.group(2))
		out.append((int(m.group(1)), {n: (int(o), int(w)) for n, o, w in PART_RE.findall(m.group(2))},
		            int(rest.group(1)) if rest else 0))
	return out


def main(argv):
	if len(argv) != 2:
		print("usage: live_round_parts.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	who = ["r", "m0", "m1", "m2"]
	base = free_slot(36000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}
		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in who[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				extra = ["--udp-port=%d" % port[k]]
				if k != "r":
					extra += ["--root-at", "127.0.0.1", str(port["r"])]
				# M2 ALONE ANSWERS LATE: the knob is read from its environment.
				if k == "m2":
					os.environ["FZN_TUNE_RECONCILE_LATE_MS"] = str(LATE_MS)
				try:
					started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)
				finally:
					os.environ.pop("FZN_TUNE_RECONCILE_LATE_MS", None)
			for k in who:
				until = time.monotonic() + 120.0
				while not answering(socks[k]):
					if time.monotonic() > until:
						raise failed("%s: not answering" % k)
					time.sleep(0.2)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")

			# THE LATENESS FIRST SEEN, then ROUNDS of M0's own after it.
			until = time.monotonic() + 150.0
			while LATE_SAID not in started["m2"].log():
				if time.monotonic() > until:
					raise failed("m2 never answered a digest late: is this the fault build?")
				time.sleep(1.0)
			mark = {k: len(started[k].log()) for k in ("m0", "m1")}
			while len(parts_of(started["m0"].log()[mark["m0"]:])) < ROUNDS:
				if time.monotonic() > until:
					raise failed("m0 said %d round(s) of parts in %.0f s"
					             % (len(parts_of(started["m0"].log()[mark["m0"]:])), 150.0))
				time.sleep(1.0)

			# a: the parts add up to the round.
			worst = 0
			for k in ("m0", "m1"):
				for total, parts, rest in parts_of(started[k].log()[mark[k]:]):
					named = sum(o + w for o, w in parts.values()) + rest
					off = abs(total - named)
					worst = max(worst, off)
					if off > 50 + total * 0.02:
						raise failed("a: %s: a round of %d ms named %d ms in its parts: %r"
						             % (k, total, named, parts))
			print("livecheck: a: every round's parts at m0 and m1 add up to its time, %d ms off at most"
			      % worst)

			# b: M2's lateness, reconciliation's wait.
			rounds = parts_of(started["m0"].log()[mark["m0"]:])
			waited = [(total, parts) for total, parts, _ in rounds
			          if parts.get("reconcile", (0, 0))[1] >= LATE_MS - 300]
			if len(waited) < ROUNDS // 2:
				raise failed("b: of m0's %d rounds, %d named reconciliation's wait for m2's %d ms: %r"
				             % (len(rounds), len(waited), LATE_MS,
				                [p.get("reconcile") for _, p, _ in rounds]))
			for total, parts in waited:
				own = parts["reconcile"][0]
				if own >= 700:
					raise failed("b: a round of %d ms that waited on m2 named reconciliation's own "
					             "work %d ms: its wait in turn counted as work" % (total, own))
			print("livecheck: b: %d of m0's %d rounds named m2's lateness as reconciliation's wait, "
			      "%d-%d ms, its own work %d ms at most"
			      % (len(waited), len(rounds), min(p["reconcile"][1] for _, p in waited),
			         max(p["reconcile"][1] for _, p in waited), max(p["reconcile"][0] for _, p in waited)))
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
	print("livecheck: a round's parts said, its waits apart from its own work")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
