#!/usr/bin/env python3
"""A peer whose reconciliation, or a contact whose exchange, never ends, cut: sec 2130.

Three stores over loopback: R a root and two members, M0 and M1, each pulling from R and
setting its address, rounds of 3 s. M1 says every class of the estate's objects holds
four thousand million ids and gives its own from the first again without end (FZN_TUNE_RECONCILE_ENDLESS, the fault
build's), each answer in time. R and M0 give one peer 2 s of a round
(FZN_TUNE_RECONCILE_PEER_MS) rather than the two minutes built in.
C is a contact of R's that says more of its estate's records are to come, for ever
(FZN_TUNE_CONTACT_ENDLESS), and R gives a contact 2 s too (FZN_TUNE_OUTSIDER_TALK_MS).
Run against `make fuzznetd-faults`' daemon.

    a  M0 says it asks M1 no more this round, and goes on: five rounds end, none over 15 s
    b  a setting made at R meanwhile reaches M0
    c  R says it asks C no more, and goes on: five rounds end, none over 15 s, and C is left
       alone for ten times what it had, 20 s, then asked again (sec 2152)

Against a daemon that waits for the end, no round of M0's or R's ends once M1 is asked, and
a and c fail; M1, or C, then holds the whole estate still.

BOUNDED FROM INSIDE as live_round_parts.py is: one deadline, each daemon in its own process
group, and every daemon checked gone.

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
from live_round_parts import answering, parts_of  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0

ROUND_S = "3"
PEER_MS = "2000"
ROUNDS = 5
HELD_S = 10.0 * int(PEER_MS) / 1000.0
CUT_RE = re.compile(r"reconciliation with \S+ is not over after (\d+) ms and (\d+) ask\(s\)")

# MORE THAN A FEW ASKS, so what was cut is the listing without end.
CONTACT_CUT_RE = re.compile(r"a contact's exchange with \S+ is not over after its time and (\d{2,}) ask\(s\)")
KNOBS = {"r": ("FZN_TUNE_RECONCILE_PEER_MS", "FZN_TUNE_OUTSIDER_TALK_MS"), "m0": ("FZN_TUNE_RECONCILE_PEER_MS",),
         "m1": ("FZN_TUNE_RECONCILE_ENDLESS",), "c": ("FZN_TUNE_CONTACT_ENDLESS",)}


def main(argv):
	if len(argv) != 2:
		print("usage: live_round_cut.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	who = ["r", "m0", "m1", "c"]
	base = free_slot(38000, 64, 30, len(who))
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
			command(run, ["--fuzznet-dir=" + dirs["c"], "--new-root"], None)
			for k in who[1:3]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				extra = ["--udp-port=%d" % port[k]]
				if k in ("m0", "m1"):
					extra += ["--root-at", "127.0.0.1", str(port["r"])]
				for knob in KNOBS[k]:
					os.environ[knob] = "1" if knob.endswith("_ENDLESS") else PEER_MS
				try:
					started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)
				finally:
					for knob in KNOBS[k]:
						os.environ.pop(knob, None)
			for k in who:
				until = time.monotonic() + 60.0
				while not answering(socks[k]):
					if time.monotonic() > until:
						raise failed("%s: not answering" % k)
					time.sleep(0.2)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")

			until = time.monotonic() + 90.0
			while not CUT_RE.search(started["m0"].log()):
				if time.monotonic() > until:
					raise failed("a: m0 never said it asks m1 no more: %d round(s) of it ended"
					             % len(parts_of(started["m0"].log())))
				time.sleep(0.5)
			mark = len(started["m0"].log())
			expect(socks["r"], "r", "set setting estate cut/after yes", "ok")
			until = time.monotonic() + 90.0
			while len(parts_of(started["m0"].log()[mark:])) < ROUNDS:
				if time.monotonic() > until:
					raise failed("a: %d of m0's rounds ended in 90 s beside a peer without end"
					             % len(parts_of(started["m0"].log()[mark:])))
				time.sleep(0.5)
			took = [total for total, _, _ in parts_of(started["m0"].log()[mark:])]
			if max(took) > 15000:
				raise failed("a: m0's rounds beside a peer without end took %r ms" % took)
			cuts = CUT_RE.findall(started["m0"].log())
			print("livecheck: a: m1 asked no more after %s ms and %s asks; m0's next %d rounds took %d ms at most"
			      % (cuts[0][0], cuts[0][1], len(took), max(took)))

			until = time.monotonic() + 30.0
			while ask(socks["m0"], "get setting estate cut/after").split()[-1:] != ["yes"]:
				if time.monotonic() > until:
					raise failed("b: R's setting never reached m0: %r"
					             % ask(socks["m0"], "get setting estate cut/after"))
				time.sleep(0.5)
			print("livecheck: b: a setting made at R meanwhile reached m0")

			# c: C a contact of R's: asked by R, by its card, and granted at C.
			card = ask(socks["c"], "get card carol")
			said = ask(socks["r"], "add contact carol %s as rita" % card.split(" ", 1)[1])
			if not said.startswith("ok"):
				raise failed("c: r's add contact answered %r" % said)
			r_key = ask(socks["r"], "get identity").split()[2]
			until = time.monotonic() + 60.0
			while r_key not in ask(socks["c"], "list request"):
				if time.monotonic() > until:
					raise failed("c: c never had r's request")
				time.sleep(0.3)
			said = ask(socks["c"], "grant request %s rita" % r_key)
			if not said.startswith("ok"):
				raise failed("c: c's grant request answered %r" % said)
			until = time.monotonic() + 90.0
			while not CONTACT_CUT_RE.search(started["r"].log()):
				if time.monotonic() > until:
					raise failed("c: r never said it asks c no more")
				time.sleep(0.2)
			cut_at = time.monotonic()
			mark = len(started["r"].log())
			# ITS TIME ALONE FIRST, timed as the second cut comes: looked for after the
			# rounds below, it was as late as they are however soon it came.
			while len(CONTACT_CUT_RE.findall(started["r"].log())) < 2:
				if time.monotonic() > cut_at + 60.0:
					raise failed("c: c was never asked again once its time alone was up")
				time.sleep(0.2)
			alone = time.monotonic() - cut_at
			if alone < HELD_S:
				raise failed("c: a contact without end was asked again after %.1f s, not %.0f" % (alone, HELD_S))
			print("livecheck: c: left alone, it was asked again and cut again %.1f s after" % alone)
			until = time.monotonic() + 90.0
			while len(parts_of(started["r"].log()[mark:])) < ROUNDS:
				if time.monotonic() > until:
					raise failed("c: %d of r's rounds ended in 90 s beside a contact without end"
					             % len(parts_of(started["r"].log()[mark:])))
				time.sleep(0.5)
			took = [total for total, _, _ in parts_of(started["r"].log()[mark:])]
			if max(took) > 15000:
				raise failed("c: r's rounds beside a contact without end took %r ms" % took)
			print("livecheck: c: c asked no more after %s asks; r's next %d rounds took %d ms at most"
			      % (CONTACT_CUT_RE.search(started["r"].log()).group(1), len(took), max(took)))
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
	print("livecheck: a peer or a contact whose answers never end is cut, and the rounds go on")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
