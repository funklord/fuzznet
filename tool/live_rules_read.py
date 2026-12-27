#!/usr/bin/env python3
"""What an estate's size costs a host where nothing has changed: `make livecheck-faults`,
sec 2093.

Three machines of one estate, M1 its root, M2 and M3 joined, all three allowed everything
as an estate founded is (sec 1935).

    a  M1 runs M2's verbs twice a second for 20 s, nothing set meanwhile: M2 reads the
       estate's rules at most twice -- once a second, walking every setting twice, they
       were 64 per cent of a member's work at 300 hosts (sec 2075)
    b  M1 adds a rule: once M2 holds it, M2's next request served reads the rules again,
       finds the one rule, and says it found them standing every time before
    c  M2 sets 1500 settings of its own and reads each back as written: the settings'
       hashes are remembered (sec 2075) by input, and a memo answering by its slot alone
       reads some as another's
    d  a sibling's digest kept at M2 keeps positions on the streams of the estate's setters
       alone, of the three it names (sec 2066): a position a host for every sibling was the
       estate's square

    e  M3, asked nothing, between two of its rounds that nothing was set in: it walks
       every setting at most IDLE_WALKS times a minute, where the watchers of catalogs
       alone walked them every 3 s (sec 2141), three quarters of an idle member's work at
       300 hosts

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 700.0
WHO = ("m1", "m2", "m3")
LOOK = "list hostup"
READ_RE = re.compile(r"the estate's rules read: (\d+) rule\(s\) and \d+ member\(s\) of its groups reach this machine; "
                     r"read (\d+) time\(s\), and (\d+) time\(s\) found standing")
KEPT_RE = re.compile(r"a sibling's positions kept on (\d+) of the (\d+) estate stream\(s\) its digest named, "
                     r"those of the estate's (\d+) setter\(s\)")
WALKED_RE = re.compile(r"every setting walked (\d+) time\(s\) in the (\d+) ms since the round before")
MACHINES_AGAIN = "host(s) is on is read again"
MANY = 1500
IDLE_WALKS = 12.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_rules_read.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(29700, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end or live_trim.left() < 1.0:
					raise failed(what)
				time.sleep(0.25)

		def reads(who):
			return READ_RE.findall(started[who].log())

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "rules-read-" + who
				os.mkdir(dirs[who])
				if who == "m1":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("m1", "set setting host net/address 127.0.0.1 " + port["m1"])
			root = said("m1", "get identity").split()[2]
			for who in ("m2", "m3"):
				code = does("m1", "add invite delegable").split()[1]
				until("%s never asked to join" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			key = {k: said(k, "get identity").split()[1] for k in WHO}
			until("M1 never ran M2's verbs", lambda: said("m1", "rrpc line at %s %s" % (key["m2"], LOOK)).startswith("ok ok"))
			# THE ESTATE SETTLED: M2 has heard every machine, so nothing it holds moves in the window.
			until("M2 never knew the three machines", lambda: said("m2", "list machine").startswith("ok 3 "), 150.0)
			time.sleep(8.0)

			# a: nothing set, requests served.
			before = len(reads("m2"))
			end = time.monotonic() + 20.0
			asked = 0
			while time.monotonic() < end:
				if said("m1", "rrpc line at %s %s" % (key["m2"], LOOK)).startswith("ok ok"):
					asked += 1
				time.sleep(0.5)
			read = len(reads("m2")) - before
			if asked < 20 or read > 2:
				raise failed("a: M2 served %d of M1's requests in 20 s and read the estate's rules %d time(s)" % (asked, read))
			print("livecheck: a: M2 served %d requests in 20 s and read the estate's rules %d time(s)" % (asked, read))

			# b: a rule added, read once M2 holds it.
			r = subprocess.run([fuzznet, "rule-add", "--name", "fuzznet:" + key["m3"], "--value", "look",
			                    "--node-socket", socks["m1"]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("b: rule-add at M1 ended %d: %r" % (r.returncode, (r.stdout + r.stderr)[:300]))
			until("b: M2 never held M1's rule", lambda: said("m2", "list rule").split()[2] != "0", 60.0)
			before = len(reads("m2"))
			until("b: M2 read no rule after holding it",
			      lambda: said("m1", "rrpc line at %s %s" % (key["m2"], LOOK)).startswith("ok ok")
			      and any(int(n) >= 1 for n, _, _ in reads("m2")[before:]), 30.0)
			n, times, standing = [int(x) for x in [x for x in reads("m2")[before:] if int(x[0]) >= 1][0]]
			if standing < 10:
				raise failed("b: M2 found the rules standing %d time(s) over the %d requests served in a" % (standing, asked))
			print("livecheck: b: M2 read %d rule(s) once it held it; %d read(s) in all, %d found standing"
			      % (n, times, standing))

			# c: many settings, each read back as written.
			for i in range(MANY):
				does("m2", "set setting host x/m%04d v%d" % (i, i * 7))
			# HELD BY THE RATE OF WRITES (sec 1034) a while: each read again until it is there.
			wrong = list(range(MANY))
			end = time.monotonic() + 120.0
			while wrong and time.monotonic() < end and live_trim.left() > 30.0:
				wrong = [i for i in wrong if said("m2", "get setting host x/m%04d" % i) != "ok host v%d" % (i * 7)]
				if wrong:
					time.sleep(2.0)
			if wrong:
				raise failed("c: of %d settings M2 wrote, %d read back otherwise, the first x/m%04d as %r"
				             % (MANY, len(wrong), wrong[0], said("m2", "get setting host x/m%04d" % wrong[0])))
			print("livecheck: c: %d settings written at M2, each read back as written" % MANY)

			# d: positions kept for the estate's setters alone.
			until("d: M2 kept no sibling's digest naming all three",
			      lambda: any(int(named) >= 3 for _, named, _ in KEPT_RE.findall(started["m2"].log())), 90.0)
			kept, named, setters = [int(x) for x in [x for x in KEPT_RE.findall(started["m2"].log()) if int(x[1]) >= 3][-1]]
			if kept > setters or kept >= named:
				raise failed("d: M2 kept a sibling's positions on %d of the %d streams named, the estate having %d setter(s)"
				             % (kept, named, setters))
			print("livecheck: d: M2 kept a sibling's positions on %d of the %d streams named, for %d setter(s)"
			      % (kept, named, setters))

			# e: a host left alone. A minute's rounds, so three of them at the most.
			before = len(WALKED_RE.findall(started["m3"].log()))
			until("e: M3 ran no two rounds left alone",
			      lambda: len(WALKED_RE.findall(started["m3"].log())) >= before + 3, 220.0)
			idle = [int(n) * 60000.0 / max(1, int(ms)) for n, ms in WALKED_RE.findall(started["m3"].log())[before + 1:]
			        if int(ms) >= 20000]
			if not idle or min(idle) > IDLE_WALKS:
				raise failed("e: M3, left alone, walked every setting %s times a minute, past %.0f"
				             % (", ".join("%.1f" % v for v in idle) or "none measured", IDLE_WALKS))
			print("livecheck: e: M3, left alone, walked every setting %.1f times a minute (bound %.0f)"
			      % (min(idle), IDLE_WALKS))
			again = started["m3"].log().count(MACHINES_AGAIN)
			if not again:
				raise failed("e: M3 kept which machine each host is on from the first look, whatever moved since")
			print("livecheck: e: and read again which machine each host is on, %d time(s)" % again)
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the rules read on a change, the settings' hashes remembered whole, "
	      "and the siblings' positions for the setters alone (sec 2093)")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as e:
		print("livecheck: FAIL: %s" % e, file=sys.stderr)
		sys.exit(1)
