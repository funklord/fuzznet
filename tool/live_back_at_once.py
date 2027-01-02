#!/usr/bin/env python3
"""What waits for somebody goes as soon as they, or whoever carries to them, are back, sec 2287.

    python3 tool/live_back_at_once.py FUZZNETD_WITH_FAULTS [PHASE...]

Every wait is the shipped one. Each phase has hosts of its own, and they run side by side.

    direct   B is off while A writes to them, until the quick tries are spent and a timed round
             has just gone by: B back, the line comes at once and not at the next round
    found    B has been off for two rounds as A writes to them, so nothing is even tried
    friend   no datagram passes between A and B, and C, a friend of both who relays, is off as A
             writes: C back, the line comes by them
    no       the same, and C says no the first time it is asked, as one does that was started again
             and that B has not said hello to yet, sec 2309
    carrier  C and D both relay between A and B; the one that carries is switched off, and the
             next line comes by the other

Every wait ends: 400 s for each phase. Daemons are ended by the script and die with it.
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

PHASES = {"direct": "ab", "found": "ab", "friend": "abc", "no": "abc", "carrier": "abcd"}
# AT MOST THIS LONG from being back to the line read: 50, 68 and 634 s before, 56 to 59 where C said no first, and 63 with
# the carrier found gone by a round alone.
WITHIN = {"direct": 20.0, "found": 20.0, "friend": 20.0, "no": 20.0, "carrier": 48.0}


def phase(fuzznetd, which):
	live_trim.DEADLINE = time.monotonic() + 400.0

	class run:
		pass

	run.fuzznetd = fuzznetd
	run.started = []
	who = PHASES[which]
	base = free_slot(50000, 4, 130, 4)
	port = {k: str(base + i) for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		mute = {k: os.path.join(scratch, "mute-" + k) for k in who}
		refuse = {k: os.path.join(scratch, "refuse-" + k) for k in who}
		up = {}
		starts = [0]

		def until(what, test, within=60.0):
			began = time.monotonic()
			while time.monotonic() - began < within:
				try:
					if test():
						return time.monotonic() - began
				except (OSError, IndexError):
					pass
				time.sleep(0.25)
			raise failed("%s: %s" % (which, what))

		def does(host, line):
			said = ask(socks[host], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s: %s" % (which, host, line, said))
			return said.strip()

		def key(host):
			return does(host, "get identity").split()[1]

		def start(host):
			os.environ["FZN_MACHINE_ID"] = "back-" + host
			os.environ["FZN_FAULT_MUTE_FILE"] = mute[host]
			os.environ["FZN_FAULT_REFUSE_FILE"] = refuse[host]
			starts[0] += 1
			up[host] = daemon(run, "%s-%d" % (host, starts[0]), dirs[host], socks[host],
			                  extra=["--udp-port=" + port[host]])
			until("%s never answered" % host, lambda: ask(socks[host], "get identity").startswith("ok"), 30.0)

		def write(word):
			starts[0] += 1
			does("a", "add message b out %032x %s" % (0xbac0 + starts[0], word))

		def came(word, within):
			return until("%s was not with B in %.0f s" % (word, within),
			             lambda: word in ask(socks["b"], "list message a"), within)

		try:
			for host in who:
				os.mkdir(dirs[host])
				os.environ["FZN_MACHINE_ID"] = "back-" + host
				command(run, ["--fuzznet-dir=" + dirs[host], "--new-root"], None)
				start(host)
				does(host, "set setting host net/address 127.0.0.1 " + port[host])
			for host in who[2:]:
				does(host, "set setting host relay/enabled 1")
			for one, other in (("a", "b"), ("a", "c"), ("b", "c"), ("a", "d"), ("b", "d")):
				if one not in who or other not in who:
					continue
				card = os.path.join(scratch, "card-" + other)
				with open(card, "w") as f:
					f.write(does(other, "get card " + other).split(" ", 1)[1])
				does(one, "add contact %s %s" % (other, card))
				mine = key(one)
				until("no request came", lambda: mine in ask(socks[other], "list request"))
				does(other, "grant request %s %s" % (mine, one))
				until("no device known", lambda: key(other) in ask(socks[one], "list device " + other), 90.0)
			write("first-word")
			came("first-word", 90.0)
			back = "b" if which in ("direct", "found") else "c"
			if which != "carrier":
				up[back].stop()
			if which in ("friend", "no", "carrier"):
				for host, other in (("a", "b"), ("b", "a")):
					with open(mute[host], "w") as f:
						f.write(port[other])
			if which == "carrier":
				write("second-word")
				came("second-word", 200.0)
				by = re.findall(r"carried to by a friend's host, (\w{8})", up["a"].log())[-1]
				time.sleep(3.0)
				up["c" if key("c").startswith(by) else "d"].stop()
				write("waiting-word")
			else:
				if which == "found":
					ended = up["a"].log().count("a round's end")
					until("A began no two rounds", lambda: up["a"].log().count("a round's end") > ended + 1, 200.0)
				write("waiting-word")
				time.sleep(85.0 if which == "direct" else 15.0 if which == "found" else 20.0)
				if which == "direct":
					ended = up["a"].log().count("a round's end")
					until("A began no round", lambda: up["a"].log().count("a round's end") > ended, 100.0)
				if which == "no":
					with open(refuse["c"], "w") as f:
						f.write("relay.carries\n")
				asked = up["a"].log().count("asked whether they carry")
				start(back)
				if which == "no":
					until("A never asked C", lambda: up["a"].log().count("asked whether they carry") > asked, 30.0)
					time.sleep(1.0)
					os.unlink(refuse["c"])
			print("livecheck: back at once, %s: the line came after %.1f s" % (which, came("waiting-word", WITHIN[which])), flush=True)
		finally:
			for d in up.values():
				d.stop()


def main(argv):
	if len(argv) < 2 or any(w not in PHASES for w in argv[2:]):
		print("usage: live_back_at_once.py PATH_TO_FUZZNETD_WITH_FAULTS [direct|found|friend|no|carrier]", file=sys.stderr)
		return 2
	if len(argv) == 3:
		try:
			phase(os.path.abspath(argv[1]), argv[2])
		except (failed, TimeoutError) as e:
			print("FAILED: %s" % e)
			return 1
		return 0
	each = [subprocess.Popen([sys.executable, os.path.abspath(__file__), argv[1], w]) for w in argv[2:] or PHASES]
	try:
		bad = [p for p in each if p.wait(timeout=420.0)]
	finally:
		for p in each:
			if p.poll() is None:
				p.terminate()
	if bad:
		return 1
	print("livecheck: whoever is back is sent what waits at once: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
