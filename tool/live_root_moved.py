#!/usr/bin/env python3
"""The machine that let another in gets a new address, sec 2240.

    python3 tool/live_root_moved.py PATH_TO_FUZZNETD

A home's NAS founds the estate and lets two in: a desk that serves no port, so that it only
asks, and a laptop that serves one. Neither has said an address of its own; each is in a
network namespace. Then the NAS's address changes under it, as its router's DHCP does.

    a  both joined, and what is set at the NAS reaches each
    b  the NAS at another address, its daemon running on: what is set there reaches both within
       two rounds, with nobody typing anything. The desk, which nobody can say hello to, looks
       for it on the network
    c  the NAS's `net/address` is the new one at both, and their lists of hosts give it
       and the NAS moved once more is found by the first look
    d  what the desk writes with the NAS out of reach is asked round for a minute or so and no
       longer: of the rounds after that none is for the change it missed. It was every ten
       seconds for as long as the NAS was off, and no timed round came
    e  `net/discovery` off at the desk, and the NAS moved again: the desk does not look

In network namespaces of its own, made by an ordinary user (`unshare -Urnm`): nothing of this
machine's network is touched, and all of it goes with the script. Where that is not to be had
it says so and passes nothing: exit 0, "skipped".

Every wait ends: 760 s for the whole, less for each. Daemons are ended by the script and die
with it.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 760.0
WHO = ("nas", "desk", "laptop")
PORT = 39870
MOVED_S = 150.0
LOOKED = "looked for on this network"


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def world():
	"""One home network, 192.0.2.0/24: the NAS 10, the desk 20, the laptop 30."""
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip addr add 192.0.2.1/24 dev pub", "ip link set pub up", "ip link set lo up")
	for i, n in enumerate(WHO):
		sh("ip netns add " + n, "ip link add p%s type veth peer name eth0 netns %s" % (n, n), "ip link set p%s master pub up" % n,
		   "ip -n %s link set lo up" % n, "ip -n %s addr add 192.0.2.%d/24 dev eth0" % (n, 10 * (i + 1)),
		   "ip -n %s link set eth0 up" % n)


def main(argv):
	if len(argv) != 2:
		print("usage: live_root_moved.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if "FZN_LIVE_ROOT_MOVED_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made:
			print("livecheck: live_root_moved: no network namespace can be made here by this user (skipped)")
			return 0
		os.environ["FZN_LIVE_ROOT_MOVED_IN"] = "1"
		live_trim.leave_nothing()
		os.execvp("unshare", ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
		                      os.path.abspath(__file__), os.path.abspath(argv[1])])
	started = {}

	class run:
		pass

	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in WHO}

		def until(what, test, within):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.2)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def reaches(phase, value, within):
			began = time.monotonic()
			does("nas", "set setting estate app/word " + value)
			took = {}
			for who in ("laptop", "desk"):
				until("%s: `%s` set at the NAS reached the %s" % (phase, value, who),
				      lambda: value in ask(socks[who], "get setting estate app/word"), within)
				took[who] = time.monotonic() - began
			return "the laptop in %.1f s, the desk in %.1f s" % (took["laptop"], took["desk"])

		def moves(old, new):
			sh("ip -n nas addr del 192.0.2.%d/24 dev eth0" % old, "ip -n nas addr add 192.0.2.%d/24 dev eth0" % new)
			does("nas", "set setting host net/address 192.0.2.%d %d" % (new, PORT))

		try:
			world()
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "moved-" + who
				dirs = os.path.join(scratch, who)
				os.mkdir(dirs)
				# IN ITS OWN NAMESPACE: the program the daemon is started as.
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, os.path.abspath(argv[1])))
				os.chmod(path, 0o700)
				run.fuzznetd = path
				started[who] = daemon(run, who, dirs, socks[who], extra=[] if who == "desk" else ["--udp-port=%d" % PORT])
				until("%s: up" % who, lambda: ask(socks[who], "status").startswith("ok "), 30.0)
			nas, desk = (does(w, "get identity").split()[1] for w in ("nas", "desk"))
			does("nas", "set setting host net/address 192.0.2.10 %d" % PORT)
			for who in WHO[1:]:
				key = does(who, "get prekey").split()[1]
				card = does("nas", "add peer %s delegable" % key).split()
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card[1] + "\n")
				does(who, "add join %s 192.0.2.10 %d" % (path, PORT))
			print("livecheck: a: both let in, and what is set at the NAS reached %s" % reaches("a", "first", 90.0), flush=True)

			# SETTLED: the NAS has heard the laptop, and a way is kept long enough to be another's.
			until("a: the NAS had a round with the laptop", lambda: "a round with 1 peer(s)" in started["nas"].log(), 150.0)
			moves(10, 77)
			print("livecheck: b: the NAS at another address, and what is set there reached %s" % reaches("b", "second", MOVED_S),
			      flush=True)
			if LOOKED not in started["desk"].log():
				raise failed("b: the desk never said that it looked for the NAS")
			for who in WHO[1:]:
				until("c: the NAS's new address was read at the %s" % who,
				      lambda: "192.0.2.77" in ask(socks[who], "get setting host=%s net/address" % nas), 60.0)
				until("c: the %s's list of hosts gave it" % who, lambda: "192.0.2.77" in ask(socks[who], "list sibling"), 60.0)
			print("livecheck: c: both have the NAS's new address, and give it", flush=True)

			# AND ONCE MORE, from a way that is itself the last heard one: found by the first look, or
			# what was found was not where it was asked next.
			moves(77, 79)
			print("livecheck: c: at a third address, and what is set there reached %s" % reaches("c", "fourth", 110.0), flush=True)

			# A TIMED ROUND FIRST that the NAS answers: a change is asked round for again only where
			# its host answered lately, and just found it may have missed an ask.
			whole = lambda: started["desk"].log().count("a round's end")
			had = whole()
			until("d: the desk had a timed round with the NAS", lambda: whole() > had, 100.0)
			sh("ip -n nas link set eth0 down")
			does("desk", "set setting host app/word third")
			does("desk", "add object lamp on off")
			time.sleep(75.0)
			soon = lambda: started["desk"].log().count("asking again soon")
			rounds = lambda: started["desk"].log().count("a round with 1 peer(s)")
			before, had = soon(), rounds()
			time.sleep(65.0)
			if soon() != before or rounds() - had > 2:
				raise failed("d: with the NAS off for over a minute the desk still asked for its change, %d time(s) in 65 s, "
				             "in %d round(s)" % (soon() - before, rounds() - had))
			print("livecheck: d: with the NAS off the desk's rounds are its timed ones, %d in 65 s" % (rounds() - had), flush=True)
			sh("ip -n nas link set eth0 up")
			until("d: the desk reached the NAS that is back", lambda: "third" in ask(socks["nas"], "get setting host=%s app/word" % desk), 100.0)

			does("desk", "set setting host net/discovery off")
			before = started["desk"].log().count(LOOKED)
			gone = lambda: started["desk"].log().count(" did not answer; ")
			silent = gone()
			moves(79, 78)
			until("e: the desk's round went unanswered",
			      lambda: gone() > silent + 1, 200.0)
			time.sleep(3.0)
			if started["desk"].log().count(LOOKED) != before:
				raise failed("e: the desk looked for the NAS with `net/discovery` off")
			print("livecheck: e: with `net/discovery` off the desk asked nobody but where the NAS was", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				print("livecheck: --- %s\n%s" % (who, "\n".join(re.sub(r"^", "    ", l) for l in d.log().split("\n")[-40:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a machine that let another in is found at its new address")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
