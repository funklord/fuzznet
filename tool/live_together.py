#!/usr/bin/env python3
"""Three hosts that meet, that all move at once, and that have two ways, secs 1914-1917.

    python3 tool/live_together.py FUZZNETD

H1, H2 and H3 are one estate, H1 its root, on one network, 10.9.0.0/24. Every host moves to
another at the same moment, as netcfgd renumbers them (its node_together), and each says where
it is now. Then all move again for half a minute and back, as a change undone does.

    0  the second and third join one after the other, and once the rounds their joining began are
       over the second and third say where they are at once: they reach each other in seconds
       (sec 2031); then each says where it is, and each reaches the others in seconds
    a  all three renumbered at once: each reaches the other two again
    b  all three away for half a minute and back: each reaches the other two again
    c  a second network beside the first, and hellos heard by both: each keeps to one way
    d  the second network slowed by 150 ms each way: each host asking another on it takes the
       first, measured faster, and keeps to it (sec 1934)
    e  both networks fast again and the second host started again, so that it has measured
       nothing: it asks the third by one way, which is then slowed on its side, and takes the
       other, which nothing was ever sent on, measured faster by asks of the time alone, and
       keeps to it (sec 2107)

a and b were failed before sec 1914: the hosts went on asking each other at the old addresses,
by a hello heard before the move, for minutes. 0 was failed in seven starts of eight before sec
1917, by a minute; c before sec 1916, each way left for the other at every hello; e before sec
2107, the slowed way kept for as long as it answered. Its first step
was failed every time before sec 2031: where a member said it is went to the next timed rounds,
and a member's address pushed between rounds was kept and asked by nobody until then -- in eight
starts at once, one in five failed 0 so.

In network namespaces of its own, made by an ordinary user (`unshare -Urnm`): nothing of this
machine's network is touched, and all of it goes with the script. Where that cannot be had it
says so and passes nothing: exit 0, "skipped". TMPDIR=/dev/shm keeps the stores in memory,
which is what `make livecheck` runs it with.

Every wait ends: 1100 s for the whole, less for each. Daemons are ended by the script and die
with it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0
WHO = ("h1", "h2", "h3")
PORT = 48090
# HOW LONG ALL OF THEM MAY TAKE to find each other after a move: a timed round, and some. Before
# sec 1914 it was two rounds and more, and in one run of three never.
FOUND_S = float(os.environ.get("FZN_LIVE_FOUND", "90"))
# HOW LONG TWO THAT JUST JOINED MAY TAKE to reach each other: less than a timed round, 60 s.
MEET_S = 30.0
# THE ROUNDS A JOIN BEGINS are over in a few seconds; the timed one is a minute on.
QUIET_S = 8.0
# HOW LONG A HOST MAY TAKE TO REACH ANOTHER THAT SAID WHERE IT IS: three rounds soon, and some.
TOLD_S = 12.0
# TWO HELLOS AND SOME, in which a host with two live ways to another changes for neither.
KEEPS_S = 45.0
TURNED = b"asked there from now"
# HOW LONG A WAY NOTHING IS SENT ON MAY TAKE to be measured and taken: beside the way in use from
# its second hello or so, 40 s; 32 answers 2 s apart, a minute and the rounds between; the round
# after, a minute; and some.
PROBED_S = 240.0
# WHAT A HOST SAYS OF A PROBE ANSWERED, sec 2107.
PROBED = b"a way nothing is sent on, in"


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def world():
	"""One network, a bridge, each host on it at 10.9.0.N."""
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip link set pub up", "ip link add vpn type bridge", "ip link set vpn up", "ip link set lo up")
	for i, n in enumerate(WHO):
		sh("ip netns add " + n, "ip link add p%s type veth peer name eth0 netns %s" % (n, n), "ip link set p%s master pub up" % n,
		   "ip -n %s link set lo up" % n, "ip -n %s addr add 10.9.0.%d/24 dev eth0" % (n, i + 1),
		   "ip -n %s link set eth0 up" % n,
		   # A WAY OUT, as at home: the host's own address is read by it, and a probe to the
		   # whole LAN goes by it.
		   "ip -n %s route add default dev eth0" % n,
		   # THE SECOND NETWORK, down until phase c.
		   "ip link add v%s type veth peer name eth1 netns %s" % (n, n), "ip link set v%s master vpn up" % n,
		   "ip -n %s addr add 10.8.0.%d/24 dev eth1" % (n, i + 1))


def renumber(net):
	"""Every host to 10.9.NET.N, one after another as fast as `ip` goes."""
	began = time.monotonic()
	for i, n in enumerate(WHO):
		# THE WAY OUT AGAIN, as DHCP gives it: the last address taken away takes the routes.
		sh("ip -n %s addr flush dev eth0" % n, "ip -n %s addr add 10.9.%d.%d/24 dev eth0" % (n, net, i + 1),
		   "ip -n %s route replace default dev eth0" % n)
	return time.monotonic() - began


def main(argv):
	if len(argv) != 2:
		print("usage: live_together.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if "FZN_LIVE_TOGETHER_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made:
			print("livecheck: live_together: no network namespace can be made here by this user (skipped)")
			return 0
		os.environ["FZN_LIVE_TOGETHER_IN"] = "1"
		live_trim.leave_nothing()
		os.execvp("unshare", ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
		                      os.path.abspath(__file__), os.path.abspath(argv[1])])
	started = {}

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		keys = {}

		def until(what, test, within, every=0.5):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def reaches(one, other):
			# ANSWERED THERE: the call came to the other host, which runs no such procedure.
			return ask(socks[one], "rrpc status at " + keys[other]).startswith("error no procedure")

		def all_found(what, within):
			"""Every host reaches both others, each pair asked until it does; the time it took."""
			began = time.monotonic()
			left = [(a, b) for a in WHO for b in WHO if a != b]
			end = began + within
			while left:
				left = [(a, b) for a, b in left if not reaches(a, b)]
				if left and time.monotonic() > end:
					raise failed("%s: after %.0f s %s" % (what, within, ", ".join("%s does not reach %s" % p for p in left)))
				if left:
					time.sleep(1.0)
			return time.monotonic() - began

		def says_where(net):
			for i, who in enumerate(WHO):
				does(who, "set setting host net/address 10.%s.%d %d" % (net, i + 1, PORT))

		def slow_legs():
			"""The legs on the second network, 10.8., each host asks on now."""
			out = []
			for who in WHO:
				for row in ask(socks[who], "list leg 0").split()[4:]:
					f = row.split(",")
					if len(f) > 13 and f[0].startswith("10.8.") and f[13] == "1":
						out.append("%s at %s" % (who, f[0]))
			return out

		def asking_third():
			"""Where the second asks the third now: its legs to the third in use."""
			out = []
			for row in ask(socks["h2"], "list leg 0").split()[4:]:
				f = row.split(",")
				if len(f) > 13 and f[0].endswith(".3:%d" % PORT) and f[13] == "1":
					out.append(f[0].split(":")[0])
			return out

		def second_on(net):
			"""The legs on `net` by which the second asks, or is asked, now."""
			out = []
			for who in WHO:
				for row in ask(socks[who], "list leg 0").split()[4:]:
					f = row.split(",")
					if (len(f) > 13 and f[0].startswith(net) and f[13] == "1"
					    and (who == "h2" or f[0].endswith(".2:%d" % PORT))):
						out.append("%s at %s" % (who, f[0]))
			return out

		def probes_answered(who, at):
			n = 0
			for name in os.listdir(os.path.join(scratch, "log-" + who)):
				with open(os.path.join(scratch, "log-" + who, name), "rb") as f:
					n += f.read().count(b"answered at %s port %d, " % (at.encode(), PORT) + PROBED)
			return n

		def turned():
			"""How many times each host has turned to another way so far."""
			n = {}
			for who in WHO:
				n[who] = 0
				for name in os.listdir(os.path.join(scratch, "log-" + who)):
					with open(os.path.join(scratch, "log-" + who, name), "rb") as f:
						n[who] += f.read().count(TURNED)
			return n

		try:
			world()
			for i, who in enumerate(WHO):
				os.environ["FZN_MACHINE_ID"] = "together-" + who
				os.mkdir(dirs[who])
				if who == "h1":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, run.fuzznetd))
				os.chmod(path, 0o755)

				class inside:
					fuzznetd, scratch, started = path, run.scratch, run.started

				started[who] = daemon(inside, who, dirs[who], socks[who], extra=["--udp-port=%d" % PORT])
				if who == "h1":
					does(who, "set setting host net/address 10.9.0.1 %d" % PORT)
			for who in ("h2", "h3"):
				does(who, "add join " + does("h1", "add invite delegable").split()[1])
				until("%s never joined" % who, lambda: does(who, "get identity").split()[2] == does("h1", "get identity").split()[2],
				      60.0)
			for i, who in enumerate(WHO):
				keys[who] = does(who, "get identity").split()[1]
			# SAID BETWEEN ROUNDS, sec 2031: H2 and H3 have paired with each other and know no way
			# to each other, and then both say where they are at once. Each told nobody until its
			# timed round; once each did, it told only the root, which passed it to neither, as
			# both had said where they are; and a host told where another is kept it, and asked
			# it only from its own timed round: a minute.
			time.sleep(QUIET_S)
			for one, other in (("h3", "h2"), ("h2", "h3")):
				said = ask(socks[one], "rrpc status at " + keys[other])
				if not said.startswith("error that host is not one this node reaches"):
					raise failed("0: %s asked %s before either said where it is, so this looks at nothing: %s"
					             % (one, other, said.strip()))
			does("h2", "set setting host net/address 10.9.0.2 %d" % PORT)
			does("h3", "set setting host net/address 10.9.0.3 %d" % PORT)
			began = time.monotonic()
			for one, other in (("h3", "h2"), ("h2", "h3")):
				until("0: both said where they are and %s did not reach %s in %.0f s" % (one, other, TOLD_S),
				      lambda: reaches(one, other), TOLD_S - (time.monotonic() - began))
			print("livecheck: two members said where they are at once, and reached each other in %.1f s"
			      % (time.monotonic() - began), flush=True)
			says_where("9.0")
			print("livecheck: the three found each other in %.1f s" % all_found("0: just joined", MEET_S), flush=True)

			spent = renumber(1)
			says_where("9.1")
			took = all_found("a: renumbered together", FOUND_S)
			print("livecheck: a: all three renumbered within %.0f ms, all found again in %.1f s" % (spent * 1000.0, took),
			      flush=True)

			renumber(2)
			says_where("9.2")
			time.sleep(30.0)
			renumber(1)
			says_where("9.1")
			took = all_found("b: away and back", FOUND_S)
			print("livecheck: b: all three away for 30 s and back, all found again in %.1f s" % took, flush=True)

			# BOTH WAYS LIVE: found by the second while the first is cut, and the first back.
			for n in WHO:
				sh("ip -n %s link set eth1 up" % n, "ip -n %s link set eth0 down" % n, "ip -n %s route replace default dev eth1" % n)
			says_where("8.0")
			took = all_found("c: by the second network", FOUND_S)
			for n in WHO:
				sh("ip -n %s link set eth0 up" % n)
			says_where("9.1")
			# WHAT EACH THEN SETTLES ON is its own; the first half minute is for that.
			time.sleep(30.0)
			before = turned()
			if not sum(before.values()):
				raise failed("c: no host was ever turned to another way, so this looked at nothing")
			time.sleep(KEEPS_S)
			after = turned()
			if after != before:
				raise failed("c: with two live ways hosts went from one to the other and back: %s, then %s in %.0f s"
				             % (before, after, KEEPS_S))
			print("livecheck: c: found by the second network in %.1f s, and with both live each kept to one" % took, flush=True)
			all_found("c: at the end", MEET_S)

			# d: THE SECOND NETWORK SLOWED, sec 1934, as a VPN through another country is: each host
			# asking another there takes the first, measured faster, and keeps to it.
			tc = shutil.which("tc") or ("/usr/sbin/tc" if os.path.exists("/usr/sbin/tc") else None)
			if not tc:
				print("livecheck: d: skipped: no tc here to slow a network", flush=True)
			else:
				# ALL ON THE SECOND first, by the first cut a while: what is then to move.
				for n in WHO:
					sh("ip -n %s link set eth0 down" % n)
				says_where("8.0")
				all_found("d: by the second network", FOUND_S)
				end = time.monotonic() + FOUND_S
				while len(slow_legs()) < len(WHO) and time.monotonic() < end:
					all_found("d: by the second network", MEET_S)
					time.sleep(1.0)
				if not slow_legs():
					raise failed("d: no host asks another on the second network, so this looks at nothing")
				for n in WHO:
					sh("ip -n %s link set eth0 up" % n)
				says_where("9.1")
				time.sleep(10.0)
				on_second = slow_legs()
				if not on_second:
					raise failed("d: the hosts left the second network before it was slowed")
				for n in WHO:
					sh("%s -n %s qdisc add dev eth1 root netem delay 150ms" % (tc, n))
				began = time.monotonic()
				while True:
					slow = slow_legs()
					if not slow:
						break
					if time.monotonic() - began > FOUND_S:
						raise failed("d: after %.0f s hosts still ask each other on the slowed network: %s" % (FOUND_S, slow))
					all_found("d: on the way to the faster one", MEET_S)
					time.sleep(2.0)
				took = time.monotonic() - began
				before = turned()
				time.sleep(KEEPS_S)
				if slow_legs() or turned() != before:
					raise failed("d: the faster way was not kept: %s, %s then %s" % (slow_legs(), before, turned()))
				print("livecheck: d: the second network slowed, %d asking on it took the first in %.1f s and kept to it"
				      % (len(on_second), took), flush=True)

				# e: A FASTER WAY NOTHING IS SENT ON, sec 2107. Both networks fast, and the second
				# started again: a restart measures nothing, so the way it does not ask the third by
				# has carried nothing to it.
				for n in WHO:
					sh("%s -n %s qdisc del dev eth1 root" % (tc, n))
				probed_before = {at: probes_answered("h2", at) for at in ("10.8.0.3", "10.9.1.3")}
				started["h2"].stop()

				class inside_h2:
					fuzznetd, scratch, started = os.path.join(sock_dir, "in-h2"), run.scratch, run.started

				started["h2"] = daemon(inside_h2, "h2", dirs["h2"], socks["h2"], extra=["--udp-port=%d" % PORT])
				all_found("e: the second started again", FOUND_S)
				end = time.monotonic() + FOUND_S
				while len(asking_third()) != 1 and time.monotonic() < end:
					all_found("e: the second started again", MEET_S)
					time.sleep(1.0)
				if len(asking_third()) != 1:
					raise failed("e: the second does not ask the third by one way: %s" % asking_third())
				slowed = asking_third()[0]
				other = "10.8.0.3" if slowed.startswith("10.9.") else "10.9.1.3"
				# THE WAY IN USE SLOWED on the second's side alone, as its VPN would be.
				sh("%s -n h2 qdisc add dev %s root netem delay 150ms" % (tc, "eth0" if slowed.startswith("10.9.") else "eth1"))
				began = time.monotonic()
				while asking_third() != [other]:
					if time.monotonic() - began > PROBED_S:
						raise failed("e: after %.0f s the second still asks the third at %s, slowed, with %s beside it: %s"
						             % (PROBED_S, slowed, other, asking_third()))
					all_found("e: on the way to the faster one", FOUND_S)
					time.sleep(2.0)
				took = time.monotonic() - began
				probed = probes_answered("h2", other) - probed_before[other]
				if not probed:
					raise failed("e: the third was taken at %s with no probe answered there, so this looked at nothing" % other)
				# EACH HOST FINDS OUT BY ITS OWN ROUND, sec 2174: the second and the root, and what
				# they ask it, are off the slowed one before it is asked whether any goes back.
				while second_on(slowed[:5]):
					if time.monotonic() - began > PROBED_S:
						raise failed("e: after %.0f s the second is still asked or asking on the slowed network: %s"
						             % (PROBED_S, second_on(slowed[:5])))
					all_found("e: the rest on the way to the faster one", FOUND_S)
					time.sleep(2.0)
				all_took = time.monotonic() - began
				before = turned()
				time.sleep(KEEPS_S)
				if asking_third() != [other] or turned() != before:
					raise failed("e: the faster way was not kept: %s, %s then %s" % (asking_third(), before, turned()))
				print("livecheck: e: the second, started again, asked the third at %s; slowed there, it took %s in %.1f s, "
				      "%d probes answered there, all three were off it in %.1f s, and kept to it"
				      % (slowed, other, took, probed, all_took), flush=True)
			print("livecheck: three hosts that meet, move at once and have two ways: passed")
			return 0
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			keep = os.environ.get("FZN_LIVE_KEEP")
			if keep:
				shutil.copytree(scratch, keep, dirs_exist_ok=True, ignore_dangling_symlinks=True)
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
