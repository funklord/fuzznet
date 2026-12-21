#!/usr/bin/env python3
"""Three hosts that all move at once are found again, sec 1914.

    python3 tool/live_together.py FUZZNETD

H1, H2 and H3 are one estate, H1 its root, on one network, 10.9.0.0/24. Every host moves to
another at the same moment, as netcfgd renumbers them (its node_together), and each says where
it is now. Then all move again for half a minute and back, as a change undone does.

    a  all three renumbered at once: each reaches the other two again
    b  all three away for half a minute and back: each reaches the other two again

Each was failed by fuzznet before sec 1914: the hosts went on asking each other at the old
addresses, by a hello heard before the move, for minutes.

In network namespaces of its own, made by an ordinary user (`unshare -Urnm`): nothing of this
machine's network is touched, and all of it goes with the script. Where that cannot be had it
says so and passes nothing: exit 0, "skipped". TMPDIR=/dev/shm keeps the stores in memory,
which is what `make livecheck` runs it with.

Every wait ends: 540 s for the whole, less for each. Daemons are ended by the script and die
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

live_trim.DEADLINE = time.monotonic() + 540.0
WHO = ("h1", "h2", "h3")
PORT = 48090
# HOW LONG ALL OF THEM MAY TAKE to find each other after a move: a timed round, and some. Before
# sec 1914 it was two rounds and more, and in one run of three never.
FOUND_S = float(os.environ.get("FZN_LIVE_FOUND", "90"))


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def world():
	"""One network, a bridge, each host on it at 10.9.0.N."""
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip link set pub up", "ip link set lo up")
	for i, n in enumerate(WHO):
		sh("ip netns add " + n, "ip link add p%s type veth peer name eth0 netns %s" % (n, n), "ip link set p%s master pub up" % n,
		   "ip -n %s link set lo up" % n, "ip -n %s addr add 10.9.0.%d/24 dev eth0" % (n, i + 1),
		   "ip -n %s link set eth0 up" % n,
		   # A WAY OUT, as at home: the host's own address is read by it, and a probe to the
		   # whole LAN goes by it.
		   "ip -n %s route add default dev eth0" % n)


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
				does(who, "set setting host net/address 10.9.%d.%d %d" % (net, i + 1, PORT))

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
			says_where(0)
			print("livecheck: the three found each other in %.1f s" % all_found("before any move", 150.0), flush=True)

			spent = renumber(1)
			says_where(1)
			took = all_found("a: renumbered together", FOUND_S)
			print("livecheck: a: all three renumbered within %.0f ms, all found again in %.1f s" % (spent * 1000.0, took),
			      flush=True)

			renumber(2)
			says_where(2)
			time.sleep(30.0)
			renumber(1)
			says_where(1)
			took = all_found("b: away and back", FOUND_S)
			print("livecheck: b: all three away for 30 s and back, all found again in %.1f s" % took, flush=True)
			print("livecheck: three hosts that move at once: passed")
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
