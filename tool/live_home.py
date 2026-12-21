#!/usr/bin/env python3
"""Two people at home, each behind a router, write to each other in seconds, sec 1907.

    python3 tool/live_home.py FUZZNETD

A and B are contacts. C is A's other machine, which both reach. A and B go home: each behind a
router that gives another address, draws its port at random for each thing spoken to, and lets
in nothing unasked, so whatever passes between them passes by C.

    a  nothing passes between the two but by C, and C knows where each says hello from
    b  lines A writes are at B, each within seconds
    c  lines B writes are at A, each within seconds, though it is C they were given to
    e  a call from either rings at the other as soon
    g  a call between them up, and nine in ten of 200 frames heard each way
    d  after two minutes of quiet, one each way, as soon

In network namespaces of its own, made by an ordinary user (`unshare -Urnm`): nothing of this
machine's network is touched, and all of it goes with the script. Where that or nft is not to
be had it says so and passes nothing: exit 0, "skipped".

Its times are the program's only where the disk keeps up: TMPDIR=/dev/shm keeps the stores in
memory, and is what it is run with by `make livecheck`.

Every wait ends: 560 s for the whole, less for each. Daemons are ended by the script and die
with it.
"""

import os
import re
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

live_trim.DEADLINE = time.monotonic() + 660.0
WHO = ("a", "b", "c")
# WHAT A PERSON WAITS for a line, on a machine as loaded as these are.
SOON_S = float(os.environ.get("FZN_LIVE_SOON", "8"))

# AND FOR THE FIRST after both have moved, seconds after they met.
FIRST_S = float(os.environ.get("FZN_LIVE_FIRST", "60"))

NAT = """table ip home {
	chain out { type nat hook postrouting priority 100; oifname "w%(n)s" masquerade fully-random; }
	chain through {
		type filter hook forward priority 0; policy drop;
		iifname "p%(n)s" accept; ct state established,related accept;
	}
	chain in {
		type filter hook input priority 0; policy drop;
		iifname "p%(n)s" accept; ct state established,related accept;
	}
}
"""


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def world():
	"""One network everybody is on, 203.0.113.0/24: A 11, B 12, C 13."""
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip addr add 203.0.113.1/24 dev pub", "ip link set pub up", "ip link set lo up")
	for i, n in enumerate(WHO):
		sh("ip netns add " + n, "ip link add p%s type veth peer name eth0 netns %s" % (n, n), "ip link set p%s master pub up" % n,
		   "ip -n %s link set lo up" % n, "ip -n %s addr add 203.0.113.%d/24 dev eth0" % (n, 11 + i),
		   "ip -n %s link set eth0 up" % n, "ip -n %s route add default via 203.0.113.1" % n)


def home(n, outside, inside):
	"""N's cable pulled out of the common network and put in a router."""
	r = "r" + n
	sh("ip netns add " + r, "ip link set p%s nomaster" % n, "ip link set p%s netns %s" % (n, r),
	   "ip link add w%s type veth peer name o%s" % (n, n), "ip link set o%s master pub up" % n, "ip link set w%s netns %s" % (n, r),
	   "ip -n %s addr add 203.0.113.%d/24 dev w%s" % (r, outside, n), "ip -n %s addr add 192.168.%d.1/24 dev p%s" % (r, inside, n),
	   "ip -n %s link set lo up" % r, "ip -n %s link set w%s up" % (r, n), "ip -n %s link set p%s up" % (r, n),
	   "ip -n %s route add default via 203.0.113.1" % r)
	for argv, given in ((["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"], None), (["nft", "-f", "-"], NAT % {"n": n})):
		done = subprocess.run(["ip", "netns", "exec", r] + argv, input=given, capture_output=True, text=True, timeout=20)
		if done.returncode:
			raise failed("%s's router: %s" % (n, done.stderr.strip()))
	sh("ip -n %s addr flush dev eth0" % n, "ip -n %s addr add 192.168.%d.2/24 dev eth0" % (n, inside),
	   "ip -n %s route replace default via 192.168.%d.1" % (n, inside))


def reaches(n, address):
	return subprocess.run(["ip", "netns", "exec", n, "ping", "-c1", "-W1", address], capture_output=True, timeout=20).returncode == 0


def main(argv):
	if len(argv) != 2:
		print("usage: live_home.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if "FZN_LIVE_HOME_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c",
			                       "command -v ping && ip link add q type bridge && mount -t tmpfs none /run && nft add table ip t"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made:
			print("livecheck: live_home: no network namespace with a router can be made here by this user (skipped)")
			return 0
		os.environ["FZN_LIVE_HOME_IN"] = "1"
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

		def key(who, at):
			return does(who, "get identity").split()[at]

		ids = iter("%032x" % (0xabc000 + i) for i in range(50))
		took = {"a": [], "b": []}

		def writes(one, other, word, within):
			began = time.monotonic()
			does(one, "add message %s out %s %s" % (other, next(ids), word))
			try:
				until("", lambda: word in ask(socks[other], "list message " + one), max(within, 150.0), 0.1)
			except failed:
				raise failed("%s's %s never came to %s" % (one, word, other))
			took[one].append(time.monotonic() - began)
			print("livecheck:   %s to %s: %.1f s" % (one, other, took[one][-1]), flush=True)
			return took[one][-1] <= within

		try:
			world()
			for i, who in enumerate(WHO):
				os.environ["FZN_MACHINE_ID"] = "home-" + who
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, run.fuzznetd))
				os.chmod(path, 0o755)

				class inside:
					fuzznetd, scratch, started = path, run.scratch, run.started

				started[who] = daemon(inside, who, dirs[who], socks[who], extra=["--udp-port=48080"])
				does(who, "set setting host net/address 203.0.113.%d 48080" % (11 + i))
			c_key = key("c", 1)
			does("c", "add join " + does("a", "add invite delegable").split()[1])
			until("C never joined", lambda: key("c", 2) == key("a", 2), 60.0)
			does("c", "set setting host relay/enabled 1")
			does("c", "set setting host net/address 203.0.113.13 48080")
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("a", "get card a").split(" ", 1)[1])
			does("b", "add contact a " + path)
			until("B's request never reached A", lambda: key("b", 1) in ask(socks["a"], "list request"), 60.0)
			does("a", "grant request %s b" % key("b", 1))
			until("B never learned of A's other machine", lambda: c_key[:16] in ask(socks["b"], "list device a"), 150.0)
			if not writes("a", "b", "together", 90.0):
				raise failed("a line between two on one network took %.1f s" % took["a"][-1])
			took["a"].clear()

			home("a", 21, 10)
			home("b", 22, 20)
			if not (reaches("a", "203.0.113.13") and reaches("b", "203.0.113.13")):
				raise failed("a: one at home does not reach C")
			if reaches("a", "203.0.113.22") or reaches("b", "203.0.113.21"):
				raise failed("a: a router let in what nobody asked for")
			# WHERE THEY ARE NOW has to be found out once, which a round does.
			if not writes("a", "b", "moved", FIRST_S):
				raise failed("a: the first line after both moved took %.1f s" % took["a"][-1])
			writes("b", "a", "moved-too", 150.0)
			took["a"].clear()
			took["b"].clear()
			print("livecheck: a: at home, and what passes between them passes by C")

			for phase, one, other in (("b", "a", "b"), ("c", "b", "a")):
				for i in range(4):
					writes(one, other, "%s-line-%d" % (one, i), SOON_S)
					time.sleep(1.0)
				if sorted(took[one])[2] > SOON_S:
					raise failed("%s: lines from %s took %s s" % (phase, one, ", ".join("%.1f" % t for t in took[one])))
				print("livecheck: %s: lines from %s, %s s" % (phase, one, ", ".join("%.1f" % t for t in took[one])))

			def rings(one, other):
				"""How long until a call from one rings at the other, asked again as a person would."""
				began = time.monotonic()
				call = []

				def rung():
					if not call:
						said = ask(socks[one], "add call %s audio" % other)
						if said.startswith("ok"):
							call.append(said.split()[1])
					return call and call[0] in ask(socks[other], "list call")

				until("e: a call from %s never rang at %s" % (one, other), rung, 90.0, 0.1)
				spent = time.monotonic() - began
				does(one, "set call %s hangup" % call[0])
				print("livecheck:   %s rings %s: %.1f s" % (one, other, spent), flush=True)
				time.sleep(2.0)
				return spent

			rung = [rings("a", "b"), rings("b", "a"), rings("a", "b"), rings("b", "a")]
			if max(rung) > SOON_S:
				raise failed("e: a call took %s s to ring" % ", ".join("%.1f" % t for t in rung))
			print("livecheck: e: a call rings there in %s s" % ", ".join("%.1f" % t for t in rung))

			# THE SOUND, as fuzzypickles' scenario has it: 200 frames each way, a fiftieth of a
			# second each, and nine in ten of them heard.
			call = does("a", "add call b audio").split()[1]
			until("g: B was never rung", lambda: call in ask(socks["b"], "list call"), 30.0)
			until("g: B could not answer", lambda: ask(socks["b"], "set call %s answer" % call).startswith("ok"), 15.0)
			until("g: the call never came up at A", lambda: call + "  up" in ask(socks["a"], "list call")
			      or re.search(call + r"\S* ?\S*up", ask(socks["a"], "list call")), 20.0)

			def frames(who):
				said = ask(socks[who], "list frame " + call).split()
				return int(said[1]) if said[0] == "ok" else 0

			had = {w: frames(w) for w in "ab"}
			began = time.monotonic()
			for seq in range(1, 201):
				for who in "ab":
					ask(socks[who], "add frame %s 1 %d %d 0 1 %s" % (call, seq, 20 * seq, "7f" * 160))
				ahead = began + seq * 0.02 - time.monotonic()
				if ahead > 0:
					time.sleep(ahead)
			end = time.monotonic() + 10.0
			while time.monotonic() < end and min(frames(w) - had[w] for w in "ab") < 180:
				time.sleep(0.5)
			came = {w: frames(w) - had[w] for w in "ab"}
			does("a", "set call %s hangup" % call)
			if min(came.values()) < 180:
				raise failed("g: of 200 frames each way, A heard %d and B %d" % (came["a"], came["b"]))
			print("livecheck: g: a call between the two, of 200 frames each way A heard %d and B %d" % (came["a"], came["b"]))

			# A GROUP, made at home by the one with no machine of their own.
			does("b", "add group home")
			does("b", "add member home a")

			def comes(what, who, test):
				began = time.monotonic()
				until("f: %s" % what, test, 150.0, 0.2)
				spent = time.monotonic() - began
				print("livecheck:   %s: %.1f s" % (what, spent), flush=True)
				return spent

			comes("A holds B's group", "a", lambda: "home," in ask(socks["a"], "list group"))
			grouped = []
			for i in range(3):
				for one, other in (("b", "a"), ("a", "b")):
					word = "%s-to-all-%d" % (one, i)
					does(one, "add message @home out %s %s" % (next(ids), word))
					grouped.append(comes("%s's line in the group is at %s" % (one, other), other,
					                     lambda: word in ask(socks[other], "list message @home")))
			# WELL INSIDE A ROUND, which is what a line waited before (sec 1908); one in six took
			# a round once under a sanitizer, which this is to catch again.
			if max(grouped) > 30.0:
				raise failed("f: a group's lines took %s s" % ", ".join("%.1f" % t for t in grouped))
			print("livecheck: f: a group's lines, %s s" % ", ".join("%.1f" % t for t in grouped))
			time.sleep(125.0)
			late = [w for w in ("a", "b") if not writes(w, "ab"["ab".index(w) ^ 1], w + "-after-quiet", SOON_S)]
			if late:
				raise failed("d: after two minutes of quiet a line from %s took %.1f s" % (late[0], took[late[0]][-1]))
			print("livecheck: d: after two minutes of quiet, %.1f s and %.1f s" % (took["a"][-1], took["b"][-1]))
			print("livecheck: two at home, each behind a router: passed")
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
