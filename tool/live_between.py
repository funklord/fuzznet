#!/usr/bin/env python3
"""One person's phone and laptop, each behind a router, and the server both reach, sec 1918.

    python3 tool/live_between.py FUZZNETD

A, B and C are one estate, C its root and a server anybody reaches. F is a friend's.

    a  all three on one network: a note A writes is at both others in seconds, and nobody passes
       it on, as each reaches each
    b  A and B each behind a router that lets in nothing unasked for: a note written at either is
       at the other in seconds, by C, which has it at once and offers it on
    c  F says a line in a group with them: it is at A and at B in seconds, by C
    d  an alarm raised at A is at B in seconds, and B's at A (sec 1924)
    e  B's loopback taken down, B warns that what it hands back to its own socket is lost;
       brought up, it says so (diskcfgd, 2026-12-24)

c took a minute one time in three before sec 1918, C asking A and B just before the line came.
b took up to a minute before sec 1918: C had the note in 0.1 s and offered it on at its next
timed round.

The routers and networks are namespaces of its own (`tool/live_home.py`), made by an ordinary
user; where that cannot be had it says so and passes nothing: exit 0, "skipped".

Every wait ends: 840 s for the whole, less for each. Daemons are ended by the script and die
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
import live_home  # noqa: E402
from live_home import home, reaches, world  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0
WHO = ("a", "b", "c", "f")
MINE = ("a", "b", "c")
live_home.WHO = WHO
# WHAT A PERSON WAITS for what they wrote on the other device, on a machine as loaded as these are.
SOON_S = 12.0
PASSED_ON = "taken here offered on to"


def main(argv):
	if len(argv) != 2:
		print("usage: live_between.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if "FZN_LIVE_BETWEEN_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c",
			                       "command -v ping && ip link add q type bridge && mount -t tmpfs none /run && nft add table ip t"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made:
			print("livecheck: live_between: no network namespace with a router can be made here by this user (skipped)")
			return 0
		os.environ["FZN_LIVE_BETWEEN_IN"] = "1"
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

		def writes(phase, one, word, within):
			"""How long until a note ONE writes is at each of the others, by name."""
			began = time.monotonic()
			does(one, "add note %s %s" % ("0" * 64, word))
			at = {}
			while len(at) < 2:
				for w in MINE:
					if w != one and w not in at and word in ask(socks[w], "list note top"):
						at[w] = time.monotonic() - began
				if time.monotonic() - began > within:
					raise failed("%s: a note %s wrote is after %.0f s only at %s" % (phase, one, within, at or "nobody"))
				time.sleep(0.1)
			return at

		try:
			world()
			for i, who in enumerate(WHO):
				os.environ["FZN_MACHINE_ID"] = "between-" + who
				os.mkdir(dirs[who])
				if who in "cf":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, run.fuzznetd))
				os.chmod(path, 0o755)

				class inside:
					fuzznetd, scratch, started = path, run.scratch, run.started

				started[who] = daemon(inside, who, dirs[who], socks[who], extra=["--udp-port=48080"])
			does("c", "set setting host net/address 203.0.113.13 48080")
			does("f", "set setting host net/address 203.0.113.14 48080")
			for i, who in enumerate("ab"):
				does(who, "add join " + does("c", "add invite delegable").split()[1])
				until("%s never joined" % who, lambda: key(who, 2) == key("c", 2), 60.0)
				does(who, "set setting host net/address 203.0.113.%d 48080" % (11 + i))
			for one, other in (("a", "b"), ("b", "a")):
				until("%s never reached %s" % (one, other), lambda: ask(socks[one], "rrpc status at " + key(other, 1))
				      .startswith("error no procedure"), 90.0)

			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("c", "get card me").split(" ", 1)[1])
			does("f", "add contact me " + card)
			until("F's request never reached C", lambda: key("f", 1) in ask(socks["c"], "list request"), 60.0)
			does("c", "grant request %s fred" % key("f", 1))
			until("A and B never learned of F", lambda: all("fred" in ask(socks[w], "list contact") for w in "ab"), 150.0)

			before = started["c"].log().count(PASSED_ON)
			at = writes("a", "a", "on-one-network", SOON_S)
			time.sleep(3.0)
			if started["c"].log().count(PASSED_ON) != before:
				raise failed("a: C passed on what B was sent by A itself")
			print("livecheck: a: on one network a note is at both others in %.1f s, and nobody passes it on" % max(at.values()))

			home("a", 21, 10)
			home("b", 22, 20)
			if reaches("a", "203.0.113.22") or reaches("b", "203.0.113.21"):
				raise failed("b: a router let in what nobody asked for")
			# THE FIRST FINDS OUT where each is now, which a hello does.
			for one in "ab":
				writes("b", one, "moved-" + one, 90.0)
			took = []
			for i in range(3):
				for one, other in (("a", "b"), ("b", "a")):
					# PAST THE GAP that gathers a burst of writes into one.
					time.sleep(3.0)
					took.append(writes("b", one, "%s-note-%d" % (one, i), 90.0)[other])
			if max(took) > SOON_S:
				raise failed("b: notes between two behind routers took %s s" % ", ".join("%.1f" % t for t in took))
			if PASSED_ON not in started["c"].log():
				raise failed("b: C never said it passed any on, so something else carried them")
			print("livecheck: b: between two behind routers, by a server both reach, %s s" % ", ".join("%.1f" % t for t in took))
			took = []
			for i in range(4):
				for one, other in (("a", "b"), ("b", "a")):
					time.sleep(4.0 + i)
					began = time.monotonic()
					does(one, "add alarm disk-%s-%d error it is failing" % (one, i))
					until("d: an alarm at %s never came to %s" % (one, other),
					      lambda: "disk-%s-%d" % (one, i) in ask(socks[other], "list alarm"), 90.0, 0.1)
					took.append(time.monotonic() - began)
			if max(took) > SOON_S:
				raise failed("d: alarms between two behind routers took %s s" % ", ".join("%.1f" % t for t in took))
			print("livecheck: d: an alarm of one at the other, %s s" % ", ".join("%.1f" % t for t in took))

			does("c", "add group club")
			does("c", "add member club fred")
			for w in "abf":
				until("c: %s never held the group" % w, lambda: "club," in ask(socks[w], "list group"), 150.0)
			took = []
			for i in range(5):
				word = "from-fred-%d" % i
				# WHEREVER IT FALLS between two rounds of C's, some asked just before the line comes.
				time.sleep(3.0 + i)
				began = time.monotonic()
				does("f", "add message @club out %032x %s" % (0xabc000 + i, word))
				left = set("ab")
				while left:
					left = {w for w in left if word not in ask(socks[w], "list message @club")}
					if time.monotonic() - began > 90.0:
						raise failed("c: a friend's line in the group never came to %s" % ", ".join(sorted(left)))
					time.sleep(0.1)
				took.append(time.monotonic() - began)
			if max(took) > SOON_S:
				raise failed("c: a friend's lines in the group took %s s" % ", ".join("%.1f" % t for t in took))
			print("livecheck: c: a friend's lines in a group, at both, %s s" % ", ".join("%.1f" % t for t in took))

			# e: B'S LOOPBACK TAKEN DOWN, as an image that brings nothing up leaves it: what B
			# hands back to its own socket goes by it, so B says so rather than look deaf
			# (diskcfgd, 2026-12-24); up again, it says that too.
			if "loopback" in started["b"].log():
				raise failed("e: B spoke of its loopback while it was up")
			# AS NEVER BROUGHT UP: no 127.0.0.1 at all. One taken down after it was up keeps its
			# local routes, and the kernel still carries what goes by them.
			subprocess.run(["ip", "-n", "b", "addr", "flush", "dev", "lo"], check=True, timeout=20)
			subprocess.run(["ip", "-n", "b", "link", "set", "lo", "down"], check=True, timeout=20)
			try:
				until("e: B never said its loopback was down", lambda: "is the loopback interface up?" in started["b"].log(), 150.0)
			except failed:
				raise failed("e: B never said its loopback was down; it said last:\n%s" % "\n".join(started["b"].log().splitlines()[-12:]))
			subprocess.run(["ip", "-n", "b", "link", "set", "lo", "up"], check=True, timeout=20)
			until("e: B never said its loopback was back", lambda: "the loopback carries" in started["b"].log(), 150.0)
			print("livecheck: e: B said its loopback was down, and that it was back")
			print("livecheck: one person's devices that meet at a server: passed")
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
