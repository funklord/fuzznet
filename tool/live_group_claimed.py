#!/usr/bin/env python3
"""A member that says another host's lines are where they are not: `make
livecheck`, sec 2203.

Three stores over loopback, each the others' contact: A (cy) writes, D (dan)
says what is not so, B (anna) hears of A's lines from D first. A line's place
travels beside it, proven by nothing in it, and B, told that a line of A's was
its two thousand millionth, never took another of A's again -- from A itself no
more than from D.

    a  A makes crew (all three) and writes a line in it, held by all
    b  FAR ON: B asleep, A writes one more, D holds it, A sleeps. B wakes with D
       alone, which says A's lines are 2^31 further on, and leaves out how many A
       says it wrote. Then A wakes and writes: B holds every line of A's
    c  NOT SO FAR: the same with a thousand, in two groups. In crew B knows how
       many A says it wrote, and refuses it; in the other it knows no such
       word, as of a host of an older build, and believes it. Once A is met B
       holds every line of both, and the one after, and A its own once each

D is a faults build, FZN_TUNE_LINES_CLAIMED_ON its lie. FZN_LIVE_B names another
fuzznetd for B, as for one from before sec 2203, which fails b.

BOUNDED FROM INSIDE as live_group_put_back.py is: one deadline, each daemon in
its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST  # noqa: E402
from live_group_reading import until  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0

# A round is a minute, and a host just met may need one more to say its word.
TOLD_WITHIN = 150.0

# A LINE B DID NOT TAKE where D said it was, and that place.
NOT_SAID = re.compile(r"[1-9][0-9]* line\(s\) from host [0-9a-f]+ not taken, the first at place ([0-9]+)")
# ONE IT DID, as a build from before sec 2203 does all.
TAKEN = re.compile(r"[1-9][0-9]* group line\(s\) taken from host")


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_claimed.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	built = os.path.abspath(argv[1])
	binary = {"a": built, "b": os.path.abspath(os.environ.get("FZN_LIVE_B", built)), "d": built}
	run.fuzznetd = built
	prog = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(57000, 3, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "d": str(base + 2)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		ups = [0]

		def up(who, claims=0):
			"""WHO started; CLAIMS how far on it says others' lines are."""
			ups[0] += 1
			run.fuzznetd = binary[who]
			if claims:
				os.environ["FZN_TUNE_LINES_CLAIMED_ON"] = str(claims)
			try:
				started[who] = daemon(run, "%s%d" % (who, ups[0]), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				os.environ.pop("FZN_TUNE_LINES_CLAIMED_ON", None)
				run.fuzznetd = built

		def down(who):
			started.pop(who).stop()

		def write(gid, text):
			got = ask(socks["a"], "add message @%s out %s %s" % (gid, os.urandom(16).hex(), text.replace(" ", "%20")))
			if not got.startswith("ok"):
				raise failed("A could not write %r: %r" % (text[:40], got))

		def lines(who, gid):
			r = subprocess.run([prog, "group-lines", "--group", gid, "--node-socket", socks[who]],
			                   capture_output=True, timeout=30)
			if r.returncode:
				raise failed("%s's group-lines answered %d: %r" % (who, r.returncode, r.stderr))
			return re.findall(r"^[0-9a-f]{32} .*?: (.*)$", r.stdout.decode(errors="replace"), re.M)

		def holds(who, gid, texts, what):
			"""WHO comes to hold each of TEXTS in GID, once each."""
			ends = time.monotonic() + TOLD_WITHIN
			while True:
				got = lines(who, gid)
				if all(got.count(t) == 1 for t in texts):
					return
				if any(got.count(t) > 1 for t in texts):
					raise failed("%s: %s lists a line twice: %r" % (what, who.upper(), got))
				if time.monotonic() > ends:
					raise failed("%s: %s never held %r; it holds %r"
					             % (what, who.upper(), [t for t in texts if t not in got], got))
				time.sleep(1.0)

		def lied_to(gids, claims, words, what):
			"""A line of A's in each of GIDS told to B by D alone, CLAIMS further on; then A
			back, and one more. B's log up to when A came back."""
			down("b")
			for gid in gids:
				write(gid, words[0])
			for gid in gids:
				holds("d", gid, [words[0]], what + ", before")
			down("a")
			down("d")
			up("d", claims)
			up("b")
			until("%s: B neither took nor refused what D said" % what, TOLD_WITHIN,
			      lambda: NOT_SAID.search(started["b"].log()) is not None
			      or (len(gids) == 1 and TAKEN.search(started["b"].log()) is not None))
			if len(gids) > 1:
				until("%s: B never believed the other group's line, so what undoes that is not tested" % what, 30.0,
				      lambda: TAKEN.search(started["b"].log()) is not None)
			alone = started["b"].log()
			up("a")
			for gid in gids:
				write(gid, words[1])
			for gid in gids:
				holds("b", gid, words, what)
			return alone

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			for who in port:
				up(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			names = {"a": "cy", "b": "anna", "d": "dan"}
			for asker, asked in (("a", "b"), ("a", "d"), ("b", "d")):
				card = ask(socks[asked], "get card " + names[asked])
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (asked.upper(), card))
				got = ask(socks[asker], "add contact %s %s" % (names[asked], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[asked]:
					raise failed("%s's add contact answered %r" % (asker.upper(), got))
				until("%s never kept %s's request" % (asked.upper(), asker.upper()), 40.0,
				      lambda: any(m.group(1) == keys[asker][:16] for m in KEPT_RE.finditer(started[asked].log())))
				expect(socks[asked], asked, "grant request %s %s" % (keys[asker], names[asker]), "ok")
			crew = ask(socks["a"], "add group crew").split()[1]
			new = ask(socks["a"], "add group new").split()[1]
			for gid in ("crew", "new"):
				for who in ("anna", "dan"):
					expect(socks["a"], "a", "add member %s %s" % (gid, who), "ok")
			for who in ("b", "d"):
				until("a: %s never held the groups" % who.upper(), 150.0,
				      lambda: crew in ask(socks[who], "list group") and new in ask(socks[who], "list group"))
			write(crew, "a first")
			holds("b", crew, ["a first"], "a")
			holds("d", crew, ["a first"], "a")
			print("livecheck: a: a group and a line held by all", flush=True)
			lied_to([crew], 0x80000000, ["b told by another", "b told by its writer"], "b, far on")
			holds("b", crew, ["a first"], "b")
			print("livecheck: b: a line said to be 2^31 on, and its writer still heard", flush=True)
			down("d")
			up("d")
			alone = lied_to([crew, new], 1000, ["c told by another", "c told by its writer"], "c, a thousand on")
			at = [int(n) for n in NOT_SAID.findall(alone)]
			if not at or min(at) != 1004:
				raise failed("c: B refused crew's fourth line at %r, not at 1004" % at)
			for gid in (crew, new):
				write(gid, "c after")
			for gid in (crew, new):
				holds("b", gid, ["c told by another", "c told by its writer", "c after"], "c")
				holds("a", gid, ["c told by another", "c told by its writer", "c after"], "c")
			print("livecheck: c: a line said to be a thousand on, refused or put right once its writer was met", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "line(s)" in l or "numbered" in l or " lines" in l]
				print("livecheck: %s said of lines:\n  %s" % (who, "\n  ".join(l[:240] for l in there[-25:])))
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							seen = f.read()
						alive = any(b.encode() in seen for b in binary.values())
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a place claimed for another host's line: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
