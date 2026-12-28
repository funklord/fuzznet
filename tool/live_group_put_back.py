#!/usr/bin/env python3
"""A group's lines after a host was put back from an older copy: `make
livecheck`, sec 2201.

Three stores over loopback, each the others' contact: A (cy), B (anna), D
(dan). A host's lines in a group are numbered by itself, and whoever asks for
them says only how far it holds; so A, put back, numbered what it wrote next
where the others held lines of A's already, and nobody took it.

    a  A makes crew (all three) and duo (A and B), and writes a line in each
    b  A IS ONE LINE BEHIND: copied, one line written that both hold, put back,
       and a line written before it meets anybody -- in crew, and in duo, where
       nobody else can carry it. B and D hold every line
    c  ONE ASLEEP: copied, then a line all hold; D stops; two more that B holds;
       put back, a line first, and one more once A has been up a while. B
       holds every line; D, started then, does too
    d  THE ONE BEHIND FIRST: B asleep this time, holding more than D; A, put
       back, is met by D alone, which takes what A wrote where B holds another.
       A is started again. B wakes: every line at B and at D
    e  MANY: 300 long lines after the copy, which no one answer holds; put
       back, three first. B and D hold those too, and D, asleep for the 300,
       every one of them

FZN_LIVE_A, _B and _D name another fuzznetd for one of them, an older build's say.

Each host's lines are read by the numbers A gave them and by their text.

BOUNDED FROM INSIDE as live_group_reading.py is: one deadline, each daemon in
its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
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

live_trim.DEADLINE = time.monotonic() + 860.0

# HOW LONG A LINE MAY TAKE to every host that is up: a round is a minute, a news
# round seconds, and a member met first may need a round of its own to say it.
TOLD_WITHIN = 150.0
SEALED_RE = re.compile(r"([0-9]+) line\(s\) of this host's sealed as written|lines pass: ([1-9][0-9]*) sealed")
MANY = 300


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_put_back.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	binary = {k: os.path.abspath(os.environ.get("FZN_LIVE_" + k.upper(), argv[1])) for k in "abd"}
	run.fuzznetd = binary["a"]
	prog = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(56000, 3, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "d": str(base + 2)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		ups = [0]

		def up(who):
			ups[0] += 1
			run.fuzznetd = binary[who]
			started[who] = daemon(run, "%s%d" % (who, ups[0]), dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])

		def down(who):
			started.pop(who).stop()

		def write(gid, text):
			got = ask(socks["a"], "add message @%s out %s %s" % (gid, os.urandom(16).hex(), text.replace(" ", "%20")))
			if not got.startswith("ok"):
				raise failed("A could not write %r: %r" % (text[:40], got))

		def lines(who, gid):
			"""Every line of GID at WHO, all its pages: the last 4 words of each text."""
			got, at = [], 0
			while True:
				r = subprocess.run([prog, "group-lines", "--group", gid, "--offset", str(at), "--node-socket", socks[who]],
				                   capture_output=True, timeout=30)
				if r.returncode:
					raise failed("%s's group-lines answered %d: %r" % (who, r.returncode, r.stderr))
				page = re.findall(r"^[0-9a-f]{32} .*?: (.*)$", r.stdout.decode(errors="replace"), re.M)
				if not page or at > 4 * MANY:
					return got
				got += page
				at += len(page)

		def holds(who, gid, texts, what, within=TOLD_WITHIN):
			"""WHO comes to hold each of TEXTS in GID, once each."""
			ends = time.monotonic() + within
			while True:
				got = lines(who, gid)
				lost = [t for t in texts if not any(g.startswith(t) for g in got)]
				if not lost:
					break
				if time.monotonic() > ends:
					raise failed("%s: %s never held %d of %d line(s): %r; it holds %r"
					             % (what, who.upper(), len(lost), len(texts), lost[:6], [g[:24] for g in got[:12]]))
				time.sleep(1.0)
			twice = [t for t in texts if sum(g.startswith(t) for g in got) > 1]
			if twice:
				raise failed("%s: %s lists line(s) twice: %r" % (what, who.upper(), twice[:6]))

		def copied():
			down("a")
			shutil.rmtree(dirs["a"] + "-old", ignore_errors=True)
			shutil.copytree(dirs["a"], dirs["a"] + "-old")
			up("a")

		def put_back(wrote):
			"""A's folder as it was, and WROTE written there before anybody else is met, as by
			one with no network yet: those up are down until A has numbered it."""
			others = [who for who in started if who != "a"]
			for who in ["a"] + others:
				down(who)
			shutil.rmtree(dirs["a"])
			shutil.copytree(dirs["a"] + "-old", dirs["a"])
			up("a")
			for gid, text in wrote:
				write(gid, text)
			until("A never sealed what it wrote", 40.0,
			      lambda: sum(int(m[0] or m[1]) for m in SEALED_RE.findall(started["a"].log())) >= len(wrote))
			for who in others:
				up(who)

		faults = []

		def phase(name, body):
			try:
				body()
				print("livecheck: %s: passed" % name, flush=True)
			except failed as e:
				faults.append(str(e))
				print("livecheck: %s" % e, flush=True)
			for who in port:
				if who not in started:
					up(who)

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
			duo = ask(socks["a"], "add group duo").split()[1]
			for group, who in (("crew", "anna"), ("crew", "dan"), ("duo", "anna")):
				expect(socks["a"], "a", "add member %s %s" % (group, who), "ok")
			for who, gid in (("b", crew), ("d", crew), ("b", duo)):
				until("a: %s never held its group" % who.upper(), 150.0, lambda: gid in ask(socks[who], "list group"))
			write(crew, "a crew first")
			write(duo, "a duo first")
			holds("b", crew, ["a crew first"], "a")
			holds("d", crew, ["a crew first"], "a")
			holds("b", duo, ["a duo first"], "a")
			print("livecheck: a: two groups, a line in each held by all", flush=True)

			def one_behind():
				copied()
				write(crew, "b crew lost")
				write(duo, "b duo lost")
				for who, gid, text in (("b", crew, "b crew lost"), ("d", crew, "b crew lost"), ("b", duo, "b duo lost")):
					holds(who, gid, [text], "b, before")
				put_back([(crew, "b crew again"), (duo, "b duo again")])
				for who, gid, text in (("b", duo, "b duo"), ("b", crew, "b crew"), ("d", crew, "b crew")):
					holds(who, gid, [text + " lost", text + " again"], "b")

			def one_asleep():
				copied()
				write(crew, "c one")
				holds("b", crew, ["c one"], "c, before")
				holds("d", crew, ["c one"], "c, before")
				down("d")
				write(crew, "c two")
				write(crew, "c three")
				holds("b", crew, ["c two", "c three"], "c, before")
				put_back([(crew, "c again")])
				holds("b", crew, ["c one", "c two", "c three", "c again"], "c")
				write(crew, "c later")
				every = ["c one", "c two", "c three", "c again", "c later"]
				holds("b", crew, every, "c")
				up("d")
				holds("d", crew, every, "c")

			def the_one_behind_first():
				copied()
				down("d")
				write(crew, "d one")
				write(crew, "d two")
				holds("b", crew, ["d one", "d two"], "d, before")
				down("b")
				put_back([(crew, "d again")])
				up("d")
				holds("d", crew, ["d again"], "d")
				down("a")
				up("a")
				up("b")
				every = ["d one", "d two", "d again"]
				holds("b", crew, every, "d")
				holds("d", crew, every, "d")

			def many():
				copied()
				down("d")
				long = "x" * 380
				for i in range(MANY):
					write(crew, "e%03d %s" % (i, long))
				old = ["e%03d " % i for i in range(MANY)]
				holds("b", crew, old, "e, before", 240.0)
				put_back([(crew, "e again %d" % i) for i in range(3)])
				new = ["e again %d" % i for i in range(3)]
				holds("b", crew, new, "e", 240.0)
				up("d")
				holds("d", crew, old + new, "e", 240.0)

			phase("b, one line behind", one_behind)
			phase("c, one asleep", one_asleep)
			phase("d, the one behind met first", the_one_behind_first)
			phase("e, many lines", many)
			if faults:
				raise failed("\n  ".join(faults))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			keep = os.environ.get("FZN_LIVE_KEEP")
			if keep:
				shutil.copytree(scratch, keep, dirs_exist_ok=True, ignore_dangling_symlinks=True)
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							seen = f.read()
						alive = any(b.encode() in seen for b in binary.values())
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a host put back is heard in its groups: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
