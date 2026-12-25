#!/usr/bin/env python3
"""A group of many settles in seconds, and its maker answers meanwhile: `make
livecheck`, sec 2040 (fuzzypickles' group of thirty, its items 3 and 4).

N stores over loopback, 10 unless a count is given. The maker M is a contact
of every other; each other host is a contact of its neighbour too, as the
club fuzzypickles measured is.

    a  M makes the group club and adds the N-1 others, one after another
    b  every host holds the current epoch's secret and lists N members within
       SETTLE_S of the first add -- the group settled -- and no act of any host
       lost a fork on the way
    c  M answered `status` all through b within ANSWERED_S each time

Against a daemon where every member's host names itself in the log by an act
of its own and every holder of a secret seals it to whoever lacks it, all at
once, those acts compete for one place in the log: one wins a round, the rest
lose a fork and are made again, and b took 51-168 s at ten and 862 s at
thirty. Against one copying a group's whole 7 MiB twice for every act a replay
applies, M is silent for seconds while the forks are settled.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon checked
gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0

# HOW LONG A GROUP OF TEN MAY TAKE TO SETTLE, from the first add: a news round
# is 3 s after an act, and those it asks ask back as soon (sec 1004); it took 4 s
# on the NAS at load 100, and 81 s where every host acted at once. Thirty are
# given twice as long.
SETTLE_S = 30.0
# The longest M may leave a client waiting while the group settles. A round
# answers between its steps (sec 637), so this is the machine's load.
ANSWERED_S = 2.0
FORK_RE = re.compile(r"(\d+) act\(s\) of this host's lost a fork, (\d+) made again")


def hosts_named(sock):
	"""How many hosts M's log names, itself included: `get group club water`'s
	first word counts the others."""
	try:
		words = ask(sock, "get group club water").split()
	except OSError:
		return -1
	return int(words[1]) + 1 if len(words) > 1 and words[0] == "ok" else -1


def said(started, who):
	"""What the first host not settled said of groups: what to read first."""
	out = ""
	for w in who:
		lines = [l for l in started[w].log().splitlines() if "node/groups" in l or "group" in l.split(" - - ")[-1][:40]]
		out += "\n%s said:%s" % (w, "".join("\n  " + l[-230:] for l in lines[-14:]))
	return out


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_group_settle.py PATH_TO_FUZZNETD [N]", file=sys.stderr)
		return 2
	n = int(argv[2]) if len(argv) == 3 else 10
	settle_s = SETTLE_S * (1 if n <= 10 else 2)
	# A LONGER WAIT TO MEASURE A SLOW DAEMON BY, never the test's own.
	settle_s = float(os.environ.get("LIVE_SETTLE_MEASURE_S", settle_s))
	live_trim.DEADLINE = time.monotonic() + 600.0 + 10.0 * n + settle_s

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(52800, 40, 100, n)
	names = ["m"] + ["p%02d" % i for i in range(1, n)]
	port = {w: str(base + i) for i, w in enumerate(names)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {w: os.path.join(scratch, w) for w in names}
		socks = {w: os.path.join(sock_dir, w) for w in names}
		stop = threading.Event()
		waits = []
		try:
			keys = {}
			for w in names:
				os.mkdir(dirs[w])
				command(run, ["--fuzznet-dir=" + dirs[w], "--new-root"], None)
				keys[w] = command(run, ["--fuzznet-dir=" + dirs[w], "--prekey"], None)[PREKEY_HOST]
			for w in names:
				started[w] = daemon(run, w, dirs[w], socks[w], extra=["--udp-port=" + port[w]])
				expect(socks[w], w, "set setting host net/address 127.0.0.1 " + port[w], "ok")
			# EACH ASKS M, AND EVERY ODD ONE ITS NEIGHBOUR: a card, a request, a grant.
			pairs = [(w, "m") for w in names[1:]]
			pairs += [(names[i], names[i + 1]) for i in range(1, n - 1, 2)]
			cards = {w: ask(socks[w], "get card " + w).split(" ", 1)[1].strip() for w in names}
			# ONE AT A TIME: twenty-nine requests at once at M, and one was not kept in
			# a minute -- not what this measures.
			for asker, asked in pairs:
				got = ask(socks[asker], "add contact %s %s" % (asked, cards[asked]))
				if got.strip() != "ok " + keys[asked]:
					raise failed("%s's add contact %s answered %r" % (asker, asked, got))
				until = time.monotonic() + 120.0
				while "from %s, waiting" % keys[asker][:16] not in started[asked].log():
					if time.monotonic() > until:
						raise failed("%s never kept %s's request" % (asked, asker))
					time.sleep(0.2)
				expect(socks[asked], asked, "grant request %s %s" % (keys[asker], asker), "ok")

			# c: M ASKED ALL THROUGH, every quarter second.
			def asking():
				while not stop.is_set():
					t = time.monotonic()
					try:
						ok = ask(socks["m"], "status").startswith("ok ")
					except OSError:
						ok = False
					waits.append((time.monotonic() - t, ok))
					time.sleep(0.25)
			watcher = threading.Thread(target=asking, daemon=True)

			# a: the group, and everyone in it.
			made = ask(socks["m"], "add group club").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("a: add group club answered %r" % made)
			gid = made[1]
			watcher.start()
			began = time.monotonic()
			for w in names[1:]:
				expect(socks["m"], "m", "add member club " + w, "ok")
			print("livecheck: a: M made club and added %d in %.1f s" % (n - 1, time.monotonic() - began))

			# b: SETTLED, every host holding the epoch M is at, with N members.
			def where(w):
				name = gid  # by its id, which no name can be (sec 647)
				# NOT ANSWERED IN TIME is not settled, and c says what M did.
				try:
					e = ask(socks[w], "get epoch " + name).split()
					g = ask(socks[w], "get group " + name).split()
				except OSError:
					return (-1, False, 0)
				count = int(g[1]) if len(g) > 1 and g[0] == "ok" else 0
				return (int(e[1]) if len(e) == 3 and e[1].isdigit() else -1,
				        len(e) == 3 and e[2] == "held", count)
			settled = {}
			last = 0.0
			while len(settled) < n and time.monotonic() - began < settle_s:
				top = where("m")[0]
				# M NOT ANSWERING is no epoch to be settled at: c says it.
				if top < 0:
					time.sleep(0.5)
					continue
				for w in names:
					e, held, count = where(w)
					if e == top and held and count == n:
						settled.setdefault(w, time.monotonic() - began)
					else:
						settled.pop(w, None)
				# M MOVED ON MEANWHILE: nobody is settled at the epoch it left.
				if where("m")[0] not in (top, -1):
					settled.clear()
				if time.monotonic() - last > 10.0:
					last = time.monotonic()
					print("livecheck:    %.0f s: %d of %d settled at epoch %d"
					      % (last - began, len(settled), n, top))
				time.sleep(0.5)
			took = time.monotonic() - began
			stop.set()
			watcher.join(10.0)
			lost = sum(int(m.group(1)) for w in names for m in FORK_RE.finditer(started[w].log()))
			made_again = sum(int(m.group(2)) for w in names for m in FORK_RE.finditer(started[w].log()))
			if len(settled) == n and lost:
				raise failed("b: %d hosts settled in %.1f s, and %d act(s) lost a fork on the way, %d "
				             "made again" % (n, max(settled.values()), lost, made_again))
			if len(settled) < n:
				raise failed("b: %d of %d settled in %.0f s; not %s (epoch, held, members); %d act(s) lost "
				             "a fork, %d made again; M names %d host(s)"
				             % (len(settled), n, took, [(w, where(w)) for w in names if w not in settled],
				                lost, made_again, hosts_named(socks["m"]))
				             + said(started, [w for w in names if w not in settled][:1]))
			print("livecheck: b: %d hosts settled in %.1f s; %d act(s) lost a fork, %d made again"
			      % (n, max(settled.values()), lost, made_again))
			worst = max(d for d, ok in waits) if waits else 0.0
			refused = sum(1 for d, ok in waits if not ok)
			held = [l for l in started["m"].log().splitlines() if "held the loop" in l or "held it" in l]
			if refused or worst > ANSWERED_S:
				raise failed("c: M was asked %d times, the longest %.1f s, %d unanswered; it said%s"
				             % (len(waits), worst, refused, "".join("\n  " + l[-200:] for l in held[-6:])))
			print("livecheck: c: M answered %d times, the longest in %.2f s" % (len(waits), worst))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, OSError) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			stop.set()
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a group of %d settled, and its maker answered meanwhile" % n)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
