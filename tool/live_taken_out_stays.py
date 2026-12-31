#!/usr/bin/env python3
"""A member taken out of a group who puts themselves back: `make
livecheck-faults`, sec 2230.

Three stores over loopback on the faults build, A (al), B (bea) and C (cyn), each
its own person's and each the others' contact, all three in A's group crew. C
runs with FZN_TUNE_GROUP_PUT_SELF_BACK=1: once C's log takes C out, its host
cuts the log to before that and signs an act there until one hashes lower
than the removal, at every round. The log is longer than an answer, each host's cut
short by FZN_TUNE_GROUP_ACTS_PAGE, so a line is read to where it parts by asks.

    a  A takes C out. B must hear it within 180 s, and once a host has it out
       C may never be in the group there again, while C tries at least three
       times more -- each only after it was told of the removal again, for which
       it has to read A's or B's line past the first answer
    b  A, who took C out, stops. C tries at least twice more against B alone,
       and must stay out there. The group's epoch at B has moved past the
       last C holds, and C must hold no later one.

On a daemon where the lower hash of two acts at one place stands, C is in the
group again at both within a round or two.

With OLD_FUZZNETD, a build from before sec 2230 (`make livecheck-out-upgrade
OLD_BUILD=DIR`), B runs that, the log is short and nothing is cut:

    c  B takes C's line, whose act hashes lower. A must keep C out, and say
       within 420 s that B keeps another line of the log. Then B is started
       again on the daemon under test, over the same store, and must have C
       out within 180 s, and A say that B keeps the other line no more

BOUNDED FROM INSIDE as live_group_newcomer.py is: one deadline, each daemon
in its own process group, and every daemon checked gone.

Usage: live_taken_out_stays.py FAULTS_FUZZNETD [OLD_FUZZNETD]. Exit 0 on a pass, 1 on a
failure, 2 on bad arguments or no OLD_FUZZNETD there.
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
from live_groups import PREKEY_HOST, epoch, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0

# HOW LONG a member's host may take to hear of a removal: a pull or two, 60 s
# apart, and the machine's load.
HEARD_WITHIN = 180.0
# HOW LONG C may take to try so often: a round a try at the least.
TRIES_WITHIN = 420.0
SETTLE = 150.0
# WHAT AN ANSWER HOLDS, in octets, little more than the largest act; and how many
# acts are made before C is taken out, each about 380.
PAGE = "6000"
ACTS = 30
TRY_RE = re.compile(r"put its own person back into group")


def until(what, test, within=SETTLE):
	"""`test()` true within `within` seconds, or failed naming `what`."""
	end = time.monotonic() + within
	while not test():
		if time.monotonic() > end:
			raise failed("%s, not within %.0f s" % (what() if callable(what) else what, within))
		time.sleep(0.5)
	return within - (end - time.monotonic())


def tail(d):
	told = [l[-260:] for l in d.log().splitlines() if "node/groups" in l]
	return "".join("\n  " + l for l in told[-25:])


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_taken_out_stays.py PATH_TO_FAULTS_FUZZNETD [OLD_FUZZNETD]", file=sys.stderr)
		return 2
	old = os.path.abspath(argv[2]) if len(argv) == 3 else None
	if old and not os.access(old, os.X_OK):
		print("livecheck: no old fuzznetd at %s" % old, file=sys.stderr)
		return 2

	class run:
		pass

	new = run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(57500, 3, 60, 3)
	name = {"a": "al", "b": "bea", "c": "cyn"}
	port = {k: str(base + i) for i, k in enumerate(name)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		turns = {k: 0 for k in port}

		def up(who, knobs={}, binary=new):
			turns[who] += 1
			run.fuzznetd = binary
			os.environ.update(knobs)
			try:
				started[who] = daemon(run, "%s%d" % (who, turns[who]), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				run.fuzznetd = new
				for k in knobs:
					os.environ.pop(k, None)

		def pair(asker, asked):
			"""`asker` asks `asked` by the card, who approves."""
			card = ask(socks[asked], "get card " + name[asked])
			if not card.startswith("ok FZC1:"):
				raise failed("get card at %s answered %r" % (asked.upper(), card))
			got = ask(socks[asker], "add contact %s %s" % (name[asked], card.split(" ", 1)[1].strip()))
			if got.strip() != "ok " + keys[asked]:
				raise failed("%s's add contact %s answered %r" % (asker.upper(), name[asked], got))
			started[asked].wait_for(re.compile(r"a contact request from %s, waiting" % keys[asker][:16]),
			                        "%s keeping %s's request" % (asked.upper(), asker.upper()), within=90.0)
			expect(socks[asked], asked, "grant request %s %s" % (keys[asker], name[asker]), "ok")

		def held(who):
			"""`who`'s members of crew, none while it holds no such group."""
			try:
				return members(socks[who], who, "crew")
			except failed:
				return []

		def tries():
			return len(TRY_RE.findall(started["c"].log()))

		def stays_out(phase, at, more):
			"""C trying `more` times on, while none of `at` has it in."""
			was, began = tries(), time.monotonic()
			while tries() < was + more:
				for who in at:
					if len(held(who)) != 2:
						raise failed("%s: C is in crew again at %s, %.0f s on and after %d tries: %r; %s's log%s"
						             % (phase, who.upper(), time.monotonic() - began, tries() - was, held(who),
						                who.upper(), tail(started[who])))
				if time.monotonic() - began > TRIES_WITHIN:
					raise failed("%s: fixture: C tried %d times and not %d within %.0f s; C's log%s"
					             % (phase, tries() - was, more, TRIES_WITHIN, tail(started["c"])))
				time.sleep(0.5)
			return time.monotonic() - began

		def mixed(held, up, tries):
			# c: B OF AN OLDER BUILD, by the lower hash alone.
			until(lambda: "c: fixture: C never put itself back; C's log%s" % tail(started["c"]), lambda: tries() > 0,
			      HEARD_WITHIN)
			until(lambda: "c: fixture: the old B did not take C's line: %r; B's log%s" % (held("b"), tail(started["b"])),
			      lambda: len(held("b")) == 3 and len(held("a")) == 2, HEARD_WITHIN)
			said = "host %s keeps another line of group" % keys["b"][:8]

			def told():
				if len(held("a")) != 2:
					raise failed("c: C is in crew again at A, by the old B's word; A's log%s" % tail(started["a"]))
				return said in started["a"].log()

			took = until(lambda: "c: A never said that the old B keeps another line; B has %r; A's log%s\nB's log%s"
			             % (held("b"), tail(started["a"]), tail(started["b"])), told,
			             TRIES_WITHIN)
			started["b"].stop()
			up("b")
			mended = until(lambda: "c: B, updated, still has C in crew: %r; B's log%s" % (held("b"), tail(started["b"])),
			               lambda: len(held("b")) == 2, HEARD_WITHIN)
			until(lambda: "c: A never said that B keeps the other line no more; A's log%s" % tail(started["a"]),
			      lambda: re.search(r"host %s keeps another line of group \w+'s log no more" % keys["b"][:8],
			                        started["a"].log()), HEARD_WITHIN)
			print("livecheck: c: A kept C out and said in %.0f s that the old B does not; B, updated, had it out in %.0f s"
			      % (took, mended))

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				run.fuzznetd = old if old and who == "b" else new
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			run.fuzznetd = new
			page = {} if old else {"FZN_TUNE_GROUP_ACTS_PAGE": PAGE}
			up("a", page)
			up("b", page, old or new)
			up("c", dict(page, FZN_TUNE_GROUP_PUT_SELF_BACK="1"))
			for who in port:
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			pair("b", "a")
			pair("c", "a")
			pair("c", "b")
			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("add group crew answered %r" % made)
			expect(socks["a"], "a", "add member crew bea", "ok")
			expect(socks["a"], "a", "add member crew cyn", "ok")
			# FEW ENOUGH FOR ONE ANSWER where B is old, which gives no more.
			for i in range(0 if old else ACTS):
				expect(socks["a"], "a", "set group crew backfill %d" % (i % 2), "ok")
			for who in ("b", "c"):
				until("fixture: %s never held crew's secret" % who.upper(),
				      lambda: len(held(who)) == 3 and epoch(socks[who], who, "crew")[1])
			if tries():
				raise failed("fixture: C put itself back before it was out")

			# a: TAKEN OUT.
			expect(socks["a"], "a", "remove member crew cyn", "ok")
			if old:
				mixed(held, up, tries)
				return 0
			took = until(lambda: "a: B still has C in crew: %r; B's log%s" % (held("b"), tail(started["b"])),
			             lambda: len(held("b")) == 2, HEARD_WITHIN)
			until(lambda: "a: fixture: C never heard it was out; C's log%s" % tail(started["c"]), lambda: tries() > 0,
			      HEARD_WITHIN)
			spent = stays_out("a", ("a", "b"), 3)
			print("livecheck: a: C was out at B in %.0f s, and three more tries in %.0f s put it back nowhere"
			      % (took, spent))

			# b: WHO TOOK IT OUT IS GONE.
			until("b: B holds no secret of an epoch past C's", lambda: epoch(socks["b"], "b", "crew")[1])
			started.pop("a").stop()
			spent = stays_out("b", ("b",), 2)
			at_b, at_c = epoch(socks["b"], "b", "crew"), epoch(socks["c"], "c", "crew")
			if at_c[1] and at_c[0] >= at_b[0]:
				raise failed("b: C holds epoch %d of crew, and B's is %d" % (at_c[0], at_b[0]))
			print("livecheck: b: with A gone two more in %.0f s did neither; B is at epoch %d, C holds none past %d"
			      % (spent, at_b[0], at_c[0] if at_c[1] else at_c[0] - 1))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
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
							alive = any(b.encode() in line for line in (f.read(),) for b in (new, old) if b)
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a member taken out stays out, whatever they sign")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
