#!/usr/bin/env python3
"""A round's first questions in one message: project.md sec 2174.

Six stores over loopback: R a root and five members joined to it, rounds of
3 s and turns of three siblings, so each member's four take turns. Run against
`make fuzznetd-faults`' daemon.

    a  the estate standing still, each member's rounds ask each peer once: the
       opening, every question in it answered as expected but the clock's; no
       step after it asks what it asked, and a sibling asked in its turn is
       said hello to once a round and not at every hello
    b  a setting written at one member is read at every other: what differs is
       gone into as it was, by its buckets
    c  a member that answers no opening, as a host from before this one does:
       every other asks it each question alone, and says so once; what it
       writes reaches them, and what they write reaches it
    d  a sibling that relays is said hello to at every hello, as before

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon checked
gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_estate_sums import answering  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0

MEMBERS = 5
ROUND_S = 3.0
TURN = 3
# A MEMBER'S ROUND, every peer's opening and the steps it saves: rounds in
# which it asked nothing else but a group's or a journal's rare question.
IDLE_ROUNDS = 6
OPENING_RE = re.compile(r"the opening with \S+: (\d+) question\(s\) answered as expected, (\d+) otherwise, (\d+) to be "
                        r"asked alone, in (\d+) byte\(s\)")
ASKED_RE = re.compile(r"asked since the round before \([^)]*\):((?: \d+\.\d+:\d+/\d+/\d+/\d+)*)")
ALONE = "answered no opening, as an older host does"
NO_HELLO = re.compile(r"no hello again this round to (\d+) sibling\(s\)")


def commands():
	"""The numbers of the commands an opening saves, from wire/cmd.h."""
	out = {}
	here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "wire", "cmd.h")
	with open(here) as f:
		for m in re.finditer(r"#define FZN_CMD_(\w+) (\d+)u", f.read()):
			out[m.group(1)] = m.group(2)
	return out


def rounds_asked(log):
	"""Every round's asks, `cmd.sub` to how many, from the lines at its end."""
	return [{w.split(":")[0]: int(w.split(":")[1].split("/")[0]) for w in m.group(1).split()}
	        for m in ASKED_RE.finditer(log)]


def main(argv):
	if len(argv) != 2:
		print("usage: live_round_opening.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = str(int(ROUND_S))
	os.environ["FZN_TUNE_SIBLINGS_A_ROUND"] = str(TURN)
	os.environ["FZN_TUNE_HELLO_EVERY_S"] = "1"
	cmd = commands()
	saved = {"%s.%s" % (cmd[c], sub): name for c, sub, name in (
		("MEMBERS", 14, "members"), ("RECONCILE", 27, "reconcile"), ("REACH", 68, "routing"),
		("CONTACTS", 57, "contacts' revocations"), ("CONTACTS", 53, "contacts' rows"),
		("CONTACTS", 82, "contacts' devices"), ("NOTES", 19, "notes' keys"), ("NOTES", 7, "notes' purges"),
		("GROUPS", 39, "groups' acts"), ("GROUPS", 41, "groups' lines"))}
	who = ["r"] + ["m%d" % i for i in range(MEMBERS)]
	members = who[1:]
	base = free_slot(41000, 32, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzo.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, keys = {}, {}

		def up(k, env=None):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			for name, value in (env or {}).items():
				os.environ[name] = value
			try:
				started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)
			finally:
				for name in env or {}:
					del os.environ[name]
			until = time.monotonic() + 120.0
			while not answering(socks[k]):
				if time.monotonic() > until:
					raise failed("%s: not answering" % k)
				time.sleep(0.2)

		def wait(what, true, seconds=90.0):
			until = time.monotonic() + seconds
			while not true():
				if time.monotonic() > until:
					raise failed("%s, in %.0f s" % (what, seconds))
				time.sleep(0.3)

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in members:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")

			# A GROUP WITH A LINE AND A NOTE, so that every step has something to ask.
			group = ask(socks["m1"], "add group walk").split()
			if group[:1] != ["ok"]:
				raise failed("no group made at m1: %r" % group)
			expect(socks["m1"], "m1", "add message @walk out %s a-line" % os.urandom(16).hex(), "ok")
			if not ask(socks["m1"], "add note %s first" % ("0" * 64)).startswith("ok "):
				raise failed("no note written at m1")

			# a: rounds in which nothing but the opening is asked.
			def idle(k):
				"""Whether `k`'s last IDLE_ROUNDS rounds asked openings and none of what they save."""
				last = rounds_asked(started[k].log())[-IDLE_ROUNDS:]
				return len(last) == IDLE_ROUNDS and all(
					r.get(cmd["OPENING"] + ".1", 0) >= 1 and not any(r.get(s) for s in saved) for r in last)

			try:
				wait("a: every member's rounds asking in one message what they ask of a peer",
				     lambda: all(idle(k) for k in members), 180.0)
			except failed as e:
				raise failed("%s; their last rounds asked: %s" % (e, "; ".join(
					"%s %s" % (k, [{saved.get(s, s): n for s, n in r.items()} for r in rounds_asked(started[k].log())[-3:]])
					for k in members if not idle(k))))
			seen = [m.groups() for k in members for m in list(OPENING_RE.finditer(started[k].log()))[-6:]]
			good = [s for s in seen if int(s[0]) >= 7 and int(s[1]) <= 1 and int(s[2]) == 0]
			if len(good) * 4 < len(seen) * 3:
				raise failed("a: of the last %d openings, %d were answered as expected but for the clock: %s"
				             % (len(seen), len(good), seen))
			asks = [sum(r.values()) for k in members for r in rounds_asked(started[k].log())[-IDLE_ROUNDS:]]
			held = [int(m.group(1)) for k in members for m in NO_HELLO.finditer(started[k].log())]
			if not held or max(held) != TURN:
				raise failed("a: siblings in their turn were said hello to at every hello: %d line(s), the most %d held"
				             % (len(held), max(held or [0])))
			print("livecheck: a: %d members' rounds asked %.1f questions each, %d of %d openings as expected, the "
			      "answer %s bytes" % (MEMBERS, sum(asks) / float(len(asks)), len(good), len(seen),
			                           sorted(int(s[3]) for s in good)[len(good) // 2]))

			# b: news still travels.
			expect(socks["m1"], "m1", "set setting host x/news one", "ok")
			wait("b: a setting written at m1 not read at every other host",
			     lambda: all(ask(socks[k], "get setting host=%s x/news" % keys["m1"]).split()[-1:] == ["one"] for k in who))
			print("livecheck: b: a setting written at one member read at all %d hosts" % len(who))

			# AND WHAT CROSSED SINCE THE ROUND BEGAN is asked about, not taken from
			# before it: a round that pushed a peer a record asks it the steps' questions alone.
			had = len(rounds_asked(started["m1"].log()))
			note = ask(socks["m1"], "add note %s second" % ("0" * 64)).split()
			if note[:1] != ["ok"]:
				raise failed("b: no note written at m1: %r" % note)
			pushed = lambda: [r for r in rounds_asked(started["m1"].log())[had:] if r.get(cmd["EXCHANGE"] + ".5")]
			wait("b: a note written at m1 was pushed to nobody", pushed)
			asked = pushed()[0]
			if not asked.get(cmd["CONTACTS"] + ".57"):
				raise failed("b: the peers m1's round pushed a note to were taken at what they said before it: %r" % asked)
			wait("b: a note written at m1 not read at every member",
			     lambda: all("second" in ask(socks[k], "get note %s" % note[1]) for k in members))
			print("livecheck: b: a peer pushed a note is asked anew in that round, and the note read at every member")

			# c: a host from before this.
			started["m2"].stop()
			up("m2", {"FZN_TUNE_OPENING_UNKNOWN": "1"})
			others = [k for k in members if k != "m2"]
			wait("c: not every other member found m2 to answer no opening",
			     lambda: all(ALONE in started[k].log() for k in others), 120.0)
			expect(socks["m2"], "m2", "set setting host x/old two", "ok")
			wait("c: what a host that answers no opening wrote not read at every other",
			     lambda: all(ask(socks[k], "get setting host=%s x/old" % keys["m2"]).split()[-1:] == ["two"] for k in who))
			expect(socks["m3"], "m3", "set setting host x/new three", "ok")
			wait("c: what another wrote not read at the host that answers no opening",
			     lambda: ask(socks["m2"], "get setting host=%s x/new" % keys["m3"]).split()[-1:] == ["three"])
			again = {k: started[k].log().count(ALONE) for k in others}
			if max(again.values()) > 1:
				raise failed("c: a host that answers no opening was sent another within its rounds: %r" % again)
			print("livecheck: c: a host that answers no opening was asked each question alone, and news went both ways")

			# d: one that relays is told where this host is, however its turn comes.
			for k in who:
				expect(socks[k], k, "set setting host relay/enabled 1", "ok")
			time.sleep(3 * ROUND_S)
			marks = {k: len(started[k].log()) for k in members}
			wait("d: siblings that relay were left without a hello",
			     lambda: all(started[k].log()[marks[k]:].count("a round's end, ") >= 4 for k in members), 120.0)
			held = {k: len(NO_HELLO.findall(started[k].log()[marks[k]:])) for k in members}
			if any(held.values()):
				raise failed("d: siblings that relay were said hello to once a round: %r" % held)
			print("livecheck: d: siblings that relay are said hello to at every hello")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a round's first questions in one message")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
