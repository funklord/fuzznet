#!/usr/bin/env python3
"""Lines let go and conversations cleared, on all of a person's devices: `make livecheck`,
secs 2158, 2159 and 2160.

    python3 tool/live_letgo.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N, L and M are one person's three devices, L and M joined to N's estate. Lines of one
contact are filed on N and carried to the others.

    a  N lets one line go: it is listed at none of the three, its words are out of N's
       store at once and still in L's, where they are held
    b  L off, a copy of its store taken as a backup is. N clears the conversation, and a
       line comes after: N lists that one alone. L starts again and lists the same; then L
       is put back from the copy and starts, and nothing let go is listed at any
    c  L, its copy ahead of what N holds, brings none of it back to N or M: every host's
       store is without the words once the hold is over
    d  M, in somebody else's hands, clears another conversation. L has it cleared; M is
       marked lost at N and L, and what M cleared is listed again there
    e  a group N made with C, another person's: L off, C writes, N reads it and clears the
       group, C writes again. L starts and has both from C's own host, which knows of no
       clear: it lists the second alone, C both
    f  N says the group's lines go after a few seconds. C hears it, and C's stay; N's and
       L's of both writers go, with their words, and what stood before it stays. C, no
       admin, then says the same of its own: what is written after goes at C, what came
       before stays there; its word of it, sent all the same, is passed over at N

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("n", "l", "m")
ALL = WHO + ("c",)
ONE = "c1" * 32
TWO = "c2" * 32
BASE = int(time.time() * 1000) - 3600000
HOLD_MS = 25000


def line_id(k):
	return "%032x" % k


def main(argv):
	if len(argv) != 2:
		print("usage: live_letgo.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_LETGO_HOLD_MS"] = str(HOLD_MS)
	os.environ["FZN_TUNE_FADE_MIN_S"] = "2"
	os.environ["FZN_TUNE_LOST_AGAIN_MS"] = "3000"
	os.environ["FZN_TUNE_FADE_EVERY_MS"] = "1000"
	base = free_slot(41600, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(ALL)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ALL}
		socks = {k: os.path.join(sock_dir, k) for k in ALL}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def listed(who, contact=ONE):
			"""The conversation's lines, newest first: (id, text)."""
			got = []
			while True:
				words = does(who, "list message %s %d" % (contact, len(got))).split()
				shown = words[4:4 + int(words[2])]
				got += [(w.split(",")[2], w.split(",")[8]) for w in shown]
				if words[3] != "1" or not shown:
					return got

		def words_in(who, word):
			"""Whether WORD stands in any file of WHO's store."""
			for at, _, names in os.walk(dirs[who]):
				for name in names:
					try:
						with open(os.path.join(at, name), "rb") as f:
							if word.encode() in f.read():
								return True
					except OSError:
						continue
			return False

		def start(who):
			os.environ["FZN_MACHINE_ID"] = "letgo-" + who
			os.environ["FZN_FAULT_REFUSE_FILE"] = os.path.join(scratch, "refuse-" + who)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def everywhere(what, want, contact=ONE, hosts=WHO, within=90.0):
			for who in hosts:
				until(lambda: "%s: %s lists %s" % (what, who, listed(who, contact)[:6]),
				      lambda: [i for i, _ in listed(who, contact)] == want, within)

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who == "n":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				start(who)
				does_address = "set setting host net/address 127.0.0.1 " + port[who]
				if who != "n":
					code = does("n", "add invite delegable").split()[1]
					until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 30.0)
					until("%s never joined" % who,
					      lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
				until("%s took no address" % who, lambda: said(who, does_address) == "ok", 30.0)
			for k in range(1, 31):
				does("n", "add message %s in %s at %d plainword%d" % (ONE, line_id(k), BASE + 1000 * k, k))
			does("n", "add message %s in %s at %d secretword" % (ONE, line_id(31), BASE + 31000))
			ids = [line_id(k) for k in range(31, 0, -1)]
			everywhere("fixture", ids)
			for who in ("l", "m"):
				until("fixture: %s's lines have no words" % who, lambda: listed(who)[0][1] == "secretword")

			does("n", "remove message %s here in %s" % (ONE, line_id(31)))
			everywhere("a", ids[1:])
			until("a: N's store still has the words", lambda: not words_in("n", "secretword"), 20.0)
			if not words_in("l", "secretword"):
				raise failed("a: L, told by N, erased the words at once: they are held")
			print("livecheck: a: a line let go is listed on none of the three, erased at N and held at L")

			started["l"].stop()
			copy = os.path.join(scratch, "copy")
			shutil.copytree(dirs["l"], copy)
			does("n", "remove message %s here all" % ONE)
			if listed("n"):
				raise failed("b: N lists a cleared conversation: %s" % listed("n")[:4])
			does("n", "add message %s in %s at %d afterword" % (ONE, line_id(40), BASE + 40000))
			everywhere("b", [line_id(40)], hosts=("n", "m"))
			start("l")
			everywhere("b, L started again", [line_id(40)], hosts=("l",))
			started["l"].stop()
			shutil.rmtree(dirs["l"])
			shutil.copytree(copy, dirs["l"])
			start("l")
			everywhere("b, L put back from its copy", [line_id(40)])
			print("livecheck: b: a conversation cleared is empty but for what came after, on a host that was off "
			      "and on one put back from a copy")

			for who in WHO:
				until(lambda: "c: %s's store still has words let go" % who,
				      lambda: not words_in(who, "plainword") and not words_in(who, "secretword"), HOLD_MS / 1000.0 + 60.0)
			everywhere("c", [line_id(40)])
			print("livecheck: c: the words are out of every store once their hold is over")

			for k in range(50, 60):
				does("n", "add message %s in %s at %d otherword%d" % (TWO, line_id(k), BASE + 1000 * k, k))
			two = [line_id(k) for k in range(59, 49, -1)]
			everywhere("d, fixture", two, TWO)
			does("m", "remove message %s here all" % TWO)
			everywhere("d", [], TWO)
			m_key = does("m", "get identity").split()[1]
			started["m"].stop()
			# L'S STORE REFUSES the first time, as a full disk does: asked again until it takes it.
			refuse = os.path.join(scratch, "refuse-l")
			with open(refuse, "w") as f:
				f.write("messages.undo\n")
			for who in ("n", "l"):
				does(who, "add lost %s none" % m_key)
			until("d: L's store refused nothing", lambda: "was not all brought back" in started["l"].log(), 20.0)
			if listed("l", TWO):
				raise failed("d: L's store refused, and lines were brought back")
			os.unlink(refuse)
			everywhere("d, after M was marked lost", two, TWO, ("n", "l"), 20.0)
			if listed("n", TWO)[0][1] != "otherword59":
				raise failed("d: a line brought back at N has no words")
			print("livecheck: d: what a device marked lost cleared is brought back where it was marked")

			os.mkdir(dirs["c"])
			command(run, ["--fuzznet-dir=" + dirs["c"], "--new-root"], None)
			# C'S DAEMON SAYS FOR THE GROUP WHAT ONLY AN ADMIN MAY, as another program could (f).
			os.environ["FZN_TUNE_FADE_SPEAKS"] = "1"
			start("c")
			del os.environ["FZN_TUNE_FADE_SPEAKS"]
			until("e: C took no address",
			      lambda: said("c", "set setting host net/address 127.0.0.1 " + port["c"]) == "ok", 30.0)
			card = does("c", "get card cee").split(" ", 1)[1]
			c_key = does("n", "add contact cee " + card).split()[1]
			started["c"].wait_for(KEPT_RE, "C keeping N's request", within=30.0)
			if c_key != does("c", "get identity").split()[1]:
				raise failed("e: C was added by another key: %s" % c_key)
			does("c", "grant request %s nan" % does("n", "get identity").split()[1])
			gid = does("n", "add group crew").split()[1]
			does("n", "add member crew cee")
			until("e: C never held crew", lambda: gid in said("c", "list group"))
			until("e: L never held crew", lambda: gid in said("l", "list group"))
			started["l"].stop()
			does("c", "add message @%s out %s firstofall" % (gid, "c1" * 16))
			until("e: N never read C's line", lambda: [t for _, t in listed("n", "@" + gid)] == ["firstofall"])
			does("n", "remove message @%s here all" % gid)
			if listed("n", "@" + gid):
				raise failed("e: a group cleared at N lists a line")
			does("c", "add message @%s out %s secondofall" % (gid, "c2" * 16))
			start("l")
			for who in ("n", "l"):
				until(lambda: "e: %s lists %s" % (who, listed(who, "@" + gid)),
				      lambda: [t for _, t in listed(who, "@" + gid)] == ["secondofall"])
			if [t for _, t in listed("c", "@" + gid)] != ["secondofall", "firstofall"]:
				raise failed("e: C's own copies went: %s" % listed("c", "@" + gid))
			print("livecheck: e: a group cleared stays cleared where its lines come again from the member who wrote them")

			crew = "@" + gid

			def texts(who):
				return [t for _, t in listed(who, crew)]

			does("n", "set message %s fade 12" % crew)
			until(lambda: "f: C never heard: %s" % said("c", "get message %s fade" % crew),
			      lambda: said("c", "get message %s fade" % crew).split()[1:3] == ["0", "12"])
			until(lambda: "f: L does not do the same: %s" % said("l", "get message %s fade" % crew),
			      lambda: said("l", "get message %s fade" % crew).split()[1:3] == ["12", "12"])
			# PUT AWAY, and brought back by a line that then goes: back all the same (sec 2180).
			does("n", "set away " + gid)
			does("n", "add message %s out %s fromnnn" % (crew, "f1" * 16))
			does("c", "add message %s out %s fromccc" % (crew, "f2" * 16))
			until(lambda: "f: C has not both: %s" % texts("c"), lambda: {"fromnnn", "fromccc"} <= set(texts("c")))
			until(lambda: "f: L had not both: %s" % texts("l"), lambda: {"fromnnn", "fromccc"} <= set(texts("l")), 11.0)
			for who in ("n", "l"):
				until(lambda: "f: %s lists %s" % (who, texts(who)),
				      lambda: texts(who) == ["fzn:fade/12", "secondofall"])
				if words_in(who, "fromnnn") or words_in(who, "fromccc"):
					raise failed("f: %s holds the words of a line past its time" % who)
			for who in ("n", "l"):
				until(lambda: "f: %s says of the group put away: %s" % (who, said(who, "list away")),
				      lambda: said(who, "list away") == "ok 0 0")
			words = [said(who, "get setting here message/away/" + gid[:48]) for who in ("n", "l")]
			if not any(" back%20" in w for w in words):
				raise failed("f: brought back by a line that is gone, and neither host said so: %r" % words)
			if not {"fromnnn", "fromccc", "secondofall", "firstofall"} <= set(texts("c")):
				raise failed("f: C's lines went by N's word: %s" % texts("c"))
			does("c", "set message %s fade 5" % crew)
			does("c", "add message %s out %s fromcagain" % (crew, "f3" * 16))
			if "fromcagain" not in texts("c"):
				raise failed("f: C lists none of its new line")
			until(lambda: "f: C keeps its line past its time: %s" % texts("c"), lambda: "fromcagain" not in texts("c"))
			if not {"fromnnn", "fromccc", "firstofall"} <= set(texts("c")):
				raise failed("f: C's older lines went by a later word: %s" % texts("c"))
			does("c", "add message %s out %s fromclast" % (crew, "f4" * 16))
			until(lambda: "f: N never read C's last line: %s" % texts("n"), lambda: "fromclast" in texts("n"), 11.0)
			if "fzn:fade/5" in texts("n") or said("n", "get message %s fade" % crew).split()[1:3] != ["12", "12"]:
				raise failed("f: a member who is no admin said it for the group")
			print("livecheck: f: lines go after the time their own person gave them, at N and L and then at C")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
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
	print("livecheck: lines let go stay gone on every device, and what a lost one let go comes back")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
