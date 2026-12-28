#!/usr/bin/env python3
"""Two builds that talk and miss something of each other: `make livecheck-faults`, sec 2167.

funk has a computer, A, and a laptop, L. Bob, a friend, has B. Each says the level
of its fuzznet (wire/level.h): A and L in a setting the estate reads, A and B by
asking each other. What each lists is `list version part`.

    a  all three of this build: from the moment L joins, and for four rounds after
       Bob is a friend, none lists anybody, and A asked B its level once at most
    b  B on another build, a level behind: A lists B at 1, Bob's, and B lists A at 3,
       with no alarm at A, a friend's not being funk's to update; and B updated,
       both lists are empty at once, B saying so as it starts
    c  B and A started again, B on a build from before levels, which neither says nor
       answers: A lists it at 0, and a line still goes each way
    d  L gone, and M, another of funk's, joins on a build from before levels: A lists
       it at 0, and the alarm `fzn.version.part.` and the first 16 hex of its key
       says what may not get through; a file named at M lands at A all the same, asked
       of M without the rule's envelope (sec 2068), which such a build refuses whole;
       M updated, the list and the alarm are empty

Run with a second fuzznetd, an old one, and phases c and d are B and M on that, its
own frames and all: how what this adds was shown to do an old host no harm.

    live_wire_level.py FUZZNETD [OLD_FUZZNETD]

Run against the faults build, whose FZN_TUNE_WIRE_LEVEL and _WIRE_LEVEL_MUTE are the
other builds. BOUNDED FROM INSIDE as live_twin.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0
WHO = ("a", "l", "b", "m")
TUNES = ("FZN_TUNE_WIRE_LEVEL", "FZN_TUNE_WIRE_LEVEL_MUTE")


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_wire_level.py FUZZNETD [OLD_FUZZNETD]", file=sys.stderr)
		return 2

	class run:
		pass

	new = os.path.abspath(argv[1])
	old = os.path.abspath(argv[2]) if len(argv) == 3 else None
	run.fuzznetd = new
	run.started = []
	base = free_slot(57300, 4, 40, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		# An alarm cleared as soon as its check finds nothing, where that waits out a start's five minutes.
		os.environ.update({"FZN_TUNE_ALARM_GRACE_MS": "1", "FZN_TUNE_ALARMS_EVERY_MS": "1000",
		                   # A host switched off may be the one nearest by key to say an alarm, sec 2166.
		                   "FZN_TUNE_SPEAK_STEP_MS": "1000"})
		# THE MACHINE'S LOCKS this run's alone, never the user's own (sec 1948).
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, **tunes):
			"""`who` started: this build, or with `before` the one from before levels."""
			before = tunes.pop("before", False)
			for t in TUNES:
				os.environ.pop(t, None)
			for t, v in tunes.items():
				os.environ["FZN_TUNE_" + t] = v
			if before and not old:
				os.environ["FZN_TUNE_WIRE_LEVEL_MUTE"] = "2"
			os.environ["FZN_MACHINE_ID"] = "wire-level-" + who
			run.fuzznetd = old if before and old else new
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			run.fuzznetd = new

		def down(who):
			started.pop(who).stop()

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within=120.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def part(who):
			"""{host: (level, whose)} as `who` lists them."""
			words = does(who, "list version part").split()
			if len(words) < 4 or words[1] == "0":
				raise failed("%s listed %r" % (who, words[:5]))
			return {r.split(",")[0]: (int(r.split(",")[1]), r.split(",")[3]) for r in words[4:]}

		def alarms(who):
			return [r for r in said(who, "list alarm 0").split()[4:] if ",fzn.version.part." in r]

		def asked(who, host):
			return sum(1 for l in started[who].log().splitlines()
			           if host[:8] + " is asked its fuzznet's level" in l)

		def rounds(who):
			return sum(1 for l in started[who].log().splitlines() if "contact pass: 1 contact(s) asked" in l)

		def joins(who, **tunes):
			"""`who` a device of funk's, A listing nobody all the while unless it is `before`."""
			os.mkdir(dirs[who])
			up(who, **tunes)
			code = does("a", "add invite delegable").split()[1]
			until("fixture: %s never joined A" % who, lambda: said(who, "add join " + code).startswith("ok"), 30.0)
			until("fixture: %s is not funk's" % who, lambda: said(who, "get identity").split()[2] == funk, 90.0)
			until("fixture: %s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 90.0)
			return said(who, "get identity").split()[1]

		def line(sender, to, taker, word):
			"""A line from `sender` to the user `to`, whose host is `taker`."""
			text = "%s_%s" % (word, sender)
			does(sender, "add message %s out %s %s" % (to, (text.encode().hex() + "0" * 32)[:32], text))
			whose = bob if sender == "b" else funk
			until("%s: a line from %s never reached %s" % (word, sender, taker),
			      lambda: text in said(taker, "list message " + whose), 180.0)

		try:
			for who in ("a", "b"):
				os.mkdir(dirs[who])
				os.environ["FZN_MACHINE_ID"] = "wire-level-" + who
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			funk, bob = (said(w, "get identity").split()[1] for w in ("a", "b"))

			# a: ALL OF THIS BUILD. L watched from its joining: a level not read yet is not an old one.
			laptop = joins("l")
			end = time.monotonic() + 75.0
			while time.monotonic() < end:
				for who in ("a", "l"):
					if part(who):
						raise failed("a: a device that has just joined is said to be behind: %s lists %r" % (who, part(who)))
				time.sleep(1.0)
			until("a: L never said its level to the estate",
			      lambda: said("a", "get setting host=%s host/wire-level" % laptop).endswith(" 3"), 90.0)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b", "get card bob").split(" ", 1)[1])
			does("a", "add contact bob " + path)
			until("fixture: funk's request never reached B", lambda: funk in said("b", "list request"), 60.0)
			does("b", "grant request %s funk" % funk)
			until("fixture: B never kept A as funk's", lambda: funk in said("b", "list device funk"), 180.0)
			was = rounds("a")
			until("a: A's talks with B stopped", lambda: rounds("a") >= was + 4, 330.0)
			for who in ("a", "b", "l"):
				if part(who):
					raise failed("a: hosts of one build miss nothing, and %s lists %r" % (who, part(who)))
			n = asked("a", bob), asked("b", funk)
			if not 1 <= n[0] + n[1] <= 2:
				raise failed("a: in four rounds A asked B its level %d time(s) and B A %d, not once a start" % n)
			print("livecheck: a: one build: nobody listed, a device joining watched for 75 s; %d and %d question(s) in "
			      "%d rounds" % (n + (rounds("a"),)))

			# b: B A LEVEL BEHIND, then updated.
			down("b")
			up("b", WIRE_LEVEL="1")
			until(lambda: "b: A lists %r, not B a level behind" % part("a"), lambda: part("a") == {bob: (1, bob)}, 150.0)
			until(lambda: "b: B lists %r, not A a level ahead" % part("b"),
			      lambda: part("b").get(funk) == (3, funk), 150.0)
			if alarms("a"):
				raise failed("b: a friend's fuzznet is an alarm of funk's: %r" % alarms("a"))
			down("b")
			up("b")
			began = time.monotonic()
			until(lambda: "b: B updated, and A lists %r" % part("a"), lambda: not part("a"), 150.0)
			print("livecheck: b: a friend a level behind listed at both, and let go %.0f s after its update"
			      % (time.monotonic() - began))

			# c: B FROM BEFORE LEVELS. A started again too, as it asks a host it has asked once a day.
			down("b")
			down("a")
			up("b", before=True)
			up("a")
			until(lambda: "c: A lists %r, not B from before levels" % part("a"), lambda: part("a") == {bob: (0, bob)}, 150.0)
			line("a", bob, "b", "to_old")
			line("b", funk, "a", "from_old")
			print("livecheck: c: a friend from before levels listed at 0, and a line went each way")

			# d: M FROM BEFORE LEVELS, a device of funk's; and then updated.
			down("l")
			other = joins("m", before=True)
			until(lambda: "d: A lists %r, not M from before levels" % part("a"),
			      lambda: part("a").get(other) == (0, "-"), 240.0)
			subject = ",fzn.version.part.%s," % other[:16]
			until(lambda: "d: A has no alarm of M: %r" % alarms("a"),
			      lambda: any(subject in r for r in alarms("a")), 90.0)
			got = alarms("a")
			if len(got) != 1 or ",warning," not in got[0] or "groups%20and%20shared%20notes%20may%20not" not in got[0]:
				raise failed("d: A's alarm does not say what may not get through: %r" % got)
			does("a", "set setting estate x/after 1")
			until("d: a setting of A's never reached M", lambda: said("m", "get setting estate x/after").endswith(" 1"), 150.0)
			listed = os.path.join(scratch, "list.txt")
			landed = os.path.join(scratch, "landed")
			with open(listed, "w") as f:
				f.write("".join("one more line %d\n" % i for i in range(20000)))
			does("a", "set setting host named/block-ads " + landed)
			does("m", "add named block-ads " + listed)
			until(lambda: "d: a file named at M never landed at A: %r" % said("a", "list named"),
			      lambda: os.path.exists(landed) and open(landed).read() == open(listed).read(), 180.0)
			down("m")
			up("m")
			until(lambda: "d: M updated, and A lists %r" % part("a"), lambda: other not in part("a"), 240.0)
			until(lambda: "d: M updated, and the alarm stands: %r" % alarms("a"), lambda: not alarms("a"), 90.0)
			print("livecheck: d: a device from before levels listed and an alarm, both gone once it was updated; a file named at "
			      "it landed meanwhile")
		except failed as err:
			print("live_wire_level.py: %s" % err, file=sys.stderr)
			for who, d in sorted(started.items()):
				tail = [l for l in d.log().splitlines() if "node/version" in l][-8:]
				print("  %s: %s" % (who, "\n     ".join(tail)), file=sys.stderr)
			return 1
		finally:
			for who in list(started):
				down(who)
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = b"fuzznetd" in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: what two builds miss of each other was said, and let go once updated")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
