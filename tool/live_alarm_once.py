#!/usr/bin/env python3
"""What every host of an estate sees is said by one of them: sec 2166.

Six stores over loopback: R a root and five members joined to it. A machine
gone silent was an alarm of each of the others, a record of each carried to
all, and a row of each to whoever read them. Run against `make
fuzznetd-faults`' daemon, whose silence, passes and turns are made short.

    a  a member stops: the host nearest it by key says so, by the name its person
       gave it (sec 2198), and no other does for 45 s, more than two hosts' turns
    b  marked seen, and that host stopped too: the next says it, with the
       first's SINCE, so it is listed once and seen still
    c  both started again: nobody says it
    d  the member stops again, and the nearest does not find it silent: the
       next says it, a turn later
    e  those that say it stop too, and the member is back: it takes the alarm
       back itself, and calls none of those off silent before it has listened
    f  all there, and one of them started with an older build's level: it says so
       itself, one alarm however many are newer (sec 2198), and what another said
       of it is taken back
    g  that one taken out of the estate and switched off: nobody says it is silent,
       for more than a silence and two turns

Against a daemon where each says what it sees, phase a counts five.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 950.0

MEMBERS = 5
ROUND_S = "3"
ASKED_RE = re.compile(r"a sibling in this round's turn: 127\.0\.0\.1 port (\d+)")
TUNES = {"FZN_TUNE_SILENT_ALARM_MS": "20000", "FZN_TUNE_ALARMS_EVERY_MS": "2000",
         "FZN_TUNE_ALARM_GRACE_MS": "2000", "FZN_TUNE_SPEAK_STEP_MS": "20000",
         "FZN_TUNE_SPEAK_HEARD_MS": "20000", "FZN_TUNE_SILENT_LISTEN_MS": "30000"}


def main(argv):
	if len(argv) != 2:
		print("usage: live_alarm_once.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	os.environ.update(TUNES)
	who = ["r"] + ["m%02d" % i for i in range(MEMBERS)]
	members = who[1:]
	base = free_slot(36000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}
		keys = {}

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			# A MACHINE EACH: two programs of one say nothing of each other.
			os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
			started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)

		def says(k, gone, what="silent"):
			"""{host: since} of those whose alarm that `gone` is silent, or `what`, stands, as `k` holds them."""
			out = {}
			for row in rows_of(k, "list listed alarm"):
				if "fzn.%s.%s" % (what, keys[gone][:16]) in row:
					value = row.split(",", 1)[1].replace("%20", " ").split()
					out[row.split(".")[0]] = int(value[1])
			return out

		def rows_of(k, line):
			"""Every row of a listing `ok FROM SHOWN MORE ROW...`, page by page."""
			rows, at = [], 0
			for _ in range(100):
				words = ask(socks[k], "%s %d" % (line, at)).split()
				if len(words) < 4 or words[0] != "ok":
					break
				rows += words[4:]
				at = int(words[1]) + int(words[2])
				if words[3] != "1" or words[2] == "0":
					break
			return rows

		def said_ever(k, sayer):
			"""How many records of `sayer`'s that a host is silent `k` holds, taken back or not."""
			return len([r for r in rows_of(k, "list record under list/alarm/%s." % keys[sayer][:16]) if "fzn.silent." in r])

		def listed(k, gone):
			return [r for r in rows_of(k, "list alarm") if "fzn.silent." + keys[gone][:16] in r]

		def nearest(gone, among):
			return min(among, key=lambda k: int(keys[k][:16], 16) ^ int(keys[gone][:16], 16))

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in members:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
			for k in who:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")


			keys["r"] = ask(socks["r"], "get identity").split()[1]

			# a: every member hears every other, so each would say one of them is silent.
			until("a: the members never all asked one another",
			      lambda: all(len(set(ASKED_RE.findall(started[k].log()))) >= MEMBERS - 1 for k in members), 120.0)
			gone = members[0]
			left = [k for k in who if k != gone]
			expect(socks[gone], gone, "set setting host host/name cellar%20server", "ok")
			until("a: its name never reached every host",
			      lambda: all("cellar" in ask(socks[k], "get setting host=%s host/name" % keys[gone]) for k in left), 60.0)
			started[gone].stop()
			first = nearest(gone, left)
			most = {}
			end = time.monotonic() + 90.0
			while time.monotonic() < end:
				for k in left:
					now = says(k, gone)
					if len(now) > len(most):
						most = now
						began = time.monotonic()
				if most and time.monotonic() - began > 45.0:
					break
				time.sleep(1.0)
			if list(most) != [keys[first][:16]]:
				raise failed("a: %s was said silent by %s, and not by %s alone, the nearest of %d hosts"
				             % (gone, sorted(most), keys[first][:16], len(left)))
			since = most[keys[first][:16]]
			said = "".join(listed(first, gone))
			if "cellar%20server%20has%20not%20been%20heard" not in said or keys[gone][:16] in said.rsplit(",", 1)[1]:
				raise failed("a: the alarm does not name the machine by its name: %r" % said)
			print("livecheck: a: of %d hosts that missed one, the nearest alone said it" % len(left))

			# b: that one goes too: the next says it, listed once, seen already and since the same.
			watch = [k for k in left if k != first]
			expect(socks[watch[0]], watch[0], "set alarm %s fzn.silent.%s seen" % (keys[first][:16], keys[gone][:16]), "ok")
			until("b: the mark of having seen it did not reach every host",
			      lambda: all(",1," in "".join(listed(k, gone)) for k in watch), 60.0)
			started[first].stop()
			second = keys[nearest(gone, watch)][:16]
			until(lambda: "b: the next nearest, %s, never said it: %r" % (second, says(watch[0], gone)),
			      lambda: all(says(k, gone).get(second) == since for k in watch), 120.0)
			for k in watch:
				rows = listed(k, gone)
				if len(rows) != 1 or ",1," not in rows[0]:
					raise failed("b: %s lists it %d time(s), seen as it was: %r" % (k, len(rows), rows))
			print("livecheck: b: the nearest gone, the next said it, since the same time: one row, still seen")

			# c: both back: the first takes it back, and the second.
			up(gone)
			# ITS OWN SILENCE A LONG ONE, for d.
			os.environ["FZN_TUNE_SILENT_ALARM_MS"] = "3000000"
			try:
				up(first)
			finally:
				os.environ["FZN_TUNE_SILENT_ALARM_MS"] = TUNES["FZN_TUNE_SILENT_ALARM_MS"]
			until(lambda: "c: heard again, it is still said silent: %r" % says(watch[0], gone),
			      lambda: not any(says(k, gone) for k in watch), 120.0)
			print("livecheck: c: heard again, nobody says it")

			# d: the nearest is there and does not say it: the next does, a turn later.
			until("d: the hosts never all heard one that was back",
			      lambda: all(len(set(ASKED_RE.findall(started[k].log()))) >= MEMBERS - 1 for k in (gone, first)
			                  if k != "r"), 120.0)
			started[gone].stop()
			until(lambda: "d: the nearest saying nothing, the next, %s, never said it: %r" % (second, says(watch[0], gone)),
			      lambda: second in says(watch[0], gone), 200.0)
			print("livecheck: d: the nearest saying nothing, the next nearest said it")

			# e: the ones that say it go, and it comes back: it takes that back itself.
			sayers = [k for k in who if keys[k][:16] in says(watch[0], gone)]
			for k in sayers:
				started[k].stop()
			rest = [k for k in watch if k not in sayers]
			before = said_ever(rest[0], gone)
			up(gone)
			began = time.monotonic()
			until("e: %s: not answering" % gone, lambda: ask(socks[gone], "status").startswith("ok "), 30.0)
			# IT HEARD NOBODY WHILE IT WAS OFF, some of them off now: it says so of none before it listened.
			while time.monotonic() - began < 20.0:
				own = said_ever(gone, gone)
				if own > before:
					raise failed("e: %s, back, said %d hosts silent that it had not listened for" % (gone, own - before))
				time.sleep(0.5)
			until(lambda: "e: %s is back and still said silent by %s, which are off: %r"
			      % (gone, sayers, says(rest[0], gone)), lambda: not says(rest[0], gone), 150.0)
			print("livecheck: e: back, it took back what a host switched off since had said of it")

			# f: found by all of them in one pass or the next, and no longer standing at one than another.
			for k in sayers:
				up(k)
			for k in sayers:
				until("f: %s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
			until("f: the hosts never all heard one another",
			      lambda: all(len(set(ASKED_RE.findall(started[k].log()))) >= MEMBERS - 1 for k in members), 180.0)
			started[gone].stop()
			os.environ["FZN_TUNE_WIRE_LEVEL"] = "1"
			try:
				up(gone)
			finally:
				del os.environ["FZN_TUNE_WIRE_LEVEL"]
			others = [k for k in who if k != gone]
			behind = keys[gone][:16]

			def of_versions(k):
				return [r for r in rows_of(k, "list alarm") if ",fzn.version." in r]

			def once(k):
				rows = of_versions(k)
				return len(rows) == 1 and rows[0].startswith(behind + ",fzn.version.old,")
			# EACH HAS FOUND IT OLDER, looked for once a minute: what none of them may say is known to all.
			until("f: the hosts never all found %s older" % gone,
			      lambda: all("%s, a device of this user's, runs a fuzznet of level 1" % behind in started[k].log()
			                  for k in others), 180.0)
			until(lambda: "f: the older one is not said once, by itself: %r" % of_versions(others[0]),
			      lambda: all(once(k) for k in others), 240.0)
			end = time.monotonic() + 45.0
			while time.monotonic() < end:
				if not once(others[0]):
					raise failed("f: said once, and then %r" % of_versions(others[0]))
				time.sleep(1.0)
			print("livecheck: f: of %d hosts that saw an older one, none said it once it said so itself, one alarm" % len(others))

			# g: TAKEN OUT AND OFF. The old router in the bin was an alarm for good.
			said = ask(socks["r"], "revoke peer " + keys[gone])
			if not said.startswith("ok"):
				raise failed("g: R's revoke peer answered %r" % said)
			until("g: %s taken out is not out at every host" % gone,
			      lambda: all("%s," % keys[gone] in ask(socks[k], "list sibling") and
			                  [w.split(",")[2] for w in ask(socks[k], "list sibling").split()[3:] if w.startswith(keys[gone])] == ["out"]
			                  for k in others), 120.0)
			started[gone].stop()
			end = time.monotonic() + 75.0
			while time.monotonic() < end:
				for k in others:
					if says(k, gone):
						raise failed("g: %s was taken out, and %s holds that it is silent" % (gone, k))
				time.sleep(1.0)
			print("livecheck: g: one taken out and switched off is no alarm")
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
	print("livecheck: one host of an estate says what every one of them sees")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
