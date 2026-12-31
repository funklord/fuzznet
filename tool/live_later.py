#!/usr/bin/env python3
"""Lines written now and sent at a time chosen: `make livecheck`, sec 2186.

    python3 tool/live_later.py PATH_TO_FUZZNETD PATH_TO_FUZZNET      (the faults build: it is tuned)

N and L are one person's two devices, R another person's, a contact of theirs and in a group
with them. What is sent is counted at R: each of these once, whichever device sent it.

    a  written at N, a line and a file: both devices say it waits, R has neither; at its time
       R has each, stamped with when it went, and nothing waits
    b  N off when its time comes: L sends it, to R alone and to the group
    c  changed at L, moved, sent at once and withdrawn there: N follows, R has what was sent
    d  N on alone at its time, then L alone, neither hearing of the other: R has one line of
       two, alone and in the group, and so has each of them once both are on; what is
       said of either copy is taken as of the one each has
    e  nobody on at its time: sent once one is, and the conversation says how late
    f  N alone and its clock put a day forward: not sent, and said why, nor after a restart, nor
       once a contact says it is a day ahead; put back, it goes (skipped where libfaketime is not installed)
    g  to a contact removed by then, and to a group N was taken out of: not sent, and said so
    h  written on L, which is then taken out: not sent, and said so

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0
WHO = ("n", "l", "r")
LIBFAKETIME = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"


def line_id(k):
	return "%032x" % k


def main(argv):
	if len(argv) != 3:
		print("usage: live_later.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_LATER_GRACE_MS"] = "6000"
	os.environ["FZN_TUNE_BACK_HEAR_MS"] = "12000"
	base = free_slot(41940, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		clock = os.path.join(scratch, "clock")
		started = {}
		keys = {}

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

		def commanded(who, *words):
			got = subprocess.run([cli, words[0], "--node-socket", socks[who]] + list(words[1:]), capture_output=True,
			                     text=True, timeout=30)
			if got.returncode:
				raise failed("fuzznet %s: %d %r" % (words[0], got.returncode, (got.stdout + got.stderr)[:300]))
			return got.stdout

		def start(who, faked=False):
			os.environ["FZN_MACHINE_ID"] = "later-" + who
			names = ("LD_PRELOAD", "FAKETIME_TIMESTAMP_FILE", "FAKETIME_NO_CACHE", "FAKETIME_DONT_FAKE_MONOTONIC")
			if faked:
				os.environ.update(LD_PRELOAD=LIBFAKETIME, FAKETIME_TIMESTAMP_FILE=clock, FAKETIME_NO_CACHE="1",
				                  FAKETIME_DONT_FAKE_MONOTONIC="1")
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for k in names if faked else ():
				os.environ.pop(k)

		def stop(who):
			started.pop(who).stop()

		def set_clock(seconds):
			with open(clock + ".new", "w") as f:
				f.write("%+ds\n" % seconds)
			os.replace(clock + ".new", clock)

		def rows(who, where=""):
			"""What waits at WHO: {id, without the zeros before it: (state, words, due, went)}."""
			got = {}
			n = 0
			while True:
				words = does(who, "list message later %s%d" % (where, n)).split()
				for w in words[3:]:
					f = w.split(",")
					# An id drawn by a command may end as another does: by all of it.
					got["%02x" % int(f[2], 16)] = (f[4], f[7], int(f[3]), int(f[5]))
				n += len(words[3:])
				if n >= int(words[1]) or not words[3:]:
					return got

		def lines(who, key, word):
			"""WHO's lines of the conversation KEY that say WORD: when each was stamped."""
			got = []
			for w in does(who, "list message " + key).split()[4:]:
				f = w.split(",")
				if word in f[8]:
					got.append(int(f[5]))
			return got

		def named(who, word):
			"""The id WHO lists the group's line that is WORD by."""
			return [f[2] for f in (w.split(",") for w in does(who, "list message @crew").split()[4:]) if f[8] == word][0]

		def write(who, to, k, at, words):
			does(who, "add message %s out %s later %d %s" % (to, line_id(k), at, words))

		def soon(seconds):
			return int((time.time() + seconds) * 1000)

		def follows(who, k, state="waiting", word=""):
			until(lambda: "%s does not say that %d is %s: %s" % (who, k, state, rows(who)),
			      lambda: rows(who).get("%02x" % k, ("",))[0] == state and word in rows(who)["%02x" % k][1])

		def once(phase, key, word, due, within=90.0, late=120.0):
			"""WORD at R once, stamped when it went, and still once a while later."""
			until(lambda: "%s: %r never came to R" % (phase, word), lambda: lines("r", key, word), within)
			got = lines("r", key, word)
			if len(got) != 1 or got[0] < due or got[0] > due + late * 1000:
				raise failed("%s: R has %r as %r, due %d" % (phase, word, got, due))

		def nothing_waits(phase, hosts):
			for who in hosts:
				until(lambda: "%s: %s still has %s waiting" % (phase, who, rows(who)), lambda: not rows(who))

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "l":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
					keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
				start(who)
				if who == "l":
					code = does("n", "add invite delegable").split()[1]
					until("L's asking was not taken", lambda: said(who, "add join " + code).startswith("ok"), 30.0)
					until("L never joined", lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)
			card = does("r", "get card rae").split(" ", 1)[1]
			if does("n", "add contact rae " + card) != "ok " + keys["r"]:
				raise failed("fixture: N's contact is not R")
			started["r"].wait_for(KEPT_RE, "R keeping N's request", within=30.0)
			does("r", "grant request %s nan" % keys["n"])
			rae = [w.split(",")[1] for w in does("n", "list contact").split() if w.startswith("rae,")]
			rae = rae[0] if rae and len(rae[0]) == 64 else "rae"
			crew = does("r", "add group crew").split()[1]
			does("r", "add member crew nan")
			for who in ("n", "l"):
				until("fixture: %s never held crew" % who, lambda: crew in said(who, "list group"))
				until("fixture: %s has no contact R" % who, lambda: said(who, "list message rae").startswith("ok"))
			does("n", "add message rae out %s hello" % line_id(1))
			until(lambda: "fixture: R never had N's line: %s; N: %s" % (said("r", "list message nan"), said("n", "list message rae")),
			      lambda: lines("r", "nan", "hello"))
			does("l", "add message @%s out %s hellocrew" % (crew, line_id(2)))
			until("fixture: R never had L's line to crew", lambda: lines("r", "@crew", "hellocrew"), 150.0)

			# a: A LINE AND A FILE, at their time.
			path = os.path.join(scratch, "plan.txt")
			with open(path, "wb") as f:
				f.write(b"the plan " * 4000)
			root = does("n", "put file " + path).split()[1][:64]
			due = soon(14)
			write("n", "rae", 10, due, "atitstime")
			write("n", "rae", 11, due, "attach %s plan.txt" % root)
			follows("l", 10, word="atitstime")
			follows("l", 11, word="plan.txt")
			if lines("r", "nan", "atitstime") or lines("n", "rae", "atitstime"):
				raise failed("a: a line waiting is in a conversation before its time")
			shown = commanded("l", "message-later")
			if line_id(10) not in shown or "-> rae: atitstime" not in shown:
				raise failed("a: the command lists %r" % shown)
			once("a", "nan", "atitstime", due)
			once("a", "nan", "plan.txt", due)
			nothing_waits("a", ("n", "l"))
			if len(lines("l", "rae", "atitstime")) != 1 or rows("n", "in rae "):
				raise failed("a: L has %r of it, and N says late of %r" % (lines("l", "rae", "atitstime"), rows("n", "in rae ")))
			text = [w.split(",")[8] for w in does("r", "list message nan").split()[4:] if "plan.txt" in w][0]
			out = os.path.join(scratch, "got.txt")
			until("a: R could not fetch the file", lambda: subprocess.run(
			      [cli, "file-save", "--node-socket", socks["r"], "--ref", text.replace("%20", " "), "--out", out],
			      capture_output=True, timeout=30).returncode == 0)
			if said("n", "get file %s check" % root) != "ok intact":
				raise failed("a: a file sent at its time went with the word that it waits: %r" % said("n", "get file %s check" % root))
			print("livecheck: a: a line and a file written for a time wait on both devices, and go at it, once")

			# b: THE ONE IT WAS WRITTEN ON IS OFF.
			due = soon(14)
			write("n", "rae", 20, due, "whilenisoff")
			write("n", "@" + crew, 21, due, "crewwhilenisoff")
			# WITH ITS WORDS: L learns that a line waits before it has the key to it, which N alone gives.
			follows("l", 20, word="whilenisoff")
			follows("l", 21, word="crewwhilenisoff")
			stop("n")
			once("b", "nan", "whilenisoff", due + 6000)
			once("b", "@crew", "crewwhilenisoff", due + 6000)
			start("n")
			nothing_waits("b", ("n", "l"))
			time.sleep(5.0)
			for who, key, word in (("n", "rae", "whilenisoff"), ("r", "nan", "whilenisoff"), ("n", "@" + crew, "crewwhilenisoff"),
			                       ("r", "@crew", "crewwhilenisoff")):
				if len(lines(who, key, word)) != 1:
					raise failed("b: %s has %r %d times" % (who, word, len(lines(who, key, word))))
			if "written for a time sent" in started["n"].log():
				raise failed("b: N, back on, sent it again without hearing first that L had")
			print("livecheck: b: written on a device that was off by then, sent by the other, once")

			# c: CHANGED, MOVED, SENT AT ONCE, WITHDRAWN from the other device.
			for k, word in ((30, "sendmenow"), (31, "nevermind"), (32, "firstwords")):
				write("n", "rae", k, soon(3600), word)
				follows("l", k)
			write("l", "rae", 32, soon(3600), "otherwords")
			follows("n", 32, word="otherwords")
			commanded("l", "message-later-now", "--id", line_id(30))
			commanded("l", "message-later-withdraw", "--id", line_id(31))
			until(lambda: "c: N still has waiting %s" % rows("n"), lambda: sorted(rows("n")) == ["20"])
			until("c: what was sent at once never came", lambda: lines("r", "nan", "sendmenow"))
			due = soon(6)
			does("l", "set message rae later %s %d" % (line_id(32), due))
			once("c", "nan", "otherwords", due)
			nothing_waits("c", ("n", "l"))
			if lines("r", "nan", "nevermind") or lines("r", "nan", "firstwords"):
				raise failed("c: what was withdrawn or changed was sent")
			# THE COMMAND'S OWN: a line to the contact, one to the group and a file, sent with --later.
			commanded("n", "message-send", "--to", "rae", "--text", "bycommand", "--later", "+2h")
			commanded("n", "group-send", "--group", "crew", "--text", "crewbycommand", "--later", "+3d")
			commanded("n", "file-send", "--to", "rae", "--file", path, "--later", "+2h")
			waits = {v[1]: k for k, v in rows("n").items() if v[0] == "waiting"}
			if len(waits) != 3 or not all(any(w in t for t in waits) for w in ("bycommand", "crewbycommand", "plan.txt")):
				raise failed("c: sent with --later, there waits %s" % rows("n"))
			whole = [w.split(",") for w in does("n", "list message later 0").split()[3:]]
			for f in whole:
				ahead = int(f[3]) / 1000 - time.time()
				if not (7000 < ahead <= 7200 or 259000 < ahead <= 259200):
					raise failed("c: --later put %s %d s ahead" % (f[7], ahead))
			mine = [f[2] for f in whole if f[7] == "bycommand"][0]
			commanded("n", "message-later-change", "--id", mine, "--text", "bycommandchanged")
			follows("l", int(mine, 16), word="bycommandchanged")
			for f in whole:
				commanded("n", "message-later-withdraw", "--id", f[2])
			nothing_waits("c", ("n", "l"))
			if lines("r", "nan", "bycommand") or lines("r", "@crew", "bycommand"):
				raise failed("c: a line with --later went at once")
			print("livecheck: c: changed, moved, sent at once and withdrawn from the other device")

			# d: EACH ALONE, one after the other.
			due = soon(12)
			write("n", "rae", 40, due, "bothofus")
			write("n", "@" + crew, 41, due, "crewbothofus")
			follows("l", 40)
			follows("l", 41)
			write("n", "@" + crew, 42, due, "crewdeleted")
			follows("l", 42)
			stop("l")
			once("d", "nan", "bothofus", due)
			once("d", "@crew", "crewbothofus", due)
			once("d", "@crew", "crewdeleted", due)
			does("r", "remove message @crew here in " + named("r", "crewdeleted"))
			stop("n")
			start("l")
			until(lambda: "d: L did not send it as well, alone: %s" % rows("l"), lambda: not rows("l"))
			for key, word in (("rae", "bothofus"), ("@" + crew, "crewbothofus")):
				until("d: L has no line %r" % word, lambda: len(lines("l", key, word)) == 1)
			until("d: R was not sent the second of the group's, both", lambda:
			      started["r"].log().count("another of its writer's hosts sent the same") == 2)
			if lines("r", "@crew", "crewdeleted"):
				raise failed("d: a line R deleted came back with its second copy")
			# WHAT L SAYS OF ITS COPY, by its own id, is taken at R as of the one R has.
			for who in ("l", "r"):
				does(who, "set setting host message/unsend on")
			has = {who: named(who, "crewbothofus") for who in ("l", "r")}
			if has["l"] == has["r"]:
				raise failed("d: L and R have the group's line under one id, so nothing of two is tried")
			does("l", "add message @crew out %s fzn:edit/%s%%20crewchanged" % (line_id(44), has["l"]))
			until(lambda: "d: L's change of its copy did not come to R as of R's: %s" % does("r", "list message @crew"),
			      lambda: "fzn:edit/%s%%20crewchanged" % has["r"] in does("r", "list message @crew"))
			start("n")
			does("n", "add message rae out %s after" % line_id(43))
			until("d: N and R do not speak", lambda: lines("r", "nan", "after"))
			until("d: N and L do not speak", lambda: lines("l", "rae", "after"))
			for who, key, word in (("r", "nan", "bothofus"), ("r", "@crew", "crewbothofus"), ("n", "rae", "bothofus"),
			                       ("l", "rae", "bothofus"), ("n", "@" + crew, "crewbothofus"), ("l", "@" + crew, "crewbothofus")):
				if len(lines(who, key, word)) != 1:
					raise failed("d: %s has %r %d times" % (who, word, len(lines(who, key, word))))
			# ONE ID AT BOTH, and what R says of its own is of it; then L takes the line back.
			until(lambda: "d: N and L list the group's line as %s and %s" % (named("n", "crewbothofus"), named("l", "crewbothofus")),
			      lambda: named("n", "crewbothofus") == named("l", "crewbothofus"))
			does("r", "add message @crew out %s fzn:react/%s%%20yes" % (line_id(45), has["r"]))
			for who in ("n", "l"):
				until(lambda: "d: R's sign is not of the line as %s lists it" % who,
				      lambda: "fzn:react/%s%%20yes" % named(who, "crewbothofus") in does(who, "list message @crew"))
			does("l", "remove message @crew " + named("l", "crewbothofus"))
			until("d: the line L took back stands at R", lambda: not lines("r", "@crew", "crewbothofus"))
			print("livecheck: d: two devices that did not hear of each other both sent it, and it is one line everywhere, "
			      "changed, answered and taken back as one")

			# e: LATE, over the two minutes from which it is said.
			due = soon(8)
			write("n", "rae", 50, due, "verylate")
			write("n", "@" + crew, 51, due, "crewverylate")
			follows("l", 50, word="verylate")
			follows("l", 51, word="crewverylate")
			stop("n")
			stop("l")
			time.sleep(max(0.0, due / 1000 + 125 - time.time()))
			start("l")
			once("e", "nan", "verylate", due + 120000, late=300.0)
			once("e", "@crew", "crewverylate", due + 120000, late=300.0)
			got = rows("l", "in rae ").get("32", ("",))
			if got[0] != "late" or got[2] != due or got[3] < due + 120000 or "of them late" not in started["l"].log():
				raise failed("e: L says of a line two minutes late %r" % (got,))
			start("n")
			until(lambda: "e: N says of it %r" % rows("n", "in rae "), lambda: rows("n", "in rae ")["32"][0] == "late")
			print("livecheck: e: sent late once a device was on, and the conversation says so")

			# f: A CLOCK PUT A DAY FORWARD, with nobody to ask.
			if os.path.exists(LIBFAKETIME):
				stop("l")
				stop("n")
				stop("r")
				set_clock(0)
				start("n", faked=True)
				time.sleep(14.0)
				due = soon(60)
				write("n", "rae", 60, due, "notadayearly")
				write("n", "rae", 61, soon(7200), "intwohours")
				set_clock(86400)
				until(lambda: "f: N does not say it waits for the clock: %s" % rows("n"),
				      lambda: [rows("n").get(k, ("sent",))[0] for k in ("3c", "3d")] == ["clock", "clock"], 20.0)
				log = started["n"].log()
				# A DAY, or a hair less: it is told in whole seconds.
				if not any("clock was put %d s" % s in log and "lines written for a time wait %d s" % s in log for s in range(86390, 86500)):
					raise failed("f: N's log does not say its clock was put forward and that lines wait for it: %r" %
					             [x[-300:] for x in log.splitlines() if "clock" in x][-6:])
				time.sleep(5.0)
				if lines("n", "rae", "notadayearly"):
					raise failed("f: a line was sent a day early by a clock put forward")
				# STARTED ANEW, it is as far ahead; and R, back on, says so. It goes at its time by R, and
				# not before; the one in two hours, due a day ago by N's own clock, does not.
				stop("n")
				start("n", faked=True)
				start("r")
				until("f: R was never asked the time", lambda: keys["r"] in said("n", "list offset"), 60.0)
				until(lambda: "f: started anew, or with R's word that it is a day ahead, N says %r" % (rows("n"),),
				      lambda: rows("n").get("3d", ("",))[0] == "clock", 60.0)
				if time.time() * 1000 < due - 2000 and lines("n", "rae", "notadayearly"):
					raise failed("f: started anew it was sent early")
				# STAMPED BY N'S CLOCK, a day ahead, as any line it sends is; come at its time by ours.
				once("f", "nan", "notadayearly", due, late=86400.0 + 120.0)
				if time.time() * 1000 < due:
					raise failed("f: a line came before its time")
				if rows("n").get("3d", ("",))[0] != "clock" or lines("n", "rae", "intwohours"):
					raise failed("f: by a clock a day ahead a line two hours off is %r" % (rows("n"),))
				# PUT BACK, it waits for its time and no longer for the clock.
				set_clock(0)
				until(lambda: "f: put back, a line two hours off is %r" % (rows("n"),),
				      lambda: rows("n").get("3d", ("",))[0] == "waiting", 60.0)
				does("n", "remove message rae later " + line_id(61))
				stop("n")
				start("n")
				start("l")
				nothing_waits("f", ("n", "l"))
				print("livecheck: f: a clock put a day forward sent nothing early, and said what it waits for")
			else:
				print("livecheck: f: no libfaketime here (skipped)")

			# h: WRITTEN ON A DEVICE TAKEN OUT.
			due = soon(3600)
			write("l", "rae", 70, due, "fromalostphone")
			follows("n", 70)
			lost = said("l", "get identity").split()[1]
			stop("l")
			commanded("n", "host-gone", "--host", lost)
			follows("n", 70, "taken-out", "fromalostphone")
			does("n", "set message rae later %s now" % line_id(70))
			until("h: sent all the same, it never came", lambda: lines("r", "nan", "fromalostphone"))
			print("livecheck: h: what a device taken out had waiting is ended, said, and can be sent all the same")

			# g: NOBODY TO SEND IT TO.
			due = soon(60)
			write("n", "@" + crew, 80, due, "tocrewnomore")
			nan = [w for w in does("r", "list contact").split() if "nan" in w]
			does("r", "remove member crew " + does("n", "get identity").split()[2])
			until(lambda: "g: N was never told it is out of crew (R's contacts %r)" % nan,
			      lambda: said("n", "add message @%s out %s x" % (crew, line_id(81))).startswith("ok") is False, 50.0)
			if time.time() * 1000 > due:
				raise failed("g: fixture: N was told too late to say anything of")
			follows("n", 80, "barred", "tocrewnomore")
			due = soon(10)
			write("n", "rae", 82, due, "toraenomore")
			does("n", "remove contact rae")
			follows("n", 82, "gone", "toraenomore")
			if lines("r", "@crew", "tocrewnomore") or lines("r", "nan", "toraenomore"):
				raise failed("g: it was sent")
			shown = commanded("n", "message-later")
			if shown.count("NOT SENT") != 2:
				raise failed("g: the command says %r" % shown)
			print("livecheck: g: to a contact removed and a group left by then, not sent, and said so")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: lines written for a time go once, whichever device is on, or say why they did not")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
