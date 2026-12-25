#!/usr/bin/env python3
"""A stolen device that put the others out, as a friend sees it once they win: secs 2032, 2043 and 2062.

    python3 tool/live_stolen_friend.py FUZZNETD_WITH_FAULTS FUZZNET

F1 is funk's first host (a laptop), F2 the next (a desktop), F3 a phone, all three in
charge at k 1; B is a friend of funk's.

    a  B keeps F1, F2 and F3 as funk's, and a line from F1 reaches B
    b  a night: F1 and F2 are off, F3 is stolen, and the thief takes F1 and F2 out from it.
       B, which is on, refuses F1 as a first host taken back and keeps F3 alone; and
       started again it still does (b2), which had ended nothing
    c  the thief's phone is off; F1 and F2 start, and at F1 funk marks F3 lost and takes it
       out: F1 and F2 are in charge again at both, and can hear the thief's records from
       nobody but B (sec 2084)
    d  and at B too, which goes by the estate's own outcome: F1 and F2 are funk's again
       and F3 is not; F3 starts again, B's line reaches F1 and not the thief, and F1's
       line reaches B
    e  on the way, funk is told that B goes by neither side, and F2, which the thief put
       out, signs F1's taking F3 out
    f  what the thief sent B in funk's name that night (sec 2043) is at F1 and F2 too, in
       the conversation with B, marked as sent from a device taken out -- never as funk's
       own -- readable at one of them at least, and funk is told: the alarm at the host B
       told, and the CLI's inbox says so
    h  funk says the line was not his, at F1: B marks it as not funk's, says so, and keeps it
       (sec 2062); a group's line is live_stolen_group's
    i  the host that said it was told, started again, says it still past the grace in which a
       host started clears nothing (sec 2062)

Every wait ends: 1400 s for the whole, less for each. Daemons are ended by the script and
die with it.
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
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1400.0
WHO = ("f1", "f2", "f3", "b")
# HOW LONG A LINE THAT MUST NOT ARRIVE IS WATCHED FOR: two rounds and some.
QUIET = 70.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_stolen_friend.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(53800, 4, 60, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "stolen-friend-" + who
			# ITS PORT HELD WHILE IT WAS OFF, tried again for a minute: a device started again
			# keeps the port its siblings know it by, in the ephemeral range, where any client
			# socket may hold it -- F3, off for c, met it so once in 20 copies side by side.
			for tries in range(40):
				try:
					started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
					return
				except failed as why:
					if "could not bind udp port" not in str(why) or tries == 39:
						raise
					print("livecheck: %s's port %s is held; tried again" % (who, port[who]))
					time.sleep(1.5)

		def down(who):
			started.pop(who).stop()

		def said(who, line):
			return ask(socks[who], line).strip()

		def charge(who):
			"""Who is in charge, as `who` has it, by their names."""
			listed = {w.split(",")[0] for w in said(who, "list root").split()[3:]}
			return "".join(sorted(k for k in key if key[k] in listed))

		def devices(who):
			"""funk's devices as B keeps them, by their names."""
			listed = said(who, "list device funk")
			return "".join(sorted(k for k in ("f1", "f2", "f3") if key[k] in listed))

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; funk's devices at B: %r; in charge: %r; B's log ends %s" % (
					             what, devices("b") if "b" in started else "-",
					             {k: charge(k) for k in started if k != "b"},
					             [l for l in started["b"].log().splitlines()
					              if ("contact/devices" in l or "messages/taken-out" in l) and "contact pass" not in l][-6:]))
				time.sleep(0.25)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		def write(who, to, text, n):
			does(who, "add message %s out %s %s" % (to, ("%02x" % n) * 16, text))

		def has(who, other, text):
			return text in said(who, "list message " + other)

		def alarms(who):
			"""Every alarm `who` lists, page by page: one page held too few beside a busy host's own."""
			got, at = "", 0
			for _ in range(50):
				head = said(who, "list alarm %d" % at)
				words = head.split(" ", 4)
				got += head
				if len(words) < 4 or words[0] != "ok" or words[3] != "1" or int(words[2]) == 0:
					break
				at = int(words[1]) + int(words[2])
			return got

		def line_state(who, other, n, text=None):
			"""DIRECTION,STATE of line `n` (as `write` named it) in `who`'s conversation with
			`other`, and with `text` where one is named: a host that took the thief's record in
			before it took the thief out holds it as a shell, which only the host B told opens."""
			for row in said(who, "list message " + other).split(" "):
				fields = row.split(",")
				if len(fields) >= 9 and fields[2] == ("%02x" % n) * 16 and (text is None or fields[8] == text):
					return fields[3] + "," + fields[4]
			return None

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who in ("f1", "b"):
					os.environ["FZN_MACHINE_ID"] = "stolen-friend-" + who
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("f1", "b"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			root = said("f1", "get identity").split()[2]
			for who in ("f2", "f3"):
				code = does("f1", "add invite delegable").split()[1]
				until("%s's asking to join was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
				until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			funk = key["f1"]
			does("f1", "add root " + key["f2"])
			does("f1", "add root " + key["f3"])
			for who in ("f1", "f2", "f3"):
				until("a: %s never had all three in charge" % who, lambda: charge(who) == "f1f2f3")
			until("a: the set was never founded", lambda: "trusted set founded with" in started["f1"].log(), 90.0)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b", "get card bob").split(" ", 1)[1])
			does("f1", "add contact bob " + path)
			until("a: funk's request never reached B", lambda: funk in said("b", "list request"), 60.0)
			does("b", "grant request %s funk" % funk)
			until("a: B never kept F1, F2 and F3 as funk's", lambda: devices("b") == "f1f2f3", 180.0)
			write("f1", key["b"], "before", 1)
			until("a: F1's line never reached B", lambda: has("b", funk, "before"), 120.0)
			print("livecheck: a: B keeps funk's three devices, and his line reaches B")

			# b: THE NIGHT. F1 and F2 off, the thief at F3.
			down("f1")
			down("f2")
			time.sleep(2.0)
			stolen = time.time()
			time.sleep(2.0)
			for who in ("f1", "f2"):
				out = cli("f3", "host-gone", "--host", key[who])
				if "taken out" not in out:
					raise failed("b: host-gone of %s at F3 said %r" % (who, out))
			until("b: B never took the thief's word", lambda: devices("b") == "f3", 180.0)
			# THE THIEF WRITES TO B IN FUNK'S NAME, which only B and F3 then hold (sec 2043).
			write("f3", key["b"], "night_thief", 4)
			until("b: the thief's line never reached B", lambda: has("b", funk, "night_thief"), 120.0)
			print("livecheck: b: the thief took F1 and F2 out, B keeps F3 alone, and has the thief's line as funk's")
			# b2: B STARTED AGAIN, which ended nothing before: what it dropped is asked still.
			down("b")
			up("b")
			if devices("b") != "f3":
				raise failed("b2: B started again keeps %r of funk's" % devices("b"))

			# c: THE MORNING, THE PHONE OFF until funk's devices have it out (sec 2084): one that
			# pulled from F3 first heard the thief's records itself, and F2 then signed F1's side
			# with no word of B's, so B went over in one round finding no fight to tell -- e
			# failed 13 of 16 side by side for that -- and F1 took the thief's line as its own (f).
			down("f3")
			up("f1")
			up("f2")
			cli("f1", "host-lost", "--host", key["f3"], "--seconds", str(int(time.time() - stolen) + 1))
			out = cli("f1", "host-gone", "--host", key["f3"])
			if "taken out for all your devices" not in out:
				raise failed("c: host-gone at F1 said %r" % out)
			for who in ("f1", "f2"):
				until("c: %s does not have F1 and F2 in charge" % who, lambda: charge(who) == "f1f2", 120.0)
			print("livecheck: c: F1 and F2 are in charge again at both")

			began = time.monotonic()
			alarmed = set()

			def settled():
				for who in ("f1", "f2"):
					if "fzn.contact.fight" in alarms(who):
						alarmed.add(who)
				return devices("b") == "f1f2"
			until("d: B never went by funk's estate: it keeps the thief's word", settled, 300.0)
			dropped = time.monotonic()
			up("f3")
			print("livecheck: d: B has F1 and F2 as funk's again, and not F3, after %.0f s" % (time.monotonic() - began))
			write("b", funk, "after_from_b", 2)
			write("f1", key["b"], "after_from_f1", 3)
			until("d: B's line never reached F1", lambda: has("f1", key["b"], "after_from_b"), 150.0)
			until("d: F1's line never reached B", lambda: has("b", funk, "after_from_f1"), 150.0)
			end = time.monotonic() + QUIET
			while time.monotonic() < end:
				if has("f3", key["b"], "after_from_b"):
					raise failed("d: B's line reached the thief at F3")
				time.sleep(2.0)
			print("livecheck: d: B's line reached F1 and not the thief, and F1's reached B")
			# e: SAID TO FUNK while B went by neither side, and answered by F2, which the thief put out.
			if "is signed by it too" not in started["f2"].log():
				raise failed("e: F2 never signed F1's taking F3 out")
			if not alarmed:
				until("e: neither F1 nor F2 said that B finds the estate in a fight",
				      lambda: any("fzn.contact.fight" in alarms(w) for w in ("f1", "f2")), 20.0)
			print("livecheck: e: funk was told that B went by neither side, and F2, put out by the thief, signed F1's side")
			# f: WHAT THE THIEF SENT IN FUNK'S NAME, told to funk by B and marked so (sec 2043).
			for who in ("f1", "f2"):
				until("f: %s never had the thief's line to B, marked as from a device taken out; it has %r" % (
				      who, line_state(who, key["b"], 4)),
				      lambda: line_state(who, key["b"], 4) == "out,taken-out", 240.0)
			if not any(line_state(w, key["b"], 4, "night_thief") == "out,taken-out" for w in ("f1", "f2")):
				raise failed("f: neither F1 nor F2 can read the thief's line")
			if not (line_state("b", funk, 4, "night_thief") or "").startswith("in,"):
				raise failed("f: B has the thief's line as %r" % line_state("b", funk, 4))
			try:
				until("f: neither F1 nor F2 said that a device taken out sent lines to B in funk's name",
				      lambda: any("fzn.messages.taken-out." in alarms(w) for w in ("f1", "f2")), 60.0)
			except failed as why:
				raise failed("%s; F1's alarms: %r; F1's log: %r" % (
				             str(why)[:120], alarms("f1")[:600],
				             [l[-200:] for l in started["f1"].log().splitlines() if "messages/taken-out" in l][-4:]))
			reader = "f1" if line_state("f1", key["b"], 4, "night_thief") else "f2"
			shown = [l for l in cli(reader, "inbox", "--peer", "bob").splitlines() if "night_thief" in l]
			if len(shown) != 1 or "device you took out" not in shown[0]:
				raise failed("f: the CLI's inbox at %s shows the thief's line as %r" % (reader, shown))
			print("livecheck: f: the thief's line to B is at F1 and F2, marked as sent from a device taken out, and said, "
			      "%.0f s after B dropped F3" % (time.monotonic() - dropped))
			# h: NOT FROM FUNK, he says at F1: B marks the line so, and keeps it (sec 2062).
			asked = cli("f1", "message-disown", "--contact", "bob", "--id", "04" * 16)
			if "asked bob" not in asked:
				raise failed("h: message-disown at F1 said %r" % asked)
			refused = subprocess.run([fuzznet, "message-disown", "--contact", "bob", "--id", "03" * 16, "--node-socket",
			                          socks["f1"]], capture_output=True, text=True, timeout=60)
			if refused.returncode == 0:
				raise failed("h: F1 disowned its own line to B: %r" % refused.stdout)
			try:
				until("h: B never marked the thief's line as not funk's; it has %r" % line_state("b", funk, 4),
				      lambda: line_state("b", funk, 4) == "in,disowned", 180.0)
			except failed as why:
				raise failed("%s; F1's log: %r; B's: %r" % (
				             str(why)[:200], [l[-200:] for l in started["f1"].log().splitlines() if "messages/taken-out" in l][-4:],
				             [l[-200:] for l in started["b"].log().splitlines() if "messages/taken-out" in l][-4:]))
			if line_state("b", funk, 4, "night_thief") != "in,disowned":
				raise failed("h: B let the thief's text go: %r" % line_state("b", funk, 4))
			if not (line_state("b", funk, 3, "after_from_f1") or "in,disowned").startswith("in,") \
			   or line_state("b", funk, 3) == "in,disowned":
				raise failed("h: B marked funk's own line: %r" % line_state("b", funk, 3))
			shown = [l for l in cli("b", "inbox", "--peer", "funk").splitlines() if "night_thief" in l]
			if len(shown) != 1 or "device they took out" not in shown[0]:
				raise failed("h: the CLI's inbox at B shows the thief's line as %r" % shown)
			print("livecheck: h: funk said the line was not his, and B marks it so and keeps it")
			# i: THE ALARM STANDS ACROSS A RESTART for its day (sec 2062).
			told = [w for w in ("f1", "f2") if "fzn.messages.taken-out." in alarms(w)]
			if not told:
				raise failed("i: neither F1 nor F2 says it was told, before the restart")
			# ITS GRACE CUT TO 2 S (FZN_TUNE_ALARM_GRACE_MS): for its first 5 minutes a host started
			# clears no alarm, so one forgotten would still be listed.
			down(told[0])
			os.environ["FZN_TUNE_ALARM_GRACE_MS"] = "2000"
			up(told[0])
			os.environ.pop("FZN_TUNE_ALARM_GRACE_MS", None)
			time.sleep(20.0)
			until("i: %s, started again, no longer said that a device taken out sent lines in funk's name" % told[0],
			      lambda: "fzn.messages.taken-out." in alarms(told[0]), 30.0)
			print("livecheck: i: %s, started again, still says it was told" % told[0])
			print("livecheck: a stolen device answered, as a friend sees it: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()
			# KEPT FOR WHOEVER LOOKS, where asked: the stores and the logs.
			if os.environ.get("FZN_LIVE_KEEP"):
				shutil.copytree(scratch, os.environ["FZN_LIVE_KEEP"], dirs_exist_ok=True, ignore_dangling_symlinks=True)


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
