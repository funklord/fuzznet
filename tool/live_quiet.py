#!/usr/bin/env python3
"""Do not disturb, said once for every device of a person's, sec 2288.

    python3 tool/live_quiet.py FUZZNETD_WITH_FAULTS FUZZNET

A1 and A2 are one person's, B a contact, and A and B are in a group.

    a  B's line is none of what A is to leave quiet; told at A1, both conversations are on both
       devices, and a line naming A in the group is not to be told of
    b  B let through is heard on both, and the group is not
    c  said for three seconds at A2, it ends on both with nothing said
    d  hours that hold now keep both quiet; said no to at A2 they hold on neither till the next
       day, and made anew they do
    e  the group's own hours quiet the group alone
    f  on A1 alone: A2 is heard
    g  the command line says what holds, till when, and who is let through
    h  in the hours, heard again on A1 alone, which says when they begin next; and quiet by hand
       into hours that begin before it ends, it lasts till they do

    i  a call from B while A1 is quiet: `call-watch` there says `hushed ID` after its `ring`, and
       `aloud ID` once it is quiet no longer, the call ringing on (sec 2322)
    j  A2 as a device that lies, every word of it years ahead (sec 2297): it says hours of every
       minute there is, and no to them. A1 answers still, and what A1 says since stands on both

Every wait ends: 330 s for the whole. Daemons are ended by the script and die with it.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_call import watcher  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 330.0
WHO = ("a1", "a2", "b")
ALL = "0" * 48


def around(before, after):
	"""Hours from `before` minutes ago to `after` minutes from now, on this machine's clock."""
	return "-".join(time.strftime("%H:%M", time.localtime(time.time() + 60 * m)) for m in (-before, after))


def main(argv):
	if len(argv) != 3:
		print("usage: live_quiet.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50000, 4, 130, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		up = {}

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.2)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def key(who, at):
			return does(who, "get identity").split()[at]

		def quiet(who):
			return set(does(who, "list muted").split()[3:])

		def settles(phase, want, hosts=("a1", "a2")):
			for who in hosts:
				until("%s: %s keeps %s quiet, and not %s" % (phase, who, sorted(quiet(who)), sorted(want)),
				      lambda: quiet(who) == want)

		def said(who, what=""):
			return does(who, "get quiet" + (" " + what if what else "")).split()[1:]

		def cli(*words):
			done = subprocess.run([os.path.abspath(argv[2]), *words, "--node-socket", socks["a1"]],
			                      capture_output=True, text=True, timeout=30)
			if done.returncode:
				raise failed("g: fuzznet %s: %s%s" % (" ".join(words), done.stdout, done.stderr))
			return done.stdout

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				os.environ["FZN_MACHINE_ID"] = "quiet-" + who
				if who != "a2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				until("%s never answered" % who, lambda: ask(socks[who], "get identity").startswith("ok"), 30.0)
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
				if who == "a2":
					does("a2", "add join " + does("a1", "add invite delegable open").split()[1])
					until("A2 never joined", lambda: key("a2", 2) == key("a1", 2), 90.0)
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("b", "get card bea").split(" ", 1)[1])
			does("a1", "add contact bea " + card)
			mine = key("a1", 1)
			until("no request came", lambda: mine in ask(socks["b"], "list request"))
			does("b", "grant request %s ada" % mine)
			until("B's device was not known", lambda: key("b", 1) in ask(socks["a1"], "list device bea"), 90.0)
			crew = bytes.fromhex(does("a1", "add group crew").split()[1]).hex()
			does("a1", "add member crew bea")
			until("B never read of the group", lambda: " crew" in ask(socks["b"], "list group"), 90.0)
			bea = key("b", 2)[:48]
			ada = key("a1", 2)
			does("b", "add message ada out %032x hello-there" % 0xbea1)
			does("b", "add message @crew out %032x %s" % (0xbea2, "@ada%20come%20fzn:names/0101000004" + ada[:32]))
			crew = crew[:48]
			for who in ("a1", "a2"):
				until("the two lines never came to " + who,
				      lambda: len(does(who, "list message unread").split()) >= 5, 120.0)
			named = [w for w in does("a1", "list message named").split()[3:]]
			settles("a: nothing said", set())

			does("a1", "set mute " + ALL)
			settles("a", {bea, crew})
			if said("a1")[:2] != ["hand", "0"]:
				raise failed("a: A1 says %s" % said("a1"))
			if ALL in does("a1", "list mutes") or ALL in does("a1", "list muted-here"):
				raise failed("a: everything is listed as a conversation muted")
			if named and not all(w.endswith(",0") for w in does("a1", "list message named").split()[3:]):
				raise failed("a: a line that names A is to be told of: %s" % does("a1", "list message named"))

			does("a2", "set setting host message/through/%s on" % bea)
			settles("b", {crew})
			if said("a1", bea)[0] != "heard" or said("a1", bea)[7] != "1" or said("a1", crew)[0] != "hand":
				raise failed("b: A1 says %s of B and %s of the group" % (said("a1", bea), said("a1", crew)))
			does("a1", "remove setting host message/through/" + bea)
			settles("b: let through no more", {bea, crew})

			does("a2", "set mute %s for 3" % ALL)
			settles("c", set())

			does("a1", "set setting host message/hours/%s %s" % (ALL, around(5, 120)))
			settles("d", {bea, crew})
			why, left = said("a2")[:2]
			if why != "hours" or not 110 * 60 <= int(left) <= 120 * 60:
				raise failed("d: A2 says %s" % said("a2"))
			does("a2", "remove mute " + ALL)
			settles("d: said no to", set())
			if said("a1")[0] != "heard":
				raise failed("d: A1 says %s" % said("a1"))
			does("a2", "set setting host message/hours/%s %s" % (ALL, around(6, 90)))
			settles("d: made anew", {bea, crew})
			does("a1", "remove setting host message/hours/" + ALL)
			settles("d: taken away", set())

			does("a1", "set setting host message/hours/%s %s" % (crew, around(1, 30)))
			settles("e", {crew})
			if said("a1")[0] != "heard" or said("a1", crew)[0] != "own":
				raise failed("e: A1 says %s, and %s of the group" % (said("a1"), said("a1", crew)))
			does("a2", "remove setting host message/hours/" + crew)
			settles("e: taken away", set())

			does("a1", "set setting host message/mute/%s on" % ALL)
			settles("f", {bea, crew}, ("a1",))
			time.sleep(3.0)
			settles("f", set(), ("a2",))
			does("a1", "remove setting host message/mute/" + ALL)
			settles("f: lifted", set())

			cli("quiet", "--for", "2h")
			cli("quiet-through", "--to", "bea")
			cli("quiet-hours", "--hours", "22:00-07:00", "--days", "weekdays")
			settles("g", {crew})
			shown = cli("quiet-show")
			for want in ("do not disturb until ", "hours 22:00-07:00 mon tue wed thu fri\n", "bea"):
				if want not in shown:
					raise failed("g: %r is not in %s" % (want, shown))
			cli("quiet-off")
			cli("quiet-hours-off")
			cli("quiet-not-through", "--to", "bea")
			settles("g: lifted", set())
			if cli("quiet-show") != "heard\nheard all the same:\n(nothing let through)\n":
				raise failed("g: lifted, it says %s" % cli("quiet-show"))

			cli("quiet-hours", "--hours", around(5, 120))
			settles("h", {bea, crew})
			cli("quiet-off", "--here")
			settles("h: heard again on A1 alone, in the hours", set(), ("a1",))
			settles("h: heard again on A1 alone, and A2", {bea, crew}, ("a2",))
			if not 21 * 3600 < int(said("a1")[2]) < 24 * 3600:
				raise failed("h: said no to, A1 does not say when they begin again: %s" % said("a1"))
			cli("quiet-hours", "--hours", around(-5, 60))
			settles("h: not begun", set())
			cli("quiet", "--for", "30m")
			if said("a1")[0] != "hand" or not 50 * 60 < int(said("a1")[1]) <= 60 * 60:
				raise failed("h: hours begin before it ends, and A1 says %s" % said("a1"))
			cli("quiet-off")
			cli("quiet-hours-off")
			settles("h: lifted", set())

			does("a1", "set mute " + ALL)
			watch = watcher(os.path.abspath(argv[2]), socks["a1"])
			try:
				call = does("b", "add call ada audio").split()[1]
				until("i: call-watch never said that B's call is hushed", lambda: "hushed " + call in watch.said(), 20.0)
				heard = [line for line in watch.said() if call in line]
				if heard != ["ring %s audio bea" % call, "hushed " + call]:
					raise failed("i: call-watch said %r" % heard)
				does("a1", "remove mute " + ALL)
				until("i: nor that it is aloud since", lambda: watch.said()[-1:] == ["aloud " + call], 20.0)
				does("b", "set call %s hangup" % call)
				until("i: nor that it is over", lambda: watch.said()[-1:] == ["quiet"], 20.0)
			finally:
				watch.stop()
			print("livecheck: i: whoever rings by call-watch is told that a call is to be quiet, and when no longer")

			# j: NO TO HOURS WITHOUT END, said in A2's years to come, was asked about till A1's
			# stack ran out, at each start of it anew.
			up.pop("a2").stop()
			os.environ["FZN_MACHINE_ID"] = "quiet-a2"
			os.environ["FZN_TUNE_SETTINGS_AHEAD_S"] = str(1 << 40)
			up["a2"] = daemon(run, "a2-ahead", dirs["a2"], socks["a2"], extra=["--udp-port=" + port["a2"]])
			del os.environ["FZN_TUNE_SETTINGS_AHEAD_S"]
			until("A2 never answered again", lambda: ask(socks["a2"], "get identity").startswith("ok"), 30.0)
			nobody = "0" * 48
			# OF BEA, whose hours and mute nobody has said a word of: with A1's own no to them said
			# since, A2's would not stand at all.
			does("a2", "set setting host message/hours/%s 00:00-00:00 mtwtfss" % bea)
			until("j: A2's hours never came to A1", lambda: "127" in said("a1", bea), 90.0)
			does("a2", "set setting host message/muteall/%s off" % bea)
			# A1'S OWN WORD STANDS before A2's, which comes after it and is of years to come.
			cli("quiet", "--for", "30m")
			until("j: A1 was not kept quiet, and it says %s" % said("a1"), lambda: said("a1")[0] == "hand", 20.0)
			does("a2", "set setting host message/muteall/%s off" % nobody)
			for name in (bea, nobody):
				until("j: A2's no never came to A1", lambda: ask(socks["a1"], "get setting host=%s message/muteall/%s" % (key("a2", 1), name)).strip().endswith(" off"), 90.0)
			said("a1", bea)
			quiet("a1")
			if said("a1")[0] != "hand":
				raise failed("j: A2's no, of years to come, stands before what A1 said: %s" % said("a1"))
			until("j: and A2 says %s" % said("a2"), lambda: said("a2")[0] == "hand")
			print("livecheck: j: a device whose every word is years ahead ends nobody and decides nothing")
			print("livecheck: do not disturb, on every device of a person's: passed")
		except (failed, TimeoutError) as e:
			print("FAILED: %s" % e)
			return 1
		finally:
			for d in up.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
