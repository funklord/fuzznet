#!/usr/bin/env python3
"""A shared note's edit is at its contact in seconds, not at its next round, sec 1911.

    python3 tool/live_share_soon.py FUZZNETD

Two stores over loopback, S sharing a note with R, each the other's contact.

    a  R pulls the note S shares
    b  S edits it three times: each edit is pulled by R within SOON_S, where R's own rounds
       come each minute
    c  S edits a note it shares with nobody: R is told nothing
    d  S puts R in a group and shares another note with it: each edit is at R within SOON_S

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, each daemon in its own process
group, and every daemon checked gone. Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 700.0
PULLED_RE = re.compile(r"(\d+) shared note record\(s\) from 127\.0\.0\.1")
TOLD = "says what it shares changed"
SOON_S = float(os.environ.get("FZN_LIVE_SOON", "12"))


def main(argv):
	if len(argv) != 2:
		print("usage: live_share_soon.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(41000, 2, 200, 2)
	port = {"s": str(base), "r": str(base + 1)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}

		def until(what, test, within):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def does(who, line):
			said = ask(socks[who], line).strip()
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said

		def pulled():
			return len(PULLED_RE.findall(started["r"].log()))

		try:
			for who in port:
				os.environ["FZN_MACHINE_ID"] = "share-" + who
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			# EACH THE OTHER'S CONTACT, by card.
			path = os.path.join(scratch, "card-s")
			with open(path, "w") as f:
				f.write(does("s", "get card s").split(" ", 1)[1])
			does("r", "add contact sam " + path)
			r_key = does("r", "get identity").split()[1]
			until("R's request never reached S", lambda: r_key in ask(socks["s"], "list request"), 60.0)
			does("s", "grant request %s rory" % r_key)
			until("S never learned of R's device", lambda: r_key in ask(socks["s"], "list device rory"), 120.0)
			note = does("s", "add note top shared-note").split()[1]
			private = does("s", "add note top not-shared").split()[1]
			does("s", "add share %s rory" % note)
			r_prekey = does("r", "get prekey").split()[1]
			card = does("s", "grant share rory " + r_prekey)
			with open(os.path.join(scratch, "share"), "w") as f:
				f.write(card.split(" ", 1)[1])
			does("r", "add received sam 127.0.0.1 %s %s" % (port["s"], os.path.join(scratch, "share")))
			until("a: R never pulled the note S shares", lambda: pulled() > 0, 90.0)
			print("livecheck: a: R pulled the note S shares", flush=True)

			took = []
			for i in range(3):
				had, told = pulled(), started["r"].log().count(TOLD)
				began = time.monotonic()
				does("s", "set note %s text edited-%d" % (note, i))
				until(lambda: "b: R never pulled edit %d in %.0f s; R was told %d time(s)" % (
				      i, SOON_S, started["r"].log().count(TOLD) - told), lambda: pulled() > had, SOON_S)
				took.append(time.monotonic() - began)
				time.sleep(3.0)
			print("livecheck: b: each edit at R in %s s" % ", ".join("%.1f" % t for t in took))

			told = started["r"].log().count(TOLD)
			does("s", "set note %s text nobody-sees-this" % private)
			time.sleep(8.0)
			if started["r"].log().count(TOLD) != told:
				raise failed("c: R was told of an edit to a note it is not shared")
			print("livecheck: c: an edit to a note shared with nobody told R nothing")

			# d: A GROUP'S SHARE: S makes a group, puts R in it, and shares another note with it.
			does("s", "add group ours")
			does("s", "add member ours rory")
			until("d: R never held S's group", lambda: "ours," in ask(socks["r"], "list group"), 120.0)
			grouped = does("s", "add note top for-the-group").split()[1]
			had = pulled()
			does("s", "add share %s @ours" % grouped)
			until("d: R never pulled the note S shares with the group", lambda: pulled() > had, 150.0)
			took = []
			for i in range(2):
				had = pulled()
				began = time.monotonic()
				does("s", "set note %s text group-edit-%d" % (grouped, i))
				until("d: R never pulled the group's edit %d in %.0f s" % (i, SOON_S), lambda: pulled() > had, SOON_S)
				took.append(time.monotonic() - began)
				time.sleep(3.0)
			print("livecheck: d: each edit of a note shared with a group at R in %s s" % ", ".join("%.1f" % t for t in took))
			print("livecheck: a shared note's edit at its contact in seconds: passed")
			return 0
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
