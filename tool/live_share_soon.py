#!/usr/bin/env python3
"""A shared note's edit is at its contact in seconds, not at its next round, sec 1911.

    python3 tool/live_share_soon.py FUZZNETD

Two stores over loopback, S sharing a note with R, each the other's contact.

    a  R pulls the note S shares
    b  S edits it three times: each edit is pulled by R within SOON_S, where R's own rounds
       come each minute
    c  S edits a note it shares with nobody: R is told nothing
    d  S puts R in a group and shares another note with it: each edit is at R within SOON_S
    e  S puts T, a contact it shares nothing with, in a group of its own, is restarted, and
       shares a folder with the group: T has it within SOON_S, not at its next round
       (sec 1988)
    f  S shares a list with R: both tick at once and R adds an item, and S and R both have all
       three within SOON_S; R ticks while S is not running, sees it as waiting, is restarted,
       and S has it within a minute of its return (sec 2195)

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
from live_rejoin import ROUND_DONE_RE, command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0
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
	base = free_slot(41000, 3, 130, 3)
	port = {"s": str(base), "r": str(base + 1), "t": str(base + 2)}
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

		def pulled(who="r"):
			return len(PULLED_RE.findall(started[who].log()))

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

			# e: A FOLDER SHARED WITH A GROUP, its member shared nothing before: T, S's contact,
			# put in a group of its own, and a folder shared with the group at once.
			does("t", "add contact sam " + path)
			t_key = does("t", "get identity").split()[1]
			until("e: T's request never reached S", lambda: t_key in ask(socks["s"], "list request"), 60.0)
			does("s", "grant request %s tess" % t_key)
			until("e: S never learned of T's device", lambda: t_key in ask(socks["s"], "list device tess"), 120.0)
			# THE FOLDER WRITTEN FIRST, as a person shares one they had: no write between T's
			# joining and the share for the sharer to have looked at what T is shared.
			folder = does("s", "add note top for-them").split()[1]
			does("s", "add note %s inside-it" % folder)
			does("s", "add group theirs")
			does("s", "add member theirs tess")
			until("e: T never held S's group", lambda: "theirs," in ask(socks["t"], "list group"), 120.0)
			# S RESTARTED, as a person's device is between making a group and sharing with it:
			# what it had seen of T's shares is gone with it, and the share is all it sees.
			started["s"].stop()
			os.environ["FZN_MACHINE_ID"] = "share-s"
			started["s"] = daemon(run, "s-again", dirs["s"], socks["s"], extra=["--udp-port=" + port["s"]])
			started["s"].wait_for(ROUND_DONE_RE, "S's first round again", 60.0)
			# AND THE NEWS OF ITS COMING BACK OVER, whose rounds at T would pull what is shared
			# by the way.
			time.sleep(10.0)
			had = pulled("t")
			began = time.monotonic()
			does("s", "add share %s @theirs" % folder)
			until(lambda: "e: T never pulled the folder shared with its group in %.0f s" % SOON_S,
			      lambda: pulled("t") > had, SOON_S)
			print("livecheck: e: a folder shared with a group at its member in %.1f s" % (time.monotonic() - began))
			# f: A LIST TWO KEEP. An item's flag is 1 where ticked and 128 where S has not
			# answered yet.
			foods = does("s", "add list top foods").split()[1]
			for item in ("milk", "eggs", "bread"):
				does("s", "add item %s %s" % (foods, item))
			does("s", "add share %s rory" % foods)
			at_r = lambda: ask(socks["r"], "get shared sam %s items" % foods).split()[3:]
			at_s = lambda: ask(socks["s"], "get note %s items" % foods).split()[3:]
			until("f: R never had the list", lambda: at_r() == ["0,milk", "0,eggs", "0,bread"], 90.0)
			began = time.monotonic()
			does("s", "set note %s item 0 check" % foods)
			does("r", "set note %s item 1 check" % foods)
			does("r", "add item %s jam" % foods)
			shown = at_r()[1:]
			# S MAY HAVE ANSWERED ALREADY, and one it answered is waited for no longer.
			if len(shown) != 3 or shown[0] not in ("129,eggs", "1,eggs") or shown[1] != "0,bread" \
			   or shown[2] not in ("128,jam", "0,jam"):
				raise failed("f: what R did is not shown at once: %s" % shown)
			want = ["1,milk", "1,eggs", "0,bread", "0,jam"]
			until(lambda: "f: both ticked at once: S has %s" % at_s(), lambda: at_s() == want, SOON_S)
			until(lambda: "f: both ticked at once: R has %s" % at_r(), lambda: at_r() == want, SOON_S)
			print("livecheck: f: a list ticked by both at once whole at both in %.1f s" % (time.monotonic() - began))
			started["s"].stop()
			does("r", "set note %s item 2 check" % foods)
			time.sleep(6.0)
			started["r"].stop()
			os.environ["FZN_MACHINE_ID"] = "share-r"
			started["r"] = daemon(run, "r-again", dirs["r"], socks["r"], extra=["--udp-port=" + port["r"]])
			if at_r()[2] != "129,bread":
				raise failed("f: a tick S has not had was not kept over a restart: %s" % at_r())
			os.environ["FZN_MACHINE_ID"] = "share-s"
			started["s"] = daemon(run, "s-back", dirs["s"], socks["s"], extra=["--udp-port=" + port["s"]])
			began = time.monotonic()
			want[2] = "1,bread"
			until(lambda: "f: a tick made while S was away: S has %s" % at_s(), lambda: at_s() == want, 75.0)
			until(lambda: "f: a tick made while S was away: R has %s" % at_r(), lambda: at_r() == want, SOON_S)
			print("livecheck: f: a tick made while the sharer was away in its list %.1f s after its return" % (time.monotonic() - began))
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
