#!/usr/bin/env python3
"""A late member is given nothing older by the sharer's new device: `make livecheck`, sec 2231.

S and, from phase c, S2 are one person's two devices; R a contact of theirs.

    a  S shares a folder with a group, not catching up, with a note in it, and grants the
       group a file. A second later R is let into the group
    b  S writes another note and grants another file: R has the later note and not the first
    c  S2 joins S's estate, hears of both shares, holds both files, and S is gone
    d  a note S2 writes in the folder reaches R and the later file is S2's to give, so S2 does
       serve R -- and R is given neither the first note nor the first file

A device that dated a share by when it heard of it had R a member before the share, and gave it
everything.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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

live_trim.DEADLINE = time.monotonic() + 420.0
WHO = ("s", "s2", "r")


def main(argv):
	if len(argv) != 2:
		print("usage: live_share_late.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(33310, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "share-late-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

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
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def made(who, name):
			path = os.path.join(scratch, name)
			with open(path, "wb") as f:
				f.write(os.urandom(90000))
			return does(who, "put file " + path).split()[1]

		def held(who, ref):
			return said(who, "get file %s check" % ref[:64]).startswith("ok") and ref[:64] in said(who, "list file")

		def fetches(who, ref, within=60.0):
			"""Whether `who` comes to hold `ref` by asking for it."""
			said(who, "fetch file " + ref)
			end = time.monotonic() + within
			while time.monotonic() < end:
				if "fetching" not in said(who, "get file %s check" % ref[:64]) and held(who, ref):
					return True
				time.sleep(0.5)
			return False

		try:
			for who in ("s", "r"):
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("s", "r"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			person = me("s", 2)
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("s", "get card sam").split(" ", 1)[1])
			does("r", "add contact sam " + card)
			until("R's request never came", lambda: me("r") in said("s", "list request"))
			does("s", "grant request %s rory" % me("r"))
			until("R never had sam", lambda: person in said("r", "list contact"))

			does("s", "add group family")
			does("s", "set group family backfill 0")
			folder = does("s", "add folder top the-folder").split()[1]
			does("s", "add note %s first-note" % folder)
			does("s", "add share %s @family backfill 0" % folder)
			first, later = made("s", "first"), made("s", "later")
			does("s", "grant file %s @family" % first[:64])
			time.sleep(2.5)
			does("s", "add member family rory")
			print("livecheck: a: shared with the group, and R let in after")

			time.sleep(2.5)
			does("s", "add note %s later-note" % folder)
			does("s", "grant file %s @family" % later[:64])

			def shared():
				return said("r", "list shared sam " + folder) + said("r", "list shared sam top")

			until(lambda: "b: R never had the later note: %r" % shared(), lambda: "later-note" in shared(), 120.0)
			if "first-note" in shared():
				raise failed("b: R has the first note of S")
			print("livecheck: b: R has what came after it, and not what came before")

			os.mkdir(dirs["s2"])
			up("s2")
			code = does("s", "add invite delegable").split()[1]
			until("S2's asking was not taken", lambda: said("s2", "add join " + code).startswith("ok"), 20.0)
			until("S2 never joined", lambda: me("s2", 2) == me("s", 2))
			until("S2 took no address", lambda: said("s2", "set setting host net/address 127.0.0.1 " + port["s2"]) == "ok")
			does("s", "add root " + me("s2"))
			until(lambda: "c: S2 never shared the folder: %r" % said("s2", "list share"),
			      lambda: folder in said("s2", "list share"))
			until("c: S2 never had the folder's notes", lambda: "first-note" in said("s2", "list note " + folder))
			for ref in (first, later):
				does("s2", "fetch file " + ref)
			until("c: S2 never had the files", lambda: all(held("s2", x) for x in (first, later)))
			until(lambda: "c: S2 does not list whom the files are shared with: %r" % said("s2", "list file"),
			      lambda: said("s2", "list file").count(",shared") >= 2)
			until("c: R never met S2", lambda: me("s2") in said("r", "list device sam"), 120.0)
			started.pop("s").stop()
			print("livecheck: c: S2 joined after, shares both, and S is gone")

			does("s2", "add note %s by-the-new-device" % folder)
			until(lambda: "d: what S2 writes never reaches R: %r" % shared(), lambda: "by-the-new-device" in shared(), 120.0)
			if not fetches("r", later):
				raise failed("d: S2 does not give R the later file")
			if "first-note" in shared():
				raise failed("d: S2 gave R the note from before R was in the group")
			if fetches("r", first, 20.0):
				raise failed("d: S2 gave R the file granted before R was in the group")
			print("livecheck: d: S2 gives R what came after it, and nothing from before")
			print("livecheck: a late member is given nothing older by another device: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
