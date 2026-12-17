#!/usr/bin/env python3
"""What one device shares goes on by the others, and ends on all: `make livecheck`, sec 1885.

S and S2 are one person's two devices, both in charge; R a contact of theirs.

    a  S shares a note and a file with R, and sends R another file in a line. S2 comes to
       list both shares, and to hold both files
    b  S is gone. A note S2 writes in the shared one reaches R, and R fetches both files,
       which S2 alone has to give
    c  unshared at S2, R is given neither any more: not the one shared by hand, nor, ended by
       hand, the one sent
    d  S is back, which had shared them: it ends them too, and gives R nothing
    e  shared again at S, it is shared at S2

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
		print("usage: live_share_outlives.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(33000, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "outlives-" + who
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
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "s2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("s", "r"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			code = does("s", "add invite delegable").split()[1]
			until("S2's asking was not taken", lambda: said("s2", "add join " + code).startswith("ok"), 20.0)
			until("S2 never joined", lambda: me("s2", 2) == me("s", 2))
			until("S2 took no address", lambda: said("s2", "set setting host net/address 127.0.0.1 " + port["s2"]) == "ok")
			does("s", "add root " + me("s2"))
			person = me("s", 2)
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("s", "get card sam").split(" ", 1)[1])
			does("r", "add contact sam " + card)
			until("R's request never came", lambda: me("r") in said("s", "list request"))
			does("s", "grant request %s rory" % me("r"))
			until("R never had sam", lambda: person in said("r", "list contact"))
			until("S2 never had rory", lambda: "rory" in said("s2", "list contact"))

			folder = does("s", "add note %s folder" % ("0" * 64)).split()[1]
			does("s", "add share %s rory" % folder)
			given, sent = made("s", "given"), made("s", "sent")
			spare, kept = made("s", "spare"), made("s", "kept")
			for ref in (given, spare):
				does("s", "grant file %s rory" % ref[:64])
			for i, ref in enumerate((sent, kept)):
				does("s", "add message rory out %s attach %s f%d.bin" % (os.urandom(16).hex(), ref[:64], i))
			until(lambda: "a: S2 never shared the note: %r" % said("s2", "list share"), lambda: folder in said("s2", "list share"))
			for ref in (given, sent, spare, kept):
				does("s2", "fetch file " + ref)
			until("a: S2 never had the files", lambda: all(held("s2", x) for x in (given, sent, spare, kept)))
			until(lambda: "a: S2 does not list whom the file is shared with: %r" % said("s2", "list file"),
			      lambda: said("s2", "list file").count(",shared") >= 2)
			until("a: R never had the folder", lambda: folder in said("r", "list shared sam top"))
			print("livecheck: a: what S shares S2 shares, and has the files")

			started.pop("s").stop()
			does("s2", "add note %s by-the-other-device" % folder)
			until("b: what S2 writes in it never reaches R", lambda: "by-the-other-device" in said("r", "list shared sam " + folder), 120.0)
			if not fetches("r", given):
				raise failed("b: the file S shared is not given by S2: %s" % [
				             x for x in started["s2"].log().splitlines() if "withheld" in x or "node/share" in x][-4:])
			if not fetches("r", sent):
				raise failed("b: the file S sent is not given by S2: %s" % [
				             x for x in started["s2"].log().splitlines() if "withheld" in x][-4:])
			print("livecheck: b: S gone, R has the note and both files of S2")

			does("s2", "remove share %s rory" % folder)
			does("s2", "revoke file %s rory" % spare[:64])
			does("s2", "revoke file %s rory" % kept[:64])
			time.sleep(6.0)
			if fetches("r", spare, 15.0) or fetches("r", kept, 15.0):
				raise failed("c: a file unshared is given")
			# R ASKS NO MORE, or S, back, is asked before it has heard from S2.
			for ref in (spare, kept):
				said("r", "remove file " + ref[:64])
			print("livecheck: c: unshared at S2, R is given neither")

			started.pop("s2").stop()
			up("s", "s-again")
			up("s2", "s2-again")
			until(lambda: "d: S shares the note still: %r" % said("s", "list share"), lambda: folder not in said("s", "list share"))
			until(lambda: "d: S lists the files as shared still: %r" % said("s", "list file"), lambda: all(
			      ",shared" not in w for w in said("s", "list file").split() if w[:64] in (spare[:64], kept[:64])), 30.0)
			started.pop("s2").stop()
			if fetches("r", spare, 15.0) or fetches("r", kept, 15.0):
				raise failed("d: S gives what was unshared at S2")
			print("livecheck: d: S, back, has ended them too")

			does("s", "add share %s rory" % folder)
			up("s2", "s2-more")
			until("e: shared again at S, it is not at S2", lambda: folder in said("s2", "list share"))
			print("livecheck: e: shared again at one, it is at both")
			print("livecheck: what one device shares, all of them do: passed")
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
