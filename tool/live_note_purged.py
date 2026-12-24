#!/usr/bin/env python3
"""A note emptied from the trash on one device while changed on another comes back; the command
line names a note's versions and keeps one: sec 2023.

    python3 tool/live_note_purged.py PATH_TO_FUZZNETD PATH_TO_FUZZNET

N is the first device of a person, L the second, joined to N's estate (fuzzypickles,
2026-12-24, walking an update one phone at a time: a note trashed and emptied on one device
while changed on another never came back into the first one's list, though a search and
`notes-show` found it; the command line said of a note changed on two devices that "your hosts
disagree about its parent", and could neither show the other version nor keep one).

    a  a note both hold. L is stopped; N trashes it and empties the trash, and lists it no more;
       N is stopped, L changes the note, N is started and then L. On both the note is listed
       again, with L's text, and stays listed past the purge's next rounds. A second note
       trashed and emptied with L up and unchanged is gone from both, as before
    b  a note changed on N and L apart. `fuzznet notes-show --id ID` says it is one of two
       versions and how to see the other and keep one, not the parent words; `notes-list`
       says the version of each row; `notes-show --row R` shows the other version's text;
       `notes-keep --id ID --row R` keeps it, and then both hold the note as one version, R's

Against a daemon from before this, phase a fails: N lists the note no more.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0
WHO = ("n", "l")
TOP = "0" * 64


def unescape(word):
	return urllib.parse.unquote(word)


def main(argv):
	if len(argv) != 3:
		print("usage: live_note_purged.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(41700, 2, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "note-purged-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def cli(who, args, code=0):
			r = subprocess.run([prog] + args + ["--node-socket", socks[who]], capture_output=True, text=True,
			                   timeout=30)
			if r.returncode != code:
				raise failed("%s: %s answered %d, not %d:\n%s%s" % (who, " ".join(args), r.returncode, code,
				                                                    r.stdout, r.stderr))
			return r.stdout

		def until(what, test, within=120.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def rows(who, note, parent=TOP):
			"""The rows `list note PARENT` has of `note`: its fields after the id, each."""
			got = said(who, "list note " + parent).split()
			return [item.split(",")[1:] for item in got[3:] if item.split(",")[0] == note]

		def text(who, note, row=None):
			got = said(who, "get note %s%s text" % (note, "" if row is None else " row %d" % row))
			return unescape(got.split(" ", 3)[3]) if got.startswith("ok ") else got

		def one(who, note, want, parent=TOP):
			r = rows(who, note, parent)
			return len(r) == 1 and r[0][3] == "0" and text(who, note) == want

		def shown(who, note, parent=TOP):
			return "%s lists %r under %s" % (who, rows(who, note, parent), parent[:8])

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who == "n":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			does("n", "set setting host net/address 127.0.0.1 " + port["n"])
			code = does("n", "add invite delegable").split()[1]
			until("L's asking was not taken", lambda: said("l", "add join " + code).startswith("ok"), 20.0)
			until("L never joined", lambda: me("l", 2) == me("n", 2))
			until("L took no address", lambda: said("l", "set setting host net/address 127.0.0.1 " + port["l"]) == "ok")

			# a: emptied here while changed there: the change brings it back.
			note = does("n", "add note %s Errands" % TOP).split()[1]
			does("n", "set note %s text bread" % note)
			gone = does("n", "add note %s Scrap" % TOP).split()[1]
			does("n", "set note %s text nothing" % gone)
			for x, want in ((note, "bread"), (gone, "nothing")):
				until(lambda: "a: L never had the note: " + shown("l", x), lambda: one("l", x, want))
			started["l"].stop()
			does("n", "set note %s trash" % note)
			does("n", "remove note trash")
			until(lambda: "a: N lists the note it emptied: " + shown("n", note), lambda: rows("n", note) == [])
			started["n"].stop()
			up("l", "l2")
			does("l", "set note %s text bread and milk" % note)
			up("n", "n2")

			def back(who):
				r = rows(who, note)
				return (len(r) >= 1 and any(not int(x[1]) & 4 for x in r)
				        and "bread and milk" in [text(who, note, i) for i in range(len(r))])
			for who in WHO:
				until(lambda: "a: the note changed on L is not listed again: " + shown(who, note),
				      lambda: back(who), 150.0)
			# PAST THE PURGE'S NEXT ROUNDS (a pull each 5 s): the change is not taken back.
			time.sleep(20.0)
			for who in WHO:
				if not back(who):
					raise failed("a: the note changed on L went again: " + shown(who, note))
			# AN EMPTYING NOBODY CHANGED AGAINST still erases it everywhere.
			does("n", "set note %s trash" % gone)
			does("n", "remove note trash")
			for who in WHO:
				until(lambda: "a: an emptied note nobody changed is still held: %s; it reads %r; at L %r" % (
				      shown(who, gone), said(who, "get note %s" % gone)[:200], said("l", "get note %s" % gone)[:200])
				      + "".join("\n%s: %s" % (k, ln) for k in WHO for ln in started[k].log().splitlines()
				                if "purge" in ln.lower())[-3000:],
				      lambda: rows(who, gone) == [] and said(who, "get note %s" % gone).startswith("error"),
				      150.0)
			print("livecheck: a: a note emptied on N while L changed it is listed again on both")

			# b: the command line names the versions and keeps one.
			memo = does("n", "add note %s Memo" % TOP).split()[1]
			does("n", "set note %s text base" % memo)
			until(lambda: "b: L never had the memo: " + shown("l", memo), lambda: one("l", memo, "base"))
			started["l"].stop()
			does("n", "set note %s text the nas's" % memo)
			started["n"].stop()
			up("l", "l3")
			does("l", "set note %s text the laptop's" % memo)
			up("n", "n3")
			for who in WHO:
				until(lambda: "b: the memo is not two versions: " + shown(who, memo),
				      lambda: len(rows(who, memo)) == 2 and all(x[3] == "1" for x in rows(who, memo)), 150.0)
			# ITS TEXT MAY COME AFTER ITS RECORD, a blob of its own.
			until(lambda: "b: no one version reads the laptop's text at N: %r" % [text("n", memo, i) for i in range(2)],
			      lambda: sorted(text("n", memo, i) for i in range(2)) == ["the laptop's", "the nas's"])
			other = [i for i in range(2) if text("n", memo, i) == "the laptop's"][0]
			out = cli("n", ["notes-show", "--id", memo])
			if "disagree about its parent" in out or "of 2 versions" not in out \
			   or "notes-show --id %s --row" % memo not in out or "notes-keep --id %s --row" % memo not in out:
				raise failed("b: notes-show does not name the versions:\n%s" % out)
			listed = [ln for ln in cli("n", ["notes-list"]).splitlines() if memo in ln]
			if len(listed) != 2 or any(sum("--row %d of 2 versions" % i in ln for ln in listed) != 1 for i in (0, 1)):
				raise failed("b: notes-list does not say each row's version:\n%s" % "\n".join(listed))
			out = cli("n", ["notes-show", "--id", memo, "--row", str(other)])
			if "the laptop's" not in out or "--row %d of 2 versions" % other not in out:
				raise failed("b: notes-show --row %d does not show the laptop's version:\n%s" % (other, out))
			cli("n", ["notes-show", "--id", memo, "--row", "7"], code=1)
			out = cli("n", ["notes-keep", "--id", memo, "--row", str(other)])
			for who in WHO:
				until(lambda: "b: the version kept is not the note on %s: %s" % (who, shown(who, memo)),
				      lambda: one(who, memo, "the laptop's"), 150.0)
			out = cli("n", ["notes-show", "--id", memo])
			if "versions" in out or "contested" in out or "the laptop's" not in out:
				raise failed("b: after the keep, notes-show still says versions:\n%s" % out)
			print("livecheck: b: the command line names a note's versions, shows the other, keeps one")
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
	print("livecheck: an emptied note changed elsewhere comes back; the command line names its versions")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
