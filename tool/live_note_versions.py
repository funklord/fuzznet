#!/usr/bin/env python3
"""A note's versions are named however they are spread, chosen to trash, and kept while somebody types: sec 2011.

    python3 tool/live_note_versions.py PATH_TO_FUZZNETD

N is the first device of a person, L the second, joined to N's estate (fuzzypickles, 2026-12-24:
a note edited on two devices and moved by one was taken for a note of one version in each
folder; trashing one version took both; a version that came while somebody typed was ended by
the save).

    a  a note in folder A. N is stopped; L edits it and moves it to folder B, and is stopped; N,
       started, edits it in A; L is started. On both, A and B list one row of the note each,
       both contested, and each row names which version it is of two, the rows differing
    b  at N, `set note ID trash` is refused while the note has two versions; `set note ID row R
       trash`, R the version in B, trashes the note as that version, its text, the other gone
       to its history; then untrash needs no row, the note being one version again
    c  a note both hold once. N reads it, and its version (`get note ID version`); L edits it,
       and N has L's edit; N saves over the version it read (`set note ID seen HASH text ...`):
       both list two versions, contested, one with each text. Then a save at N over the version
       it holds now is the note's next version, once, as before

Against a daemon from before this, phase a fails: each folder's row of the note says nothing of
which version it is.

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
	if len(argv) != 2:
		print("usage: live_note_versions.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(41500, 2, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "note-versions-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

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

			# a: edited on both apart, moved by one: each folder lists one version, named.
			fa = does("n", "add folder %s Home" % TOP).split()[1]
			fb = does("n", "add folder %s Work" % TOP).split()[1]
			note = does("n", "add note %s Plans" % fa).split()[1]
			does("n", "set note %s text first" % note)
			until(lambda: "a: L never had the note: " + shown("l", note, fa), lambda: one("l", note, "first", fa))
			started["n"].stop()
			does("l", "set note %s text from the laptop" % note)
			does("l", "set note %s parent %s" % (note, fb))
			started["l"].stop()
			up("n", "n2")
			does("n", "set note %s text from the nas" % note)
			up("l", "l2")

			def apart(who):
				ra, rb = rows(who, note, fa), rows(who, note, fb)
				return (len(ra) == 1 and len(rb) == 1 and ra[0][3] == "1" and rb[0][3] == "1"
				        and len(ra[0]) >= 8 and len(rb[0]) >= 8 and ra[0][7] == "2" and rb[0][7] == "2"
				        and sorted([ra[0][6], rb[0][6]]) == ["0", "1"])
			for who in WHO:
				until(lambda: "a: the versions are not named in their folders: %s; %s" % (
				      shown(who, note, fa), shown(who, note, fb)), lambda: apart(who), 150.0)
			in_b = int(rows("n", note, fb)[0][6])
			# ITS TEXT MAY COME AFTER ITS RECORD, a blob of its own.
			until(lambda: "a: the version in Work reads %r at N, not L's" % text("n", note, in_b),
			      lambda: text("n", note, in_b) == "from the laptop")
			print("livecheck: a: a note's two versions in two folders are each named, of two")

			# b: a trash names its version.
			got = said("n", "set note %s trash" % note)
			if not got.startswith("error") or "row N" not in got:
				raise failed("b: a trash naming no version of two was not refused: %r" % got)
			does("n", "set note %s row %d trash" % (note, in_b))
			until(lambda: "b: the note was not trashed as L's version: %s; %s" % (
			      shown("n", note, fa), shown("n", note, fb)),
			      lambda: rows("n", note, fa) == [] and len(rows("n", note, fb)) == 1
			      and rows("n", note, fb)[0][3] == "0" and int(rows("n", note, fb)[0][1]) & 4
			      and text("n", note) == "from the laptop")
			history = said("n", "list history " + note)
			if not history.startswith("ok ") or len(history.split()) < 4:
				raise failed("b: the other version is not in the note's history: %r" % history)
			does("n", "set note %s untrash" % note)
			until(lambda: "b: the note was not restored: %s" % shown("n", note, fb),
			      lambda: one("n", note, "from the laptop", fb) and not int(rows("n", note, fb)[0][1]) & 4)
			print("livecheck: b: a note of two versions is trashed by the version named, and restored")

			# c: a version that came while somebody typed is kept beside the save.
			memo = does("n", "add note %s Memo" % TOP).split()[1]
			does("n", "set note %s text base" % memo)
			until(lambda: "c: L never had the memo: " + shown("l", memo), lambda: one("l", memo, "base"))
			seen = does("n", "get note %s version" % memo).split()[1]
			if len(seen) != 32:
				raise failed("c: `get note ID version` said %r" % seen)
			does("l", "set note %s text the laptop's" % memo)
			until(lambda: "c: N never had L's edit: " + shown("n", memo), lambda: one("n", memo, "the laptop's"))
			does("n", "set note %s seen %s text the nas's" % (memo, seen))

			def both(who):
				r = rows(who, memo)
				return (len(r) == 2 and all(x[3] == "1" for x in r)
				        and sorted(text(who, memo, i) for i in range(2)) == ["the laptop's", "the nas's"])
			for who in WHO:
				until(lambda: "c: the version that came was not kept beside the save: %s" % shown(who, memo),
				      lambda: both(who), 150.0)
			# OVER THE VERSION HELD NOW, the save is the note's next version: a version of two is
			# chosen first, as the window does, and kept.
			does("n", "set note %s row 0 keep" % memo)
			until(lambda: "c: not one version after a keep: %s" % shown("n", memo),
			      lambda: len(rows("n", memo)) == 1 and rows("n", memo)[0][3] == "0")
			held = text("n", memo)
			seen = does("n", "get note %s version" % memo).split()[1]
			does("n", "set note %s seen %s text settled" % (memo, seen))
			until(lambda: "c: a save over the version held is not the note on both: %s; %s" % (
			      shown("n", memo), shown("l", memo)),
			      lambda: one("n", memo, "settled") and one("l", memo, "settled"))
			print("livecheck: c: a version that came while somebody typed is kept beside the save (kept: %r)" % held)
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
	print("livecheck: a note's versions are named, chosen to trash, and kept while somebody types")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
