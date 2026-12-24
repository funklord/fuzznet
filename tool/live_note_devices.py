#!/usr/bin/env python3
"""One person's two devices converge on one note, and show a conflict where there is one: sec 1987.

    python3 tool/live_note_devices.py PATH_TO_FUZZNETD

N is the first device of a person, L the second, joined to N's estate (fuzzypickles, 2026-12-24:
a note edited on the second device never reached the first, and was listed twice on both).

    a  N writes a note; L lists it once. L edits its text: N lists it once, with L's text, and
       L too. N edits again: both list it once, with N's text, and `list history` at N names
       L's version among the earlier ones
    b  a checklist N writes: L ticks the first item, N then the second, each after the other's
       tick has come; both list it once, with both ticked
    c  N is stopped; L edits the note and is stopped; N, started again, edits it too, and L
       is started: a conflict, and both show it -- two rows of the one note, each marked contested,
       one with each text. N then edits the row it holds: the conflict is settled, and both
       list the note once, with that text

Against a daemon whose devices do not take each other's edits as later ones, phase a fails:
each lists two rows, its own text in both.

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
		print("usage: live_note_devices.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(41300, 2, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "note-devices-" + who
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

		def rows(who, note):
			"""The rows `list note top` has of `note`: (contested, title) each."""
			got = said(who, "list note " + TOP).split()
			out = []
			for item in got[3:]:
				f = item.split(",")
				if f[0] == note:
					out.append((f[4], unescape(f[5])))
			return out

		def text(who, note):
			got = said(who, "get note %s text" % note)
			return unescape(got.split(" ", 3)[3]) if got.startswith("ok ") else got

		def texts(who, note):
			"""Each row's text, by `get note ID text ROW` where the note has more than one."""
			n = len(rows(who, note))
			if n <= 1:
				return [text(who, note)]
			out = []
			for i in range(n):
				got = said(who, "get note %s row %d text" % (note, i))
				out.append(unescape(got.split(" ", 3)[3]) if got.startswith("ok ") else got)
			return sorted(out)

		def one(who, note, want):
			r = rows(who, note)
			return len(r) == 1 and r[0][0] == "0" and text(who, note) == want

		def shown(who, note):
			return "%s lists %r, text %r" % (who, rows(who, note), texts(who, note))

		def ticks(who, note):
			got = said(who, "get note %s items" % note).split()
			return [w.split(",")[0] for w in got[3:]]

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

			# a: an edit on the second device is the note's next version on both.
			note = does("n", "add note %s Second" % TOP).split()[1]
			does("n", "set note %s text one" % note)
			until(lambda: "a: L never had the note: " + shown("l", note), lambda: one("l", note, "one"))
			does("l", "set note %s text one two" % note)
			until(lambda: "a: L's edit is not the note at N: %s; %s" % (shown("n", note), shown("l", note)),
			      lambda: one("n", note, "one two") and one("l", note, "one two"))
			does("n", "set note %s text one two three" % note)
			until(lambda: "a: N's edit is not the note at L: %s; %s" % (shown("n", note), shown("l", note)),
			      lambda: one("l", note, "one two three") and one("n", note, "one two three"))
			history = said("n", "list history " + note)
			writers = [w.split(",")[1] for w in history.split()[3:]]
			if not history.startswith("ok ") or me("l")[:16] not in writers:
				raise failed("a: N's history of the note is %r, without L's version" % history)
			print("livecheck: a: an edit on either device is the note on both, listed once")

			# b: a list both devices tick, each after the other.
			shop = does("n", "add list %s Shopping" % TOP).split()[1]
			does("n", "add item %s milk" % shop)
			does("n", "add item %s bread" % shop)
			until(lambda: "b: L never had the list: %r" % said("l", "get note %s items" % shop),
			      lambda: ticks("l", shop) == ["0", "0"])
			does("l", "set note %s item 0 check" % shop)
			until(lambda: "b: L's tick never reached N: %r, rows %r" % (ticks("n", shop), rows("n", shop)),
			      lambda: ticks("n", shop) == ["1", "0"] and len(rows("n", shop)) == 1)
			does("n", "set note %s item 1 check" % shop)
			until(lambda: "b: the list is not one with both ticked: N %r %r, L %r %r" % (
			      ticks("n", shop), rows("n", shop), ticks("l", shop), rows("l", shop)),
			      lambda: all(ticks(w, shop) == ["1", "1"] and len(rows(w, shop)) == 1 for w in WHO))
			print("livecheck: b: a list ticked on both devices in turn is one list, both ticked")

			# c: edited on both while apart: a conflict, shown at both; an edit settles it.
			started["n"].stop()
			does("l", "set note %s text from the laptop" % note)
			started["l"].stop()
			up("n", "n2")
			does("n", "set note %s text from the nas" % note)
			up("l", "l2")
			want = ["from the laptop", "from the nas"]
			for who in WHO:
				until(lambda: "c: no conflict shown: %s" % shown(who, note),
				      lambda: [c for c, _ in rows(who, note)] == ["1", "1"] and texts(who, note) == want, 150.0)
			does("n", "set note %s row %d text settled" % (note, 0))
			until(lambda: "c: the conflict was not settled: %s; %s" % (shown("n", note), shown("l", note)),
			      lambda: one("n", note, "settled") and one("l", note, "settled"))
			print("livecheck: c: edits made apart are a conflict on both devices, settled by the next edit")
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
	print("livecheck: one person's devices converge on one note, and show a conflict where there is one")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
