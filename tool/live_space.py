#!/usr/bin/env python3
"""What takes space, and a conversation's files let go of here alone: `make livecheck`, sec 2301.

    python3 tool/live_space.py PATH_TO_FUZZNETD PATH_TO_FUZZNET      (the faults build: it is tuned)

N and L are one person's two devices, with the lines of two contacts. Each file is sent in a
conversation on N, and L fetches those it is said to.

    a  N says what it keeps by kind, and each conversation's files: a file sent in both counts in
       each, and once in the sum; the largest first, and each only on this device
    b  once L has fetched two of them, N says so of those two and of no other
    c  N lets go of one that L has: its line stays, N has it no more and its room is free, the
       file is not fetched back over rounds and a restart, is said to have been let go of,
       and L still has it whole
    d  asked for again, it comes back from L
    e  one only N has is refused with the reason, and is here still; with --force it goes
    f  one a rule for attachments keeps is not let go of, --force or not
    g  with L silent for longer than a copy is counted on, one both have is refused, and said
       to be on a device not heard from

Against a node that lets go without asking, e fails; against one whose letting go withdraws L's
copy as well, c does; against one that takes a silent device's copy for a good one, g.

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
from live_picture import binary  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
WHO = ("n", "l")
ONE, TWO = "c1" * 32, "c2" * 32
# A DEVICE SILENT FOR SO LONG is none to count a copy on: a month, here this.
HEARD_MS = 15000


def main(argv):
	if len(argv) != 3:
		print("usage: live_space.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_SPACE_HEARD_MS"] = str(HEARD_MS)
	base = free_slot(41940, 2, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		os.environ["XDG_DATA_HOME"] = os.path.join(scratch, "data")
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, root, ref, lines = {}, {}, {}, [0]

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def commanded(*words):
			got = subprocess.run([cli, words[0], "--node-socket", socks["n"]] + list(words[1:]), capture_output=True, text=True, timeout=30)
			return got.returncode, got.stdout + got.stderr

		def counted(what):
			"""`list space` and what it says, once it is counted."""
			end = time.monotonic() + 30.0
			while True:
				words = does("n", "list space" + what).split()
				if words[1] == "counted":
					return [w.split(",") for w in words[7:]]
				if time.monotonic() > end:
					raise failed("what takes space is still being counted after 30 s")
				time.sleep(0.2)

		def files(key):
			"""KEY's files as N lists them, by the name each was given: (others, heard, flags), in order."""
			by = {r: k for k, r in root.items()}
			return [(by[w[0]], w[4], w[5], w[6]) for w in counted(" " + key)]

		def check(who, name):
			"""What WHO says of it at rest, asked again while it is read in slices (sec 1708)."""
			for _ in range(1000):
				got = said(who, "get file %s check" % root[name])
				if not got.startswith("ok checking "):
					break
			return got

		def whole(who, name):
			return check(who, name) == "ok intact"

		def sent(name, size, *keys):
			path = os.path.join(scratch, name + ".bin")
			with open(path, "wb") as f:
				f.write(os.urandom(size))
			ref[name] = does("n", "put file " + path).split()[1]
			root[name] = ref[name][:64]
			for key in keys:
				lines[0] += 1
				does("n", "add message %s in %032x at %d fzn:file/%s/%s/%d%%20%s.bin"
				     % (key, lines[0], int(time.time() * 1000), root[name], ref[name][64:128], size, name))

		def start(who):
			os.environ["FZN_MACHINE_ID"] = "space-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)

		try:
			os.mkdir(dirs["n"])
			command(run, ["--fuzznet-dir=" + dirs["n"], "--new-root"], None)
			start("n")
			os.mkdir(dirs["l"])
			start("l")
			code = does("n", "add invite delegable").split()[1]
			until("L's asking was not taken", lambda: said("l", "add join " + code).startswith("ok"), 30.0)
			until("L never joined", lambda: said("l", "get identity").split()[2] == said("n", "get identity").split()[2])

			sent("film", 900000, ONE, TWO)
			sent("song", 400000, ONE)
			sent("note", 200000, ONE)
			sent("sheet", 90000, ONE)
			rows = counted(" anew")
			kinds = {w[0]: (int(w[1]), int(w[2])) for w in rows if len(w) == 3}
			talks = {w[0]: (int(w[1]), int(w[2])) for w in rows if len(w) > 3}
			if set(talks) != {ONE, TWO} or talks[ONE][0] != 4 or talks[TWO][0] != 1 or kinds["conversations"][0] != 4:
				raise failed("a: N says it keeps %s in %s" % (kinds, talks))
			if kinds["conversations"][1] != talks[ONE][1] or talks[ONE][1] < 1590000 or not kinds["messages"][1]:
				raise failed("a: the sums do not hold: %s, %s" % (kinds, talks))
			if files(ONE) != [(k, "0", "0", "-") for k in ("film", "song", "note", "sheet")]:
				raise failed("a: N lists %s" % files(ONE))
			rc, out = commanded("space", "--to", ONE)
			if rc or out.count("only on this device") != 5 or "4 file(s)" not in out:
				raise failed("a: the command says %d %r" % (rc, out))
			print("livecheck: a: what is kept is counted by kind and by conversation, the largest file first")

			# ITS LINES FIRST, as a window asks for a file by its line: one that no line here
			# named is fetched and told to nobody.
			until("b: L never had the lines", lambda: "sheet.bin" in said("l", "list message " + ONE)
			      and "film.bin" in said("l", "list message " + TWO))
			for name in ("film", "song"):
				does("l", "fetch file " + ref[name])
			until("b: L never fetched them", lambda: whole("l", "film") and whole("l", "song"))
			until(lambda: "b: N lists %s" % files(ONE), lambda: files(ONE)
			      == [("film", "1", "1", "-"), ("song", "1", "1", "-"), ("note", "0", "0", "-"), ("sheet", "0", "0", "-")])
			print("livecheck: b: the files another device has are said to be there, and no other")

			before = counted("")
			rc, out = commanded("space-free", "--to", ONE, "--root", root["film"])
			if rc or "freed on this device" not in out or whole("n", "film"):
				raise failed("c: the command says %d %r" % (rc, out))
			if "film.bin" not in does("n", "list message " + TWO):
				raise failed("c: the line went with its file: %s" % said("n", "list message " + TWO))
			after = {w[0]: int(w[2]) for w in counted("") if len(w) == 3}
			was = {w[0]: int(w[2]) for w in before if len(w) == 3}
			if after["conversations"] > was["conversations"] - 900000:
				raise failed("c: %d bytes are kept in conversations, %d before" % (after["conversations"], was["conversations"]))
			time.sleep(6.0)
			started["n"].stop()
			start("n")
			time.sleep(6.0)
			here, there = (check(who, "film") for who in WHO)
			listed = [f[0] for f in files(ONE) + files(TWO)]
			if here == "ok intact" or there != "ok intact" or "film" in listed:
				raise failed("c: after rounds and a restart N says %r, L %r, and N lists %s; N has %s"
				             % (here, there, listed, [n for _, _, names in os.walk(dirs["n"]) for n in names if n.startswith(root["film"])]))
			# SAID IN THE ANSWER that it was let go of, so that no window fetches it back by itself.
			told = binary(socks["n"], b"\x01\x83" + bytes.fromhex(root["film"]))
			if told != ([], 0, "let go of here"):
				raise failed("c: of a file let go of N says %r" % (told,))
			print("livecheck: c: a file let go of on one device stays gone there, its line stays, and the other device has it whole")

			does("n", "fetch file " + ref["film"])
			until("d: it never came back from L", lambda: whole("n", "film"))
			until("d: it is not listed again", lambda: "film" in [f[0] for f in files(ONE)] or not counted(" anew"), 20.0)
			print("livecheck: d: asked for again, it comes back from the device that has it")

			rc, out = commanded("space-free", "--to", ONE, "--root", root["note"])
			if rc != 1 or "only this device has it" not in out or not whole("n", "note"):
				raise failed("e: one only N has: %d %r" % (rc, out))
			rc, out = commanded("space-free", "--to", ONE, "--root", root["note"], "--force")
			if rc or whole("n", "note"):
				raise failed("e: forced: %d %r" % (rc, out))
			print("livecheck: e: a file only this device has goes when that is said, and not before")

			does("n", "set setting host retention/1 keep attachments age 30d")
			if files(ONE)[-1] != ("sheet", "0", "0", "p"):
				raise failed("f: N lists %s" % files(ONE))
			for force in ([], ["--force"]):
				rc, out = commanded("space-free", "--to", ONE, "--root", root["sheet"], *force)
				if rc != 1 or "keep attachments" not in out or not whole("n", "sheet"):
					raise failed("f: one a rule keeps: %d %r" % (rc, out))
			does("n", "remove setting host retention/1")
			print("livecheck: f: a file a rule keeps here is not let go of, whatever is said")

			started["l"].stop()
			time.sleep(HEARD_MS / 1000.0 + 2.0)
			rc, out = commanded("space-free", "--to", ONE, "--root", root["song"])
			if rc != 1 or "heard from" not in out or not whole("n", "song"):
				raise failed("g: one on a silent device: %d %r" % (rc, out))
			print("livecheck: g: a copy on a device not heard from is not counted on")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: what takes space is said, and let go of on this device alone")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
