#!/usr/bin/env python3
"""A file that is on a device is said to be on it, whatever came first: `make livecheck`, sec 2315.

    python3 tool/live_claimed.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N and L are one person's two devices. Each counts the copies of a file by what each device says
it holds, and these are files that were on one before anything there could say what they were.

    a  L fetches a file by its reference, and the line that sends it comes after: both devices
       say that both have it, and by the name its line gave it; and so does N, which had the
       file before it had the line
    b  L fetches one that N names in the library only after: both say both have it. Taken out
       of the library at L, its file kept, it is not put in again there, by another word of
       N's or by a start
    c  files put into L's store while it is off, whose lines it has: said to be there once it
       has started, one a person had said a word of as well, and that one while N has let it go
    d  L is put back from its backup, in which the file is and its line is not yet: said to be
       there once the line has come
    e  the only line of a file claimed late is removed: the file goes, and is said to be nowhere

Against a daemon from before this, in each of a to d a device that has a file whole goes on
being counted as one that has not.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 380.0
WHO = ("n", "l")
ONE = "c1" * 32


def main(argv):
	if len(argv) != 2:
		print("usage: live_claimed.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	base = free_slot(42340, 2, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzc.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		os.environ["XDG_DATA_HOME"] = os.path.join(scratch, "data")
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, root, ref, key, lines = {}, {}, {}, {}, [0]

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=40.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def whole(who, name):
			"""Whether WHO has it, asked again while it is read in slices (sec 1708)."""
			for _ in range(1000):
				got = said(who, "get file %s check" % root[name])
				if not got.startswith("ok checking "):
					break
			return got == "ok intact"

		def holders(who, name):
			"""The devices WHO counts as having it."""
			got = said(who, "get catalog " + root[name]).split()
			return sorted(w for w in WHO if key[w][:16] in got[2:]) if got[:1] == ["ok"] else []

		def held_by(phase, name, want, within=40.0):
			for who in WHO:
				until(lambda: "%s: %s says that %s has %s, and it is on %s"
				      % (phase, who.upper(), holders(who, name) or "nobody", name, want or "none"),
				      lambda: holders(who, name) == want, within)

		def named(who, name):
			"""What WHO itself says of it: its claims, name by name."""
			rows = [w.split(",") for w in said(who, "list catalog " + root[name]).split()[2:]]
			return {r[1]: r[2] for r in rows if len(r) > 3 and r[3] == key[who][:16]}

		def put(name):
			path = os.path.join(scratch, name + ".bin")
			with open(path, "wb") as f:
				f.write(os.urandom(150000))
			ref[name] = does("n", "put file " + path).split()[1]
			root[name] = ref[name][:64]

		def fetched(name):
			does("l", "fetch file " + ref[name])
			until("L never fetched %s" % name, lambda: whole("l", name))

		def line(name):
			lines[0] += 1
			does("n", "add message %s in %032x at %d fzn:file/%s/%s/150000%%20%s.bin"
			     % (ONE, lines[0], int(time.time() * 1000), root[name], ref[name][64:128], name))

		def heard(name):
			until("L never had the line of " + name, lambda: name + ".bin" in said("l", "list message " + ONE))

		def start(who, again=""):
			os.environ["FZN_MACHINE_ID"] = "claimed-" + who + again
			started[who] = daemon(run, who + again, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def placed(who):
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)

		def stop(who):
			started.pop(who).stop()

		def blobs(name, src, dst):
			"""The store's own files of it, copied."""
			n = 0
			for at, _, names in os.walk(src):
				for f in names:
					if f.startswith(root[name]):
						to = os.path.join(dst, os.path.relpath(at, src))
						os.makedirs(to, exist_ok=True)
						shutil.copy2(os.path.join(at, f), to)
						n += 1
			if not n:
				raise failed("fixture: the store has no file named for " + name)

		try:
			os.mkdir(dirs["n"])
			command(run, ["--fuzznet-dir=" + dirs["n"], "--new-root"], None)
			start("n")
			placed("n")
			os.mkdir(dirs["l"])
			start("l")
			placed("l")
			code = does("n", "add invite delegable").split()[1]
			until("L's asking was not taken", lambda: said("l", "add join " + code).startswith("ok"), 30.0)
			until("L never joined", lambda: said("l", "get identity").split()[2] == said("n", "get identity").split()[2])
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]

			put("film")
			fetched("film")
			if holders("l", "film") or holders("n", "film"):
				raise failed("a: fixture: somebody is said to have it already")
			line("film")
			heard("film")
			held_by("a", "film", ["l", "n"])
			for who in WHO:
				if named(who, "film").get("name") != "film.bin" or named(who, "film").get("from") != ONE:
					raise failed("a: %s says of it %s" % (who.upper(), named(who, "film")))
			print("livecheck: a: a file that was on both devices before its line is said to be on both", flush=True)

			put("song")
			fetched("song")
			does("n", "add catalog %s name song" % root["song"])
			held_by("b", "song", ["l", "n"])
			does("l", "remove catalog %s name" % root["song"])
			held_by("b", "song", ["n"])
			does("n", "add catalog %s genre quiet" % root["song"])
			until("b: L never heard N's word", lambda: "quiet" in said("l", "list catalog " + root["song"]))
			time.sleep(4.0)
			stop("l")
			start("l")
			time.sleep(8.0)
			if not whole("l", "song") or holders("l", "song") != ["n"] or holders("n", "song") != ["n"]:
				raise failed("b: taken out of the library at L, it is in it again: %s, %s"
				             % (holders("l", "song"), named("l", "song")))
			print("livecheck: b: one named by another device after it came is said to be on both, and one taken out of the "
			      "library stays out", flush=True)

			for name in ("sheet", "described"):
				put(name)
				line(name)
				heard(name)
			held_by("c", "described", ["n"])
			does("l", "set tag %s genre calm" % root["described"])
			aside = os.path.join(scratch, "aside")
			for name in ("sheet", "described"):
				blobs(name, dirs["n"], aside)
			does("n", "remove file " + root["described"])
			held_by("c", "described", [])
			stop("l")
			for name in ("sheet", "described"):
				blobs(name, aside, dirs["l"])
			start("l")
			if not whole("l", "sheet") or not whole("l", "described"):
				raise failed("c: fixture: L has not the files it was given")
			held_by("c", "sheet", ["l", "n"])
			held_by("c", "described", ["l"])
			if named("l", "described").get("from") != ONE:
				raise failed("c: of the one a person said a word of L says %s" % named("l", "described"))
			print("livecheck: c: files given to a device while it was off are said to be there, one a person had said a word of too",
			      flush=True)

			put("late")
			fetched("late")
			backup = os.path.join(scratch, "l.fzb")
			if not said("l", "put backup-file %s correct%%20horse" % backup).startswith("ok "):
				raise failed("d: fixture: no backup")
			stop("l")
			line("late")
			dirs["l"] = os.path.join(scratch, "l-again")
			os.mkdir(dirs["l"])
			start("l", "-again")
			if not said("l", "put restore %s correct%%20horse" % backup).startswith("ok "):
				raise failed("d: fixture: the restore was refused")

			def back():
				try:
					return said("l", "get identity").split()[1] == key["l"]
				except (OSError, IndexError):
					return False
			until("d: restored, L is not L", back)
			if not whole("l", "late"):
				raise failed("d: fixture: the backup had not the file")
			until("d: L never had the line", lambda: "late.bin" in said("l", "list message " + ONE), 90.0)
			held_by("d", "late", ["l", "n"], 60.0)
			held_by("d", "film", ["l", "n"])
			print("livecheck: d: put back from a backup that has the file, its line coming after, a device says it has it",
			      flush=True)

			for who in WHO:
				does(who, "remove message %s here all" % ONE)
			for name in ("film", "late"):
				until("e: %s stays with no line of it left" % name, lambda: not whole("n", name) and not whole("l", name))
				held_by("e", name, [])
			print("livecheck: e: its only line removed, such a file goes and is said to be nowhere", flush=True)
			for who in WHO:
				if re.search(r"no memory to look", started[who].log()):
					raise failed("%s had no memory to look" % who.upper())
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a file that is on a device is said to be on it, whatever came first")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
