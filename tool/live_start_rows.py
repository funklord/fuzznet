#!/usr/bin/env python3
"""A start has the rows it reads from one file, and has them as the store does:
`make livecheck`, sec 2281.

    python3 tool/live_start_rows.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

One host with some hundreds of records and settings, stopped or killed and started again,
with its store as it was or changed between:

    a  stopped and started: nearly every row comes from the one file, and every record and
       setting reads as it did
    b  killed with records written since: all are listed, the new ones from their own files
    c  put back from a copy of an earlier day, that day's own file with it: it says what
       that day had, each row from its own file, as a copy's are other files
    d  a program that knows nothing of the file between, played by putting back the file from
       before it: what it wrote reads as it wrote it
    e  what is set is in the file, and none of this device's own secrets

BOUNDED FROM INSIDE: one deadline, the daemon gone with this script, scratch removed.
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

live_trim.DEADLINE = time.monotonic() + 280.0
MANY = 300
OVER = re.compile(r"the start read (\d+) row\(s\) from one file, (\d+) from their own")
PUT = re.compile(r"(\d+) row\(s\) a start reads put in one file")


def main(argv):
	if len(argv) != 2:
		print("usage: live_start_rows.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_START_OVER_S"] = "2"
	os.environ["FZN_MACHINE_ID"] = "start-rows"
	port = str(free_slot(41200, 4, 100, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "n")
		rows = os.path.join(store, "start", "rows")
		sock = os.path.join(sock_dir, "n")
		state = {"runs": 0}

		def does(line):
			got = ask(sock, line).strip()
			if not got.startswith("ok"):
				raise failed("answered %r to %r" % (got[:300], line[:80]))
			return got

		def until(what, test, within=30.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.2)

		def log():
			return state["host"].log()

		def start():
			"""The host started and its start over: (rows from the one file, rows from
			their own), as its log says."""
			state["runs"] += 1
			state["host"] = daemon(run, "n", store, sock, extra=["--udp-port=" + port],
			                       log_dir=os.path.join(scratch, "log-%d" % state["runs"]))
			until("the start was never over", lambda: OVER.search(log()))
			said = OVER.search(log())
			return int(said.group(1)), int(said.group(2))

		def stop():
			state["host"].stop()

		def records():
			"""Every record held, by its key: what it says."""
			got, at = {}, 0
			while True:
				words = does("list record self under many/ %d" % at).split()
				shown = [w for w in words[2:] if "many/" in w]
				for w in shown:
					got[re.search(r"many/\w+", w).group(0)] = w
				at += len(shown)
				if not shown:
					return got

		def add(first, n):
			for k in range(first, first + n):
				does("add record many/%d value%d" % (k, k))

		def same(what, want):
			got = records()
			if got != want:
				raise failed("%s: %d record(s) of %d, other: %s"
				             % (what, len(got), len(want), sorted(set(want.items()) ^ set(got.items()))[:2]))

		def kept(n):
			"""A host holds back what is observed faster than it stores it, 64 kinds at once."""
			until("%d record(s) never kept" % n, lambda: len(records()) == n, 60.0)
			return records()

		def setting(key):
			return does("get setting estate " + key)

		try:
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			start()
			add(0, MANY)
			for k in range(40):
				does("set setting estate many/%d firstword%d" % (k, k))
			want = kept(MANY)
			stop()
			# THE FIRST START HAD NOTHING TO READ: this one's rows are the file's.
			start()
			stop()
			one, own = start()
			if one < MANY + 40 or own * 10 > one:
				raise failed("a: %d row(s) from the one file, %d from their own" % (one, own))
			same("a", want)
			if "firstword7" not in setting("many/7"):
				raise failed("a: a setting reads %r" % setting("many/7")[:100])
			print("livecheck: a: started again, %d row(s) came from one file and %d from their own" % (one, own))

			add(MANY, 20)
			does("set setting estate many/7 secondword")
			want = kept(MANY + 20)
			state["host"].proc.kill()
			state["host"].proc.wait(30)
			one, own = start()
			same("b", want)
			if "secondword" not in setting("many/7") or one < MANY or own < 20:
				raise failed("b: %d record(s), %d row(s) from the one file, %d from their own" % (len(want), one, own))
			print("livecheck: b: killed, what came since is read by itself, %d row(s), and %d from the file" % (own, one))

			stop()
			copy = os.path.join(scratch, "copy")
			shutil.copytree(store, copy)
			start()
			add(MANY + 20, 30)
			kept(MANY + 50)
			does("set setting estate many/8 thirdword")
			stop()
			shutil.rmtree(store)
			shutil.copytree(copy, store)
			one, own = start()
			same("c", want)
			if "firstword8" not in setting("many/8") or one:
				raise failed("c: %r, %d row(s) from a file of another store" % (setting("many/8")[:80], one))
			print("livecheck: c: put back from a copy, it says what that day had, each row from its own file")

			until("the file was not written again", lambda: PUT.search(log()))
			stop()
			before = os.path.join(scratch, "before")
			shutil.copy(rows, before)
			start()
			add(MANY + 50, 10)
			does("set setting estate many/9 fourthword")
			want = kept(MANY + 30)
			stop()
			shutil.copy(before, rows)
			one, own = start()
			same("d", want)
			if "fourthword" not in setting("many/9") or not one:
				raise failed("d: %r, %d row(s) from the file" % (setting("many/9")[:80], one))
			print("livecheck: d: what another program wrote meanwhile reads as it wrote it")

			does("set setting estate many/9 fifthword")
			# ONE SAVED IN THE TICK THE FILE IS WRITTEN IN is left out of it.
			time.sleep(0.2)
			stop()
			with open(rows, "rb") as f:
				held = f.read()
			for word in (b"firstword11", b"fifthword"):
				if word not in held:
					raise failed("e: %s is not in the file" % word.decode())
			# THIS HOST'S OWN IDENTITY, KEYS AND ROOT: slots 2, 4, 5, 7, 14, 16.
			for name in os.listdir(store):
				if re.match(r"(2|4|5|7|14|16)-", name):
					with open(os.path.join(store, name), "rb") as f:
						secret = f.read()
					if len(secret) >= 24 and any(secret[i:i + 24] in held for i in range(len(secret) - 23)):
						raise failed("e: %s is in the file" % name[:12])
					state["secrets"] = state.get("secrets", 0) + 1
			if not state.get("secrets"):
				raise failed("e: no secret of this host's was looked for")
			print("livecheck: e: what is set is in it, and no secret of this host's")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			if state.get("host"):
				state["host"].stop()
	print("livecheck: a start reads one file, sec 2281")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
