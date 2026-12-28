#!/usr/bin/env python3
"""A start that has nothing new to learn reads what is new, not what is held, and what it
took unread is right or says so: `make livecheck`, sec 2178.

    python3 tool/live_start_new.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

One host, and a second at the end, with a conversation of some hundreds of lines, stopped or killed and started
again, with its store as it was or changed between:

    a  stopped and started: no record of the conversation is read, nor the directory
    b  killed with lines written since: they are listed, read alone, and the rest is read
       through after; killed again once quiet, nothing is
    c  put back from a copy of an earlier day, that day's own files of what a start goes
       by with it: it lists what that day had, and goes on
    d  an older program between, which writes and knows nothing of those files, played by
       putting back the ones from before it: all it wrote is listed
    e  a line's record changed on the disk while the host is down: the host says so once,
       and with no other device to give it back every line stays listed and more are
       written, at the next start too
    g  a second device joined, which has it not: every line gets there all the same
    h  a record changed while the host runs, where no start would look, and the second
       device, which has it, asleep: the slow reading of every stream finds it, lines go
       on being written, and the second, awake, gives it back; every line at both, each
       once, and neither says that two devices run as one
    f  those files gone, or cut short: every line is listed, all of it read

BOUNDED FROM INSIDE: one deadline, the daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 700.0
WHO = "c1" * 32
MANY = 300
BASE = int(time.time() * 1000) - 3600000
FOLLOWED = re.compile(r"(\d+) stream\(s\) followed, (\d+) taken from where they stood, (\d+) record\(s\) read")
FORK = re.compile(r"a second line of|[1-9]\d* forked|stream \d+ of \S+ forked")
WALKED = re.compile(r"directory read whole (\d+) time")
SLOT = 702  # a record on the disk: its length, and room for the longest


def main(argv):
	if len(argv) != 2:
		print("usage: live_start_new.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PLACES_QUIET_S"] = "2"
	os.environ["FZN_MACHINE_ID"] = "start-new"
	os.environ["FZN_TUNE_WHOLE_S"] = "20"
	os.environ["FZN_TUNE_WHOLE_LOOK_MS"] = "1000"
	os.environ["FZN_TUNE_WHOLE_STEP_MS"] = "100"
	base = free_slot(41600, 4, 100, 2)
	port, port_2 = str(base), str(base + 1)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "n")
		goes_by = os.path.join(store, "start")
		sock = os.path.join(sock_dir, "n")
		sock_2 = os.path.join(sock_dir, "l")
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
			"""The host started: (streams taken from their place, records read, the
			directory read), as its log says."""
			state["runs"] += 1
			state["host"] = daemon(run, "n", store, sock, extra=["--udp-port=" + port],
			                       log_dir=os.path.join(scratch, "log-%d" % state["runs"]))
			until("it never said what its start read", lambda: FOLLOWED.search(log()) and WALKED.search(log()))
			said = FOLLOWED.search(log())
			return int(said.group(2)), int(said.group(3)), int(WALKED.search(log()).group(1))

		def stop():
			state["host"].stop()

		def kill():
			state["host"].proc.kill()
			state["host"].proc.wait(30)

		def add(first, n):
			for k in range(first, first + n):
				does("add message %s in %032x at %d plainword%d" % (WHO, k, BASE + 1000 * k, k))

		def listed_by(where):
			"""The conversation's lines at the host answering at WHERE, newest first."""
			got = []
			while True:
				words = ask(where, "list message %s %d" % (WHO, len(got))).split()
				if words[:1] != ["ok"]:
					raise failed("answered %r to a list" % " ".join(words)[:200])
				shown = words[4:4 + int(words[2])]
				got += [int(w.split(",")[2], 16) for w in shown]
				if words[3] != "1" or not shown:
					return got

		def listed():
			return listed_by(sock)

		def lists(what, last):
			got = listed()
			if got != list(range(last, 0, -1)):
				raise failed("%s: %d line(s) listed, the newest %s, not %d" % (what, len(got), got[:3], last))

		def read_through():
			until("the conversation was not read through", lambda: "records read through again" in log())

		def quiet():
			"""What a start goes by is written once nothing has come for a while."""
			path = [os.path.join(goes_by, name) for name in ("names", "followed")]
			was = [os.path.exists(p) and os.stat(p).st_mtime_ns for p in path]
			until("it was not written once all was quiet",
			      lambda: os.path.exists(path[0]) and os.stat(path[1]).st_mtime_ns != was[1])

		def stream():
			"""The conversation's records on the disk."""
			return max(glob.glob(os.path.join(store, "records", "*-00000003.rec")), key=os.path.getsize)

		def changed_in(path, k):
			"""A byte of the record after the first K changed."""
			with open(path, "r+b") as f:
				f.seek(k * SLOT + 2 + 130)
				b = f.read(1)
				f.seek(-1, os.SEEK_CUR)
				f.write(bytes([b[0] ^ 1]))

		def second_starts(store_2):
			os.environ["FZN_MACHINE_ID"] = "start-new-2"
			state["runs"] += 1
			state["second"] = daemon(run, "l", store_2, sock_2, extra=["--udp-port=" + port_2],
			                         log_dir=os.path.join(scratch, "log-%d" % state["runs"]))
			os.environ["FZN_MACHINE_ID"] = "start-new"

		def same_at_both(what, want):
			"""WANT listed at both, each line once, and no fork met by either."""
			if listed() != want:
				raise failed("%s: %d line(s) listed of %d" % (what, len(listed()), len(want)))
			until("%s: the second device lists %d of %d" % (what, len(listed_by(sock_2)), len(want)),
			      lambda: listed_by(sock_2) == want, 90.0)
			for who in ("host", "second"):
				for l in state[who].log().splitlines():
					if FORK.search(l):
						raise failed("%s: the %s says %r" % (what, who, l[:300]))

		def second():
			"""Another device of the user's, joined to the host."""
			store_2 = os.path.join(scratch, "l")
			os.mkdir(store_2)
			second_starts(store_2)
			code = does("add invite delegable").split()[1]
			until("the second's asking was not taken", lambda: ask(sock_2, "add join " + code).startswith("ok"))
			until("the second never joined", lambda: ask(sock_2, "get identity").split()[2] == does("get identity").split()[2])
			until("the second took no address",
			      lambda: ask(sock_2, "set setting host net/address 127.0.0.1 " + port_2).strip() == "ok")

		try:
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			start()
			add(1, MANY)
			stop()
			start()
			stop()
			taken, read, walked = start()
			if not taken or read >= 100 or walked:
				raise failed("a: %d stream(s) taken from where they stood, %d record(s) read, the directory %d time(s)"
				             % (taken, read, walked))
			if "read through again" in log():
				raise failed("a: what nobody touched is read through again")
			if "the keys of the lines the journal holds noted" in log():
				raise failed("a: the lines were read for the keys they want")
			lists("a", MANY)
			print("livecheck: a: started with nothing new, %d record(s) read and no directory" % read)

			add(MANY + 1, 5)
			kill()
			taken, read, walked = start()
			lists("b", MANY + 5)
			if not taken or read < 5 or read >= 100:
				raise failed("b: after a kill %d stream(s) taken from where they stood, %d record(s) read" % (taken, read))
			read_through()
			add(MANY + 6, 1)
			quiet()
			kill()
			taken, read, walked = start()
			lists("b", MANY + 6)
			if not taken or read >= 100 or "read through again" in log():
				raise failed("b: killed when quiet, %d record(s) were read" % read)
			print("livecheck: b: killed, it reads what came since, and nothing once it was quiet")

			stop()
			copy = os.path.join(scratch, "copy")
			shutil.copytree(store, copy)
			start()
			add(MANY + 7, 20)
			stop()
			shutil.rmtree(store)
			shutil.copytree(copy, store)
			taken, read, walked = start()
			lists("c", MANY + 6)
			if not walked:
				raise failed("c: a directory put back passed for the one that was read")
			read_through()
			add(MANY + 7, 1)
			lists("c", MANY + 7)
			print("livecheck: c: put back from a copy, it lists that day's lines and goes on")

			stop()
			shutil.copytree(goes_by, os.path.join(scratch, "before"))
			start()
			add(MANY + 8, 90)
			stop()
			shutil.rmtree(goes_by)
			shutil.copytree(os.path.join(scratch, "before"), goes_by)
			taken, read, walked = start()
			lists("d", MANY + 97)
			if not taken or read < 90 or not walked:
				raise failed("d: %d record(s) read of what another program wrote" % read)
			read_through()
			print("livecheck: d: what an older program wrote between is listed")

			stop()
			path = stream()
			at = os.stat(path)
			changed_in(path, 100)
			os.utime(path, ns=(at.st_atime_ns, at.st_mtime_ns))
			start()
			until("e: a record changed on the disk is not said", lambda: "gone from its disk or were changed there" in log())
			if "this device wrote" not in log():
				raise failed("e: the host's own lines were taken back, with no other device to give one back")
			does("add message %s in %032x at %d afterword" % (WHO, 900, BASE + 900000))
			want = listed()
			if len(want) < MANY + 97 or want[0] != 900:
				raise failed("e: %d line(s) listed, the newest %s" % (len(want), want[:3]))
			stop()
			start()
			does("add message %s in %032x at %d afterthat" % (WHO, 903, BASE + 900500))
			want = [903] + want
			if listed() != want:
				raise failed("e: started again, %d line(s) listed of %d" % (len(listed()), len(want)))
			if "gone from its disk or were changed there" in log():
				raise failed("e: the next start says it once more")
			print("livecheck: e: a record of its own changed on the disk is said, and every line stays")

			does("set setting host net/address 127.0.0.1 " + port)
			second()
			same_at_both("g", want)
			does("add message %s in %032x at %d laterword" % (WHO, 901, BASE + 901000))
			want = [901] + want
			same_at_both("g", want)
			if "are put back as" in log():
				raise failed("g: a record the second device never had was put back")
			print("livecheck: g: a second device has it not: every line gets there all the same")

			state["second"].stop()
			said = log().count("gone from its disk or were changed there")
			changed_in(stream(), 60)
			until("h: read slowly, a record changed under a running host was not found",
			      lambda: log().count("gone from its disk or were changed there") > said, 90.0)
			does("add message %s in %032x at %d lastword" % (WHO, 902, BASE + 902000))
			want = [902] + want
			if listed() != want:
				raise failed("h: with a record gone, %d line(s) listed of %d" % (len(listed()), len(want)))
			second_starts(os.path.join(scratch, "l"))
			until("h: it was not given back", lambda: "are put back as" in log(), 120.0)
			same_at_both("h", want)
			does("add message %s in %032x at %d wordafter" % (WHO, 904, BASE + 904000))
			want = [904] + want
			same_at_both("h", want)
			state["second"].stop()
			print("livecheck: h: changed while it ran and the second slept, it is found, and given back when that wakes")

			add(1000, 80)
			want = listed()
			for how in ("gone", "cut short"):
				stop()
				for name in ("names", "followed"):
					path = os.path.join(goes_by, name)
					if how == "gone":
						os.unlink(path)
					else:
						os.truncate(path, os.path.getsize(path) - 1)
				taken, read, walked = start()
				if listed() != want or taken or not walked:
					raise failed("f: %s, %d line(s) listed of %d, %d stream(s) taken" % (how, len(listed()), len(want), taken))
			stop()
			print("livecheck: f: without those files, or with less than all of them, it reads everything")

			def alarms():
				return [r for r in ask(sock, "list alarm").split() if ",fzn.journal.lost," in r]

			def acts():
				return {p: os.path.getsize(p) for p in glob.glob(os.path.join(store, "records", "*-00000001.rec"))}

			start()
			does("set setting estate net/one yes")
			was = acts()
			does("set setting estate net/two yes")
			own = [p for p, size in acts().items() if size > was.get(p, 0)][0]
			stop()
			changed_in(own, was[own] // SLOT)
			start()
			time.sleep(12.0)
			if alarms():
				raise failed("i: said to be lost with a device not asked yet: %s" % alarms())
			stop()
			os.environ["FZN_TUNE_LOST_WAIT_S"] = "1"
			start()
			until("i: a person is not told of what is lost for good", alarms, 60.0)
			if "1%20thing(s)" not in alarms()[0]:
				raise failed("i: %s" % alarms())
			stop()
			print("livecheck: i: what no device gives back is told to the person, once each was asked or the wait is over")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for who in ("host", "second"):
				if state.get(who):
					state[who].stop()
	print("livecheck: a start reads what is new, sec 2178")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
