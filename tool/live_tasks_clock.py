#!/usr/bin/env python3
"""What is done again and again, by hosts of which one has a wrong clock: sec 2249.

Four hosts of one estate over loopback, each offering one operation whose command ends with a
line that is no clean text. The best of them by its disk is begun with its clock two days on.

    a  a task done every three minutes is done once each time, for as long as it is watched: what
       that host says of runs two days from now passes for none that are due
    b  and each time by one host alone, its last line no matter
    c  the host with the wrong clock does its share, by the time the others have
    d  what is said of a song there, and put right at another, stays put right: sec 2252

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_later import LIBFAKETIME  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 380.0

WHO = ["r", "best", "next", "last"]
DISK = {"best": 900, "next": 500, "last": 100}
WORK = """#!/bin/sh
echo "$FZN_TASK_RUN $2" >> "$1"
printf 'copied caf\\351\\n'
"""


def main(argv):
	if len(argv) != 3:
		print("usage: live_tasks_clock.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	if not os.path.exists(LIBFAKETIME):
		print("livecheck: SKIPPED, no libfaketime here to set a clock with")
		return 0
	cli = os.path.abspath(argv[2])
	signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update({"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_TASK_HOSTS_MS": "1000"})
	base = free_slot(36000, 64, 30, len(WHO))
	port = {k: base + i for i, k in enumerate(WHO)}
	workers, started = [], {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		shared, work = os.path.join(scratch, "shared"), os.path.join(scratch, "work.sh")
		with open(work, "w") as f:
			f.write(WORK)
		open(shared, "w").close()

		def tool(k, *args):
			i = args.index("--") if "--" in args else len(args)
			p = subprocess.run([cli, args[0], "--node-socket", socks[k]] + list(args[1:i]) + list(args[i:]),
			                   capture_output=True, text=True, timeout=20)
			if p.returncode:
				raise failed("%s: %s exited with %d: %s%s" % (k, " ".join(args), p.returncode, p.stdout, p.stderr))
			return p.stdout + p.stderr

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def runs():
			with open(shared) as f:
				return [(int(a), b) for a, b in (line.split() for line in f)]

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in WHO[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in WHO:
				os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
				if k == "best":
					os.environ.update(LD_PRELOAD=LIBFAKETIME, FAKETIME="+172800s", FAKETIME_DONT_FAKE_MONOTONIC="1")
				started[k] = daemon(run, k, dirs[k], socks[k], extra=["--udp-port=%d" % port[k]]
				       + (["--root-at", "127.0.0.1", str(port["r"])] if k != "r" else []))
				for w in ("LD_PRELOAD", "FAKETIME", "FAKETIME_DONT_FAKE_MONOTONIC"):
					os.environ.pop(w, None)
			for k in WHO:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
				expect(socks[k], k, "set setting host host/name %s" % k, "ok")
			for k, size in DISK.items():
				tool(k, "fact-set", "--name", "store", "--", "disk=%d" % size)
				with open(os.path.join(scratch, k + ".worker"), "a") as log:
					workers.append(subprocess.Popen([cli, "task-run", "--node-socket", socks[k], "--name", "copy", "--", "/bin/sh", work, shared, k],
					                                stdout=log, stderr=log, start_new_session=True))
			says = ["--", "do=copy", "needs=disk>=100", "best=most:disk", "wake=no", "until=never", "next=10s", "alive=3m", "longest=3m",
			        "twice=harmless", "every=3m"]
			until(lambda: "the three that offer it are not known: %s" % tool("r", "task-plan", "--name", "x", *says),
			      lambda: re.findall(r"^ *\d+\.  (\w+)", tool("r", "task-plan", "--name", "x", *says), re.M) == ["best", "next", "last"], 60.0)
			until(lambda: "the host with the wrong clock does not know that it is: %s" % ask(socks["best"], "get clock"),
			      lambda: "wrong" in ask(socks["best"], "get clock"), 60.0)
			tool("r", "task-add", "--name", "often", *says)
			begun = time.monotonic()
			until(lambda: "a: done every three minutes, it was done %r in %.0f s: %s" % (runs(), time.monotonic() - begun, tool("r", "task-list")),
			      lambda: len({n for n, _ in runs()}) >= 2, 260.0)
			said = runs()
			numbers = [n for n, _ in said]
			if max(numbers) > 3:
				raise failed("a: a run of a day to come was done: %r" % said)
			print("livecheck: a: done each three minutes, though the best of them has its clock two days on: %r" % said)
			if len(set(numbers)) != len(numbers):
				raise failed("b: a run was done twice: %r" % said)
			until(lambda: "b: what it said last is not told: %s" % tool("last", "task-list"),
			      lambda: "copied caf?" in tool("last", "task-list"), 30.0)
			print("livecheck: b: each once, though its last line is no clean text")
			if not [k for n, k in said if k == "best"]:
				raise failed("c: the host with the wrong clock never did it: %r" % said)
			print("livecheck: c: and the best of them did it, by the others' time")
			# d: THE NEWEST WORD ON A SONG STANDS, sec 2252, though the one before it is of a time to come.
			song = os.path.join(scratch, "song")
			with open(song, "wb") as f:
				f.write(os.urandom(3000))
			root = ask(socks["best"], "put file " + song).split()[1][:64]
			expect(socks["best"], "best", "add catalog %s kind audio/mpeg" % root, "ok")
			expect(socks["best"], "best", "set tag %s title Wrong" % root, "ok")

			def titles(k):
				return [line for line in tool(k, "music-list").splitlines() if root in line]

			def says_all(title):
				until(lambda: "d: %r is not what each says of the song: %r" % (title, [titles(k) for k in WHO]),
				      lambda: all(any(" %s  " % title in line for line in titles(k)) for k in WHO), 90.0)
			says_all("Wrong")
			expect(socks["r"], "r", "set tag %s title Right" % root, "ok")
			says_all("Right")
			print("livecheck: d: a song's title put right stands over the one said by the clock that is ahead")
			return 0
		except (failed, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e)
			for k in started:
				print("livecheck: --- what %s decided" % k)
				for line in [x for x in started[k].log().splitlines() if "node/tasks" in x or "node/clock" in x][-14:]:
					print("livecheck:     %s" % line[:230])
			return 1
		finally:
			for w in workers:
				w.terminate()
			for w in workers:
				try:
					w.wait(10.0)
				except subprocess.TimeoutExpired:
					w.kill()
					w.wait()
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
