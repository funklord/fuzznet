#!/usr/bin/env python3
"""Work any host could do, done once by the best of them: sec 2212.

Five hosts of one estate over loopback, on three of which `fuzznet task-run` offers one
operation, each with a disk of another size said by `fact-set`. What the command does is add a
line to a file all share as it begins and one as it ends, so how often and by whom is counted
there and nowhere else.

    a  a task that says nothing is told every word it lacks; `task-plan` names the hosts best
       first, and of those that may not says why
    b  stated on a host that cannot do it: done once, by the one with the largest disk, its
       arguments whole; stated again elsewhere in the same words it is done no more, and
       `task-again` has it done once more; and a script is told how it stands, and does not
       begin anew what is under way
    c  a command that fails there is done by the next best at once
    d  one that says it can never be done is tried once, and an alarm of one host says so
    e  the best, killed with its program at the work, is silent: the next best takes over once
       `alive` is over and not before, and the first, back, does not do it again
    f  the same of a task that may never be done by two at once, agreed on by most voters
    g  dropped while it is at work: the command is stopped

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
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0

WHO = ["r", "small", "large", "middle", "none"]
DISK = {"small": 100, "middle": 500, "large": 900}
WORK = """#!/bin/sh
# WORK SHARED HOW SECONDS WORDS...
f=$1 me=$2 how=$FZN_TASK; shift 2
echo "$FZN_TASK $me begins $1" >> "$f"
trap 'echo "$FZN_TASK $me stopped" >> "$f"; exit 1' TERM
case $how in
fails) [ $me = large ] && { echo "no room here"; exit 1; } ;;
never) echo "no such volume"; exit 64 ;;
dies*|dropped) n=0; while [ $n -lt ${2:-0} ]; do sleep 0.2; n=$((n+1)); done ;;
esac
echo "$FZN_TASK $me ends" >> "$f"
echo "all of $1"
"""


def main(argv):
	if len(argv) != 3:
		print("usage: live_tasks.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])
	# STOPPED FROM OUTSIDE, it stops what it started, as at its end.
	signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update({"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_ALARMS_EVERY_MS": "2000", "FZN_TUNE_SPEAK_STEP_MS": "20000",
	                   "FZN_TUNE_TASK_HOSTS_MS": "1000", "FZN_TUNE_ALARM_GRACE_MS": "20000"})
	base = free_slot(36000, 64, 30, len(WHO))
	port = {k: base + i for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, workers, keys = {}, {}, {}
		shared, work = os.path.join(scratch, "shared"), os.path.join(scratch, "work.sh")
		with open(work, "w") as f:
			f.write(WORK)
		os.chmod(work, 0o755)
		open(shared, "w").close()

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
			started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)

		def offer(k):
			log = open(os.path.join(scratch, k + ".worker"), "a")
			workers[k] = subprocess.Popen([cli, "task-run", "--node-socket", socks[k], "--name", "backup", "--", "/bin/sh", work, shared, k],
			                              stdout=log, stderr=log, start_new_session=True)
			log.close()

		def tool(k, *args, **kw):
			"""What a command says, and how it ended."""
			i = args.index("--") if "--" in args else len(args)
			argv = [cli, args[0], "--node-socket", socks[k]] + list(args[1:i]) + list(args[i:])
			p = subprocess.run(argv, capture_output=True, text=True, timeout=20)
			if p.returncode != kw.get("rc", 0):
				raise failed("%s: %s exited with %d: %s%s" % (k, " ".join(args), p.returncode, p.stdout, p.stderr))
			return p.stdout + p.stderr

		def done(task):
			with open(shared) as f:
				return [line.split(None, 1)[1].strip() for line in f if line.startswith(task + " ")]

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def says(twice="harmless", *more):
			return ["--", "do=backup", "needs=disk>=100", "best=most:disk", "wake=no", "until=never", "next=10s", "alive=3m",
			        "longest=1h", "twice=" + twice] + list(more)

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in WHO[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in WHO:
				up(k)
			for k in WHO:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
				expect(socks[k], k, "set setting host host/name %s" % k, "ok")
				keys[k] = ask(socks[k], "get identity").split()[1]
			for k, size in DISK.items():
				tool(k, "fact-set", "--name", "store", "--", "disk=%d" % size)
				offer(k)

			# WHAT fuzznet SAYS OF A HOST by itself.
			until(lambda: "a: how much is free is not said: %s" % tool("r", "fact-list"),
			      lambda: len(re.findall(r"\bfree=\d+", tool("r", "fact-list"))) == len(WHO), 60.0)

			# a: before anything is stated.
			said = tool("r", "task-add", "--name", "empty", rc=1)
			lacks = [w for w in ("do=", "needs=", "best=", "wake=", "until=", "next=", "alive=", "longest=", "twice=") if w not in said]
			if lacks:
				raise failed("a: a task that says nothing is not told that it lacks %s: %s" % (lacks, said))
			said = tool("r", "task-add", "--name", "typo", *says("harmless", "from=1798700000"), rc=1)
			if "is seconds, by its size" not in said:
				raise failed("a: what is wrong with a time in seconds is not said: %s" % said)
			said = tool("r", "task-plan", "--name", "night", *says("harmless", "every=1d", "from=02:00"))
			if not re.search(r"to be done from \d{4}-\d\d-\d\d 02:00", said):
				raise failed("a: from=02:00 is not told as the day it is: %s" % said)

			def planned():
				return re.findall(r"^ *(\d+)\.  (\w+)", tool("r", "task-plan", "--name", "x", *says()), re.M)
			until(lambda: "a: the plan is not the largest disk first: %r" % tool("r", "task-plan", "--name", "x", *says()),
			      lambda: [k for _, k in planned()] == ["large", "middle", "small"], 60.0)
			until(lambda: "a: why a host may not do it is not said: %s" % tool("r", "task-plan", "--name", "x", *says()),
			      lambda: "no  none: no program there offers backup" in tool("r", "task-plan", "--name", "x", *says()), 60.0)
			print("livecheck: a: all nine words asked for at once, and who would do it, best first")

			# b: once, by the best, its argument whole.
			tool("none", "task-add", "--name", "once", *says("harmless", "with=the whole 100% of it", "with=0"))
			until(lambda: "b: it was not done: %r, %s" % (done("once"), tool("r", "task-list")),
			      lambda: "large ends" in done("once"), 40.0)
			tool("r", "task-add", "--name", "once", *says("harmless", "with=the whole 100% of it", "with=0"))
			until("b: that it is done is not known everywhere, nor what was said of it",
			      lambda: all("done by large" in tool(k, "task-list") and "said: all of the whole 100% of it" in tool(k, "task-list")
			                  for k in ("r", "none", "small")), 40.0)
			time.sleep(15.0)
			if done("once") != ["large begins the whole 100% of it", "large ends"]:
				raise failed("b: not done once, by the best, with its argument whole: %r" % done("once"))
			if not re.match(r"done host=[0-9a-f]{64} since=\d+ next=0 run=1 turn=1 ", tool("r", "task-state", "--name", "once")):
				raise failed("b: a script is not told that it is done: %s" % tool("r", "task-state", "--name", "once"))
			free = tool("r", "fact-list", "--name", "free").split("\n")[:-1]
			if len(free) != len(WHO) or not all(re.fullmatch(r"[0-9a-f]{64} \d+", l) for l in free):
				raise failed("b: one fact of each host is not a line each: %r" % free)
			tool("small", "task-again", "--name", "once")
			# AT ONCE AGAIN, as an hourly cron does: left alone, sec 2242.
			said = tool("small", "task-again", "--name", "once", "--", "unless=under-way")
			if said != "under way already\n":
				raise failed("b: due already, it was begun anew: %s" % said)
			until("b: stated again, it was not done again", lambda: done("once").count("large ends") == 2, 40.0)
			print("livecheck: b: done once, by the best; again when stated again")

			# c, d: a failure there, and one everywhere.
			# The best is known to be free by all of them first: one at as many as it does at once is passed over.
			until("c: that the best is free is not known everywhere",
			      lambda: all("done by large" in tool(k, "task-list") for k in WHO if k != "large"), 40.0)
			tool("r", "task-add", "--name", "fails", *says("harmless", "with=x"))
			until(lambda: "c: the next best did not do what the best could not: %r" % done("fails"),
			      lambda: "middle ends" in done("fails"), 60.0)
			if [w for w in done("fails") if "begins" in w] != ["large begins x", "middle begins x"]:
				raise failed("c: tried by others than the best and then the next: %r" % done("fails"))
			print("livecheck: c: failed on the best, done by the next")
			tool("r", "task-add", "--name", "never", *says("harmless", "with=x"))
			until("d: that it can never be done is no alarm", lambda: "fzn.task.never" in ask(socks["r"], "list alarm"), 90.0)
			time.sleep(6.0)
			alarms = ask(socks["r"], "list alarm").count("fzn.task.never")
			if alarms != 1 or len(done("never")) != 1:
				raise failed("d: tried %d time(s), an alarm of %d host(s)" % (len(done("never")), alarms))
			tool("r", "task-drop", "--name", "never")
			until("d: dropped, it is an alarm yet", lambda: "fzn.task.never" not in ask(socks["r"], "list alarm"), 90.0)
			print("livecheck: d: can never be done: tried once, one alarm, gone with the task")

			# g: dropped at work.
			tool("r", "task-add", "--name", "dropped", *says("harmless", "with=x", "with=9999"))
			until("g: it was not begun", lambda: done("dropped") == ["large begins x"], 60.0)
			tool("r", "task-drop", "--name", "dropped")
			until("g: dropped, its command goes on", lambda: "large stopped" in done("dropped"), 60.0)
			print("livecheck: g: dropped at work: its command is stopped")

			# h: after another, sec 2226: not while that is being done, and once each time it was.
			tool("r", "task-add", "--name", "copy", *says("harmless", "with=x", "with=20"))
			tool("none", "task-list")
			until("h: what it comes after is not known where it is stated",
			      lambda: "copy: " in tool("small", "task-list"), 30.0)
			tool("small", "task-add", "--name", "check", *says("harmless", "with=y", "after=copy"))
			until(lambda: "h: that it waits for the other is not said everywhere: %s" % tool("r", "task-list"),
			      lambda: "check: to be done once copy has been" in tool("r", "task-list") or done("check"), 30.0)
			if done("check") and "large ends" not in done("copy"):
				raise failed("h: begun before the other was done: %r %r" % (done("copy"), done("check")))
			until(lambda: "h: the other done, it was not: %r %r %s" % (done("copy"), done("check"), tool("r", "task-list")),
			      lambda: any("ends" in w for w in done("check")), 90.0)
			time.sleep(12.0)
			if len([w for w in done("check") if "begins" in w]) != 1:
				raise failed("h: not done once: %r" % done("check"))
			tool("r", "task-again", "--name", "copy")
			until(lambda: "h: the other done again, it was not: %r %r" % (done("copy"), done("check")),
			      lambda: len([w for w in done("check") if "ends" in w]) == 2, 120.0)
			if len([w for w in done("copy") if "ends" in w]) != 2:
				raise failed("h: done again before the other was: %r %r" % (done("copy"), done("check")))
			print("livecheck: h: done after another, once each time that was")

			# e, f: the best killed at it. A host does one at a time: the second goes to the middle one.
			tool("r", "task-add", "--name", "dies", *says("harmless", "with=x", "with=200"))
			until("e: it was not begun", lambda: done("dies") == ["large begins x"], 60.0)
			tool("r", "task-add", "--name", "dies-harmful", *says("harmful", "with=x", "with=200"))
			until(lambda: "f: it was not begun once most agreed: %r %s" % (done("dies-harmful"), tool("r", "task-list")),
			      lambda: done("dies-harmful") == ["middle begins x"], 60.0)
			gone = time.monotonic()
			for k in ("large", "middle"):
				os.killpg(workers[k].pid, signal.SIGKILL)
				workers.pop(k).wait()
				os.killpg(started[k].proc.pid, signal.SIGKILL)
				started[k].stop()
			until(lambda: "e: the next best never took over: %r %s" % (done("dies"), tool("r", "task-list")),
			      lambda: "small begins x" in done("dies"), 260.0)
			took = time.monotonic() - gone
			if took < 100.0:
				raise failed("e: taken over after %.0f s, sooner than a host may be silent" % took)
			for k in ("large", "middle"):
				up(k)
				until("e: %s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
				offer(k)
			until(lambda: "f: it was never done after the first died: %r %s" % (done("dies-harmful"), tool("r", "task-list")),
			      lambda: any("ends" in w for w in done("dies-harmful")), 120.0)
			until("e: it was never done", lambda: "small ends" in done("dies"), 60.0)
			time.sleep(12.0)
			for task in ("dies", "dies-harmful"):
				if len([w for w in done(task) if "ends" in w]) != 1 or len([w for w in done(task) if "begins" in w]) != 2:
					raise failed("e, f: not begun twice and done once: %r" % done(task))
			print("livecheck: e, f: two killed at the work: the next had it after %.0f s, once" % took)
		except (failed, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith((".err", ".worker")):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			for k in started:
				said = [line for line in started[k].log().splitlines() if "node/tasks" in line][-14:]
				print("livecheck: --- what %s decided" % k)
				for line in said:
					print("livecheck:     %s" % line[:230])
			return 1
		finally:
			for w in workers.values():
				w.terminate()
			for w in workers.values():
				try:
					w.wait(15)
				except subprocess.TimeoutExpired:
					os.killpg(w.pid, signal.SIGKILL)
			for d in started.values():
				d.stop()
	print("livecheck: tasks: done once by the best host, and by the next where it fails")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
