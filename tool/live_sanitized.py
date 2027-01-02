#!/usr/bin/env python3
"""Every live script over sanitized programs: `make livecheck-san`, secs 889 and 2317.

    python3 tool/live_sanitized.py BUILD_DIR [JOBS]

`make sancheck` runs the suite under ASan and UBSan and no live script, so
what only a running node reaches was not reached: fuzzypickles found a read
of freed memory and a table of uninitialised rows that way. Here each script
runs over a sanitized daemon.

ALL OF THEM, as `make livecheck-all` has them from the recipes. Until sec 2317
this had a list of its own, 31 of 237, and an answer printed past its end
went unseen for twenty days, its script not being one of them.

ONLY A REPORT FAILS. A sanitized daemon is several times slower, takes ten
times the memory and will not run under faketime, so some scripts end before
what they hold; each is named, with why, and what it did not reach is not
claimed. A script that passed beside a report fails all the same.

REPORTS ARE READ FROM STANDARD ERROR: each daemon is started by a few lines
of shell that copy it to a file. The runtimes' own `log_path` held the last
line of a report and no more, gcc's two libraries each having its own idea
of it. That covers leaks: SIGTERM stops a serving daemon cleanly (sec 897),
so LeakSanitizer runs at its exit; one a script KILLs says nothing of them.

BOUNDED: each command is its recipe's `timeout`, and no more than JOBS run.

Exit 0 when nothing was reported, 1 otherwise, or when nothing ran.
"""

import fcntl
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_all  # noqa: E402

REPORT = re.compile(r"(ERROR: (?:Address|Leak)Sanitizer|runtime error: ).*")
WRAPPER = """#!/bin/bash
# Made by tool/live_sanitized.py: the program, its standard error copied where a report is read.
# What copies it outlives a signal to them both, as a leak is told of after one, and holds a
# lock until it has copied all.
exec 9> "$FZN_SAN_LOGS/$FZN_SAN_NAME.$$.open"
flock -s 9
exec %s "$@" 2> >(trap '' TERM INT HUP; exec tee -a "$FZN_SAN_LOGS/$FZN_SAN_NAME.$$" >&2) 9>&-
"""
PROGRAMS = ("fuzznetd", "faults/fuzznetd")


def copied(logs):
	"""Waited for, 20 s at most: that what the daemons said is all in the files."""
	end = time.monotonic() + 20.0
	for path in glob.glob(os.path.join(logs, "*.open")):
		with open(path) as f:
			while time.monotonic() < end:
				try:
					fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
					break
				except OSError:
					time.sleep(0.05)


def reports(logs):
	"""Each file that holds a report, and the report from its first line."""
	copied(logs)
	found = []
	for path in sorted(glob.glob(os.path.join(logs, "*"))):
		with open(path, errors="replace") as f:
			said = f.read()
		m = REPORT.search(said)
		if m:
			found.append((os.path.basename(path), said[m.start():]))
	return found


def reports_seen(wrapped, logs, env):
	"""Whether a fault of each kind made on purpose is seen by what reads a
	daemon's, sec 2128: a run that could see none would pass."""
	for fault in ("null", "past"):
		subprocess.run([wrapped, fault], env=dict(env, FZN_SAN_NAME=fault), timeout=60,
		               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
		if not reports(logs):
			print("livecheck: FAILED -- a fault made on purpose, %s, was not seen, so a daemon's would not be" % fault)
			return False
		for path in glob.glob(os.path.join(logs, "*")):
			os.unlink(path)
	return True


def wrap(at, program):
	with open(at, "w") as f:
		f.write(WRAPPER % program)
	os.chmod(at, 0o755)


def main(argv):
	if len(argv) not in (2, 3) or argv[1][:1] == "/" or (len(argv) == 3 and not argv[2].isdigit()):
		print("usage: live_sanitized.py BUILD_DIR [JOBS], BUILD_DIR relative and sanitized", file=sys.stderr)
		return 2
	build = argv[1]
	jobs = max(1, int(argv[2])) if len(argv) == 3 else max(1, min(4, (os.cpu_count() or 1) // 6))
	wrapped = build + "/live-wrapped"
	if os.path.isdir(wrapped):
		shutil.rmtree(wrapped)
	os.makedirs(wrapped + "/faults")
	for name in PROGRAMS:
		program = os.path.abspath(os.path.join(build, name))
		if not os.access(program, os.X_OK):
			print("live_sanitized: no program at %s" % program, file=sys.stderr)
			return 2
		wrap(os.path.join(wrapped, name), program)
	wrap(wrapped + "/san_control", os.path.abspath(build + "/tool/san_control"))
	# THE OTHER PROGRAMS OF THE BUILD, where the recipes look for them.
	for name in ("fuzznet", "fuzznet-bridge", "fuzznet-duplicates", "node", "device", "tool", "local", "faults/node"):
		if os.path.exists(os.path.join(build, name)):
			os.symlink(os.path.abspath(os.path.join(build, name)), os.path.join(wrapped, name))
	waiting = live_all.commands(os.environ.get("MAKE", "make"), wrapped)
	total, short, lock = len(waiting), [], threading.Lock()
	with tempfile.TemporaryDirectory(prefix="fzn-san.") as logs:
		env = dict(os.environ, FZN_SAN_LOGS=logs, ASAN_OPTIONS="detect_leaks=1", UBSAN_OPTIONS="print_stacktrace=1")
		if not reports_seen(os.path.abspath(wrapped + "/san_control"), logs, env):
			return 1
		print("livecheck: %d live scripts over sanitized programs, %d at a time" % (total, jobs), flush=True)

		def worker():
			while True:
				with lock:
					if not waiting:
						return
					line, _, name = waiting.pop(0)
				r = subprocess.run(line, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
				                   stderr=subprocess.STDOUT, env=dict(env, FZN_SAN_NAME=name))
				said = r.stdout.decode(errors="replace")
				with lock:
					print("livecheck: sanitized: %-24s %s" % (name, live_all.word(r.returncode, said).replace("FAILED", "ended early")),
					      flush=True)
					if r.returncode:
						short.append((name, live_all.why_failed(said)[:200]))

		threads = [threading.Thread(target=worker) for _ in range(jobs)]
		for t in threads:
			t.start()
		for t in threads:
			t.join()
		found = reports(logs)
	shutil.rmtree(wrapped)
	for name, why in short:
		print("livecheck: %s ended early: %s" % (name, why))
	for name, said in found[:12]:
		print("livecheck: --- %s\n%s" % (name, said[:3000]))
	if not total or len(short) == total:
		print("livecheck: FAILED -- no script ran to its end")
		return 1
	if found:
		print("livecheck: FAILED -- %d report(s): %s" % (len(found), ", ".join(sorted({n.split(".")[0] for n, _ in found}))))
		return 1
	print("livecheck: %d live scripts over sanitized programs, %d of them to their end, and no report" % (total, total - len(short)))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
