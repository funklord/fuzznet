#!/usr/bin/env python3
"""Every live script once, several at a time: `make livecheck-all`, sec 1849.

`make livecheck` runs them one after another and stops at the first that fails,
which is hours and one answer, so nobody ran it whole and three were failing
(sec 1848). This runs each command its recipes hold, past failures, and
says at the end which failed, each with the end of what it printed.

THE RECIPES STAY THE ONE LIST: asked of `make -n`, which runs nothing. A
script's own ports and folders are its own, so several run side by side; what
fails beside others and passes alone is tried again by itself at the end, and
said to have been.

BOUNDED: each command is its recipe's `timeout`, and no more than JOBS run.

Exit 0 when all passed, 1 when one failed twice or none was found.
"""

import os
import re
import subprocess
import sys
import threading
import time

# WITH THE VARIABLES BEFORE IT, sec 2128: without them four scripts ran here with
# no knob their recipe sets, live_twin and the freed tables of live_groups among them.
COMMAND = re.compile(r"(?:[A-Z][A-Z0-9_]*=[^\s;&|]* +)*timeout (\d+) python3 tool/(live_[a-z_]+)\.py[^|;&\\\n]*")
SAID = 1200


def commands(make, build_dir):
	"""Each live command of the recipes, once, its bound and its name."""
	out = subprocess.run([make, "-n", "--no-print-directory", "BUILD_DIR=" + build_dir, "livecheck", "livecheck-faults"],
	                     capture_output=True, text=True, timeout=300).stdout
	return commands_in(out)


def commands_in(out):
	"""The live commands of a dry run's text, the longest bound first."""
	found = {}
	for m in COMMAND.finditer(out):
		found.setdefault(m.group(0).strip(), (int(m.group(1)), m.group(2)))
	# THE LONGEST FIRST, so the last to end is not begun last.
	return sorted(((line, bound, name) for line, (bound, name) in found.items()), key=lambda c: -c[1])


def run(line):
	"""One command: whether it passed, its seconds, and what it said."""
	began = time.monotonic()
	done = subprocess.run(line, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
	return done.returncode, time.monotonic() - began, done.stdout.decode(errors="replace")


def word(status, said):
	"""A script's result in a word: one that said it was SKIPPED tested
	nothing, and read `passed` until sec 2128 -- live_group_skew, in no
	time, on a machine without faketime."""
	return "FAILED" if status else "SKIPPED" if re.search(r"^livecheck: .*\bSKIPPED\b", said, re.M) else "passed"


def why_failed(said):
	"""The lines that say why, from anywhere in what it said: a script says
	FAILED and then its daemons' own lines, more of them than an end holds.
	One ending in a colon is why only with what follows it: `the daemon
	exited before listening:` was all that was kept of six in one run."""
	lines = said.splitlines()
	kept = []
	for i, x in enumerate(lines):
		if "FAILED" in x:
			kept += lines[i:i + 6] if x.rstrip().endswith(":") else [x]
	return " | ".join(kept or lines[-2:])[:1200]


def main(argv):
	if len(argv) not in (2, 3) or (len(argv) == 3 and not argv[2].isdigit()) or "/" == argv[1][:1]:
		print("usage: live_all.py BUILD_DIR [JOBS], BUILD_DIR relative", file=sys.stderr)
		return 2
	jobs = max(1, int(argv[2])) if len(argv) == 3 else max(1, min(4, (os.cpu_count() or 1) // 6))
	waiting = commands(os.environ.get("MAKE", "make"), argv[1])
	if not waiting:
		print("livecheck: FAILED -- the recipes hold no live script")
		return 1
	total = len(waiting)
	print("livecheck: %d live scripts, %d at a time" % (total, jobs), flush=True)
	lock, failed, skipped = threading.Lock(), [], []

	def worker():
		while True:
			with lock:
				if not waiting:
					return
				line, _, name = waiting.pop(0)
			status, took, said = run(line)
			with lock:
				said_so = word(status, said)
				print("livecheck: %-24s %s, %.0f s" % (name, said_so, took), flush=True)
				if said_so == "SKIPPED":
					skipped.append(name)
				if status:
					failed.append((line, name))
					# WHY, NOW: alone it passes as a rule, and then nobody knows.
					print("livecheck:     " + why_failed(said), flush=True)

	threads = [threading.Thread(target=worker) for _ in range(jobs)]
	for t in threads:
		t.start()
	for t in threads:
		t.join()
	# ALONE, what failed in company.
	twice = []
	for line, name in failed:
		status, took, said = run(line)
		print("livecheck: %-24s %s alone, %.0f s" % (name, "FAILED" if status else "passed", took), flush=True)
		if status:
			twice.append((line, name, why_failed(said) + "\n" + said[-SAID:]))
	for line, name, said in twice:
		print("livecheck: --- %s\n%s" % (line, said))
	print("livecheck: %d of %d passed%s%s%s"
	      % (total - len(twice) - len(skipped), total,
	         "; SKIPPED, whole or in part: " + ", ".join(skipped) if skipped else "",
	         "; failed beside others alone: " + ", ".join(n for _, n in failed if n not in [t[1] for t in twice])
	         if len(failed) > len(twice) else "",
	         "; FAILED: " + ", ".join(n for _, n, _ in twice) if twice else ""))
	return 1 if twice else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
