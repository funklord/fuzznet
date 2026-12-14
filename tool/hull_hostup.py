#!/usr/bin/env python3
"""A machine held up by what needs it and switched off when idle, on hull:
sec 1815's end-to-end test, a real power-off and a real wake.

    hull_hostup.py [FUZZNETD]

Two hull machines (qemu vms, the host's own root as their source) on one
segment, 10.9.0.0/24, each running `tool/hull_node.py` in its role:

    holder  H at .10, the estate's root, serving on 7000
    target  T at .20, a member; `(wake lan rtc)`, so powered off it is held
            `off` and powered on by a magic packet for its NIC or by its
            clock's alarm. Its store is in the shared volume, so each
            power-on starts the same node again.

T names how it is woken (`host/wake lan MAC 10.9.0.255:9`) and its idle
time, 60 s, the least; its `--switch-off=` sets its clock's alarm from
FZN_HOSTUP_NEXT and runs `poweroff -f`.

PASSES WHEN:
- started by hand, T stays on past its idle time, as a machine a person
  switched on does (sec 1827); turned off by H, nothing holding it, it
  switches itself off (hull: `off`);
- H holds it, and T, silent, is powered on by H's magic packet;
- T says no more how it is woken; H lets go and holds it from four minutes
  ahead; T switches off with its clock's alarm set for that hold, and is
  powered on by it -- no member able to wake it.

hull is `$HULL`, else `hull` on the PATH; it must have `(wake lan rtc)`
(hull 0.90-010). FUZZNETD should be the faults build, so H finds T silent
in 5 s (`FZN_TUNE_WAKE_SILENT_MS`).

BOUNDED FROM INSIDE: every role has its own deadline; each `hull run` is in
its own process group under a timeout; the host's deadline stops them all,
by SIGTERM and then SIGKILL; and nothing named for this run is left running.

Exit 0 on a pass, 1 on a failure, 2 when hull is not there to run it.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
TOOL = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOL)
from hull_nat import stop_stragglers  # noqa: E402

ROOT = os.path.dirname(TOOL)
DEADLINE_S = 1000.0
ROLE_S = 900


def spec(conf, name, run_id, volume, role, fuzznetd, opts, wake):
	args = " ".join('"%s"' % a for a in [os.path.join(TOOL, "hull_node.py"), role, "/vol",
	                                     fuzznetd, "DEADLINE=%d" % ROLE_S] + opts)
	with open(conf, "w") as f:
		f.write('(machine (source "dir:/") (backend vm) (mutable overlay) (memory "1G") (hostname "%s")\n'
		        '\t(segments "lan-%s")%s\n'
		        '\t(volumes (volume (host "%s") (guest "/vol")))\n'
		        '\t(command "/usr/bin/python3" %s))\n'
		        % (name, run_id, " (wake lan rtc)" if wake else "", volume, args))


def main(argv):
	# A SIGTERM AS AN EXIT, so the machines are stopped and the scratch goes:
	# by default it ends Python with no `finally` run, and both machines were
	# left up, one of them off, when a run was stopped by hand.
	signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
	hull = os.environ.get("HULL") or shutil.which("hull")
	if not hull or not os.access(hull, os.X_OK):
		print("hull_hostup: SKIPPED -- no hull on the PATH: install the hull package "
		      "(a developer's build: HULL=PATH)")
		return 2
	fuzznetd = os.path.abspath(argv[1] if len(argv) > 1 else os.path.join(ROOT, "faults", "fuzznetd"))
	run_id = "fzh%d" % os.getpid()
	until = time.monotonic() + DEADLINE_S
	procs = []
	seen = {}
	with tempfile.TemporaryDirectory(prefix="fzn-hull.") as scratch:
		volume = os.path.join(scratch, "vol")
		os.mkdir(volume)
		plan = [
			("holder", ["ADDR=10.9.0.10/24", "PORT=7000", "FZN_TUNE_WAKE_SILENT_MS=5000"], False),
			# HULL_HOSTUP_CLIENT=1: the target serves no socket, as a phone,
			# heard by its holder only through its own frames (sec 1826).
			("target", ["ADDR=10.9.0.20/24", "ROOT_ADDR=10.9.0.10:7000", "BROADCAST=10.9.0.255"]
			 + ([] if os.environ.get("HULL_HOSTUP_CLIENT") == "1" else ["PORT=7001"]),
			 True),
		]
		try:
			for role, opts, wake in plan:
				conf = os.path.join(scratch, role + ".conf")
				spec(conf, "%s-%s" % (role, run_id), run_id, volume, role, fuzznetd, opts, wake)
				out = open(os.path.join(scratch, role + ".out"), "w")
				env = dict(os.environ)
				env["HULL_CORE_IDLE"] = "1"
				procs.append((role, out, subprocess.Popen(
					["timeout", str(int(DEADLINE_S)), hull, "run", "-f", conf], cwd=scratch,
					stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True)))
			# THE HOLDER'S VERDICT, or the target's failure, whichever first.
			while time.monotonic() < until:
				for role in ("holder", "target"):
					path = os.path.join(volume, role + ".json")
					if role not in seen and os.path.exists(path):
						with open(path) as f:
							seen[role] = json.load(f)
				if "holder" in seen or ("target" in seen and not seen["target"].get("ok")):
					break
				time.sleep(1.0)
			open(os.path.join(volume, "stop"), "w").close()
			# THE TARGET'S OWN WORD after the stop, from its last boot.
			wait = time.monotonic() + 30.0
			while "target" not in seen and time.monotonic() < wait:
				path = os.path.join(volume, "target.json")
				if os.path.exists(path):
					with open(path) as f:
						seen["target"] = json.load(f)
				time.sleep(0.5)
			boots = sorted(n for n in os.listdir(volume) if n.startswith(("boot.", "off.")))
			for _, _, p in procs:
				try:
					p.wait(timeout=60)
				except subprocess.TimeoutExpired:
					pass
		finally:
			# THE MACHINES STOPPED BY NAME: killing `hull run` leaves a machine
			# the core keeps -- one off, one running, after a stopped run.
			for role, _, _ in plan:
				subprocess.run(["timeout", "60", hull, "stop", "%s-%s" % (role, run_id)],
				               capture_output=True)
			for _, out, p in procs:
				if p.poll() is None:
					os.killpg(p.pid, signal.SIGTERM)
					try:
						p.wait(timeout=20)
					except subprocess.TimeoutExpired:
						os.killpg(p.pid, signal.SIGKILL)
						p.wait()
				out.close()
			strays = stop_stragglers(scratch)
		said = {role: open(os.path.join(scratch, role + ".out")).read()[-1500:] for role, _, _ in plan}
		logs = {}
		for role in ("holder", "target"):
			path = os.path.join(volume, role + ".log")
			if os.path.exists(path):
				with open(path, errors="replace") as f:
					logs[role] = [l for l in f.read().splitlines() if "hostup" in l][-12:]
	bad = []
	for role, _, _ in plan:
		s = seen.get(role)
		if not s:
			bad.append("%s wrote nothing; it said:\n%s" % (role, said[role]))
		elif not s.get("ok"):
			bad.append("%s failed: %s" % (role, s.get("why")))
	h = seen.get("holder", {})
	print("hull_hostup: marks in the volume: %s" % " ".join(boots))
	for k in ("off_asked_s", "woke_lan_s", "scheduled_at", "woke_clock_late_s"):
		if k in h:
			print("hull_hostup: %s = %s" % (k, h[k]))
	if not bad and not (-60 <= h.get("woke_clock_late_s", -999) <= 120):
		bad.append("the target's clock woke it %r s from its hold's start" % h.get("woke_clock_late_s"))
	left = [l for l in subprocess.run(["ps", "-eo", "args="], capture_output=True,
	                                  text=True).stdout.splitlines() if run_id in l]
	if left:
		bad.append("left running: %r" % left)
	if strays:
		bad.append("left running in its scratch, now stopped: %r" % strays)
	if bad:
		for b in bad:
			print("hull_hostup: FAILED -- " + b)
		for role, lines in logs.items():
			for l in lines:
				print("hull_hostup: %s: %s" % (role, l))
		return 1
	print("hull_hostup: the target, switched on by hand, stayed on until turned off; was woken by a "
	      "magic packet when held, and by its own clock for a hold ahead")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
