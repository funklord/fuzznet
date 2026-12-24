#!/usr/bin/env python3
"""Two hosts running as one: `make livecheck-faults`, sec 1967.

Two devices of one estate, the first backed up and then written to; the
first switched off and its backup restored on a fresh store, which catches
up and is heard; then the first switched on again beside it -- the walk
fuzzypickles took on "the day something goes wrong", where both went on as
one and nothing said there were two.

    a  the restore alone, as it should be: caught up and written to for
       twice the time a second line is judged in, and no alarm on either
    b  the old one on again, both written to: each of the three lists an
       alarm that two devices run as that host, and goes on listing it --
       the old one as its own stream stops at a fork, the restored one and
       the second as it is raised in the restored one's name
    c  the old one switched off: the restored one writes on, and no alarm of
       it stands once the hold has passed (FZN_TUNE_TWIN_HOLD_MS)

Run against the faults build, with FZN_TUNE_TWIN_APART_MS set as the
Makefile sets it, so the minutes between meetings are seconds. Against a
daemon that never says it, b times out; against one that never clears it, c.

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
import live_identity  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 480.0


def twin_alarms(sock, host):
	"""The alarms of `sock` that say two devices run as `host`, as lines."""
	got = ask(sock, "list alarm 0")
	return [l for l in got.split()[4:] if (",fzn.twin.%s," % host[:16]) in l]


def main(argv):
	if len(argv) != 2:
		print("usage: live_twin.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not os.environ.get("FZN_TUNE_TWIN_APART_MS"):
		print("live_twin.py: set FZN_TUNE_TWIN_APART_MS as the Makefile does", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = [os.path.join(scratch, n) for n in ("old", "other", "restored")]
		socks = [os.path.join(sock_dir, n) for n in ("old", "other", "restored")]
		for p in dirs:
			os.mkdir(p)
		span = ["--udp-port=span"]
		old = other = again = None
		try:
			command(run, ["--fuzznet-dir=" + dirs[0], "--new-root"], None)
			old = daemon(run, "old1", dirs[0], socks[0], extra=span)
			other = daemon(run, "other", dirs[1], socks[1], extra=span)
			mine = ask(socks[0], "get identity").split()[1]
			live_identity.expect_join(socks[:2])
			live_identity.write(socks[0], "x/before", "1")
			live_identity.holds(socks[1], "x/before", "1", "fixture: the second never heard the first")
			file = os.path.join(scratch, "old.fzb")
			if not ask(socks[0], "put backup-file %s correct%%20horse" % file).startswith("ok "):
				raise failed("fixture: no backup")
			live_identity.write(socks[0], "x/after", "2")
			live_identity.holds(socks[1], "x/after", "2", "fixture: the second never heard what came after")
			old.stop()
			again = daemon(run, "restored", dirs[2], socks[2], extra=span)
			live_identity.restored(socks[2], file, mine, "fixture")
			end = time.monotonic() + 90.0
			while ask(socks[2], "set setting estate x/restored 3") != "ok":
				if time.monotonic() > end:
					raise failed("fixture: the restored device never took a write")
				time.sleep(0.5)
			live_identity.holds(socks[1], "x/restored", "3", "fixture: the restored device is not heard")

			# a: the restore alone, past twice the time a second line is judged in.
			apart = int(os.environ["FZN_TUNE_TWIN_APART_MS"]) / 1000.0
			end = time.monotonic() + 2.0 * apart + 15.0
			i = 0
			while time.monotonic() < end:
				live_identity.write(socks[2], "x/alone%d" % i, "%d" % i)
				i += 1
				for who, sock in (("restored", socks[2]), ("second", socks[1])):
					if twin_alarms(sock, mine):
						raise failed("a: a restore alone is said to be two devices, on the %s: %r"
						             % (who, twin_alarms(sock, mine)))
				time.sleep(5.0)
			print("livecheck: a: restored with the old device off, no alarm in %.0f s" % (2.0 * apart + 15.0))

			# b: the old one on again, and both written to.
			old = daemon(run, "old2", dirs[0], socks[0], extra=span)
			began = time.monotonic()
			end = began + 200.0
			i, said, lines = 0, {}, {}
			while len(said) < 3:
				if time.monotonic() > end:
					raise failed("b: two devices run as one and only %s say so, after %.0f s"
					             % (sorted(said) or "none", time.monotonic() - began))
				for who, sock in (("old", socks[0]), ("restored", socks[2])):
					got = ask(sock, "set setting estate x/%s%d %d" % (who, i, i))
					if got != "ok":
						raise failed("b: the %s one would not write: %r" % (who, got))
				i += 1
				for who, sock in (("old", socks[0]), ("restored", socks[2]), ("second", socks[1])):
					rows = twin_alarms(sock, mine)
					if who not in said and rows:
						said[who] = time.monotonic() - began
						lines[who] = rows
				time.sleep(5.0)
			# AND STANDS, on each: an alarm one copy clears as the other raises
			# it again is listed now and then, and read by nobody.
			end = time.monotonic() + 30.0
			while time.monotonic() < end:
				for who, sock in (("old", socks[0]), ("restored", socks[2])):
					live_identity.write(sock, "x/%s%d" % (who, i), "%d" % i)
				i += 1
				for who, sock in (("old", socks[0]), ("restored", socks[2]), ("second", socks[1])):
					if not twin_alarms(sock, mine):
						raise failed("b: the alarm said on the %s comes and goes" % who)
				time.sleep(2.5)
			line = lines["restored"][0]
			if ",error," not in line or "switch%20one%20off" not in line:
				raise failed("b: the alarm does not say what to do: %r" % line)
			print("livecheck: b: the old device on beside the restored one, said on both and the second "
			      "(%s)" % ", ".join("%s %.0f s" % (w, s) for w, s in sorted(said.items())))

			# c: the old one off again, and the alarm gone once nothing is met.
			old.stop()
			began = time.monotonic()
			end = began + 120.0
			while twin_alarms(socks[2], mine) or twin_alarms(socks[1], mine):
				if time.monotonic() > end:
					raise failed("c: the old device off, the alarm still stands")
				live_identity.write(socks[2], "x/alone", "%d" % int(time.monotonic()))
				time.sleep(5.0)
			cleared = time.monotonic() - began
			# AND STAYS SO: a clear that is one copy's word against the other's
			# comes back at the next round.
			end = time.monotonic() + 20.0
			while time.monotonic() < end:
				if twin_alarms(socks[2], mine) or twin_alarms(socks[1], mine):
					raise failed("c: the alarm cleared and came back")
				time.sleep(2.0)
			print("livecheck: c: the old device off, the alarm cleared in %.0f s and stayed so" % cleared)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in (old, other, again):
				if d:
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
	print("livecheck: two hosts running as one were said")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
