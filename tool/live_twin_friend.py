#!/usr/bin/env python3
"""Two hosts running as one, with a friend the only third: `make livecheck-faults`, sec 2064.

funk has one device, O, and a friend, B. O is backed up; O is lost -- switched
off here -- and funk restores the backup on a new device, R; then O is switched
on again beside it, as a thief who has it would. No device of funk's holds the
line the two fork against, so sec 1967's judging finds nothing: only B hears
both, as each shows B its own head and is shown the one shown before.

    a  the restore alone, as it should be: R caught up with B, written to, and
       B's line reaches it; for twice the time a second line is judged in, no
       alarm at B or at R
    b  O on again, both written to: B lists `fzn.contact.twin.` and the first
       16 hex of funk's key, R `fzn.twin.` of its own, and both go on listing
       it for 30 s; R's says what to do
    c  O switched off: both alarms gone once the hold has passed, and not back

Run against the faults build, with FZN_TUNE_TWIN_APART_MS and
FZN_TUNE_TWIN_HOLD_MS set as the Makefile sets them, so minutes are seconds.
Against a daemon that never says it, b times out; against one that never
clears it, c.

BOUNDED FROM INSIDE as live_twin.py is: one deadline, each daemon in its own
process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
import live_identity  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0
WHO = ("o", "r", "b")


def slow_ask(sock_path, line, within=60.0):
	"""`ask`, waiting up to `within` s: a backup's password hashing alone passed the 5 s `ask`
	waits on a machine at load 190, four runs in five."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(min(within, max(1.0, live_trim.DEADLINE - time.monotonic())))
	try:
		s.connect(sock_path)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf and len(buf) < 65536:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	finally:
		s.close()
	return buf.decode(errors="replace").strip()


def main(argv):
	if len(argv) != 2:
		print("usage: live_twin_friend.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not os.environ.get("FZN_TUNE_TWIN_APART_MS") or not os.environ.get("FZN_TUNE_TWIN_HOLD_MS"):
		print("live_twin_friend.py: set FZN_TUNE_TWIN_APART_MS and _HOLD_MS as the Makefile does",
		      file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(55100, 3, 30, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "twin-friend-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def down(who):
			started.pop(who).stop()

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.5)

		def twin(who, subject):
			"""The alarms `who` lists whose subject is `subject`, as lines."""
			return [l for l in said(who, "list alarm 0").split()[4:] if (",%s," % subject) in l]

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			for who in ("o", "b"):
				os.environ["FZN_MACHINE_ID"] = "twin-friend-" + who
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			funk = said("o", "get identity").split()[1]
			bob = said("b", "get identity").split()[1]
			mine, theirs = "fzn.twin." + funk[:16], "fzn.contact.twin." + funk[:16]
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("b", "get card bob").split(" ", 1)[1])
			does("o", "add contact bob " + path)
			until("fixture: funk's request never reached B", lambda: funk in said("b", "list request"), 60.0)
			does("b", "grant request %s funk" % funk)
			until("fixture: B never kept O as funk's", lambda: funk in said("b", "list device funk"), 180.0)
			does("o", "add message %s out %s before" % (bob, "01" * 16))
			until("fixture: O's line never reached B", lambda: "before" in said("b", "list message " + funk), 120.0)
			file = os.path.join(scratch, "o.fzb")
			if not slow_ask(socks["o"], "put backup-file %s correct%%20horse" % file).startswith("ok "):
				raise failed("fixture: no backup")
			live_identity.write(socks["o"], "x/after", "2")
			# O LOST: switched off, and its backup restored on a device nobody has used.
			down("o")
			up("r")
			if not slow_ask(socks["r"], "put restore %s correct%%20horse" % file).startswith("ok "):
				raise failed("fixture: the restore was refused")
			until("fixture: restored, R is not funk's device", lambda: funk in said("r", "get identity"), 60.0)
			until("fixture: the restored device took no address",
			      lambda: said("r", "set setting host net/address 127.0.0.1 " + port["r"]) == "ok", 60.0)
			does("b", "add message %s out %s to_restored" % (funk, "02" * 16))
			until("fixture: B's line never reached R", lambda: "to_restored" in said("r", "list message " + bob), 180.0)

			# a: THE RESTORE ALONE, past twice the time a second line is judged in.
			apart = int(os.environ["FZN_TUNE_TWIN_APART_MS"]) / 1000.0
			hold = int(os.environ["FZN_TUNE_TWIN_HOLD_MS"]) / 1000.0
			end = time.monotonic() + 2.0 * apart + 15.0
			i = 0
			while time.monotonic() < end:
				live_identity.write(socks["r"], "x/alone%d" % i, "%d" % i)
				i += 1
				if twin("b", theirs) or twin("r", mine):
					raise failed("a: a restore alone is said to be two devices: B %r, R %r"
					             % (twin("b", theirs), twin("r", mine)))
				time.sleep(5.0)
			print("livecheck: a: restored with the old device off, no alarm in %.0f s" % (2.0 * apart + 15.0))

			# b: O ON AGAIN beside it, and both written to.
			up("o")
			began = time.monotonic()
			end = began + 300.0
			when = {}
			while len(when) < 2:
				if time.monotonic() > end:
					raise failed("b: two devices run as funk's only one, and only %s say so after %.0f s; B's log "
					             "ends %r" % (sorted(when) or "none", time.monotonic() - began,
					                          [l for l in started["b"].log().splitlines()
					                           if "twin" in l or "two devices" in l][-6:]))
				for who in ("o", "r"):
					live_identity.write(socks[who], "x/%s%d" % (who, i), "%d" % i)
				i += 1
				for who, subject in (("b", theirs), ("r", mine)):
					if who not in when and twin(who, subject):
						when[who] = time.monotonic() - began
				time.sleep(5.0)
			# AND STANDS: an alarm that comes and goes is read by nobody.
			end = time.monotonic() + 30.0
			while time.monotonic() < end:
				for who in ("o", "r"):
					live_identity.write(socks[who], "x/%s%d" % (who, i), "%d" % i)
				i += 1
				for who, subject in (("b", theirs), ("r", mine)):
					if not twin(who, subject):
						raise failed("b: the alarm at %s comes and goes" % who.upper())
				time.sleep(2.5)
			line = twin("r", mine)[0]
			if ",error," not in line or "take%20this%20device's%20key%20out" not in line:
				raise failed("b: R's alarm does not say what to do: %r" % line)
			line = twin("b", theirs)[0]
			if "funk" not in line:
				raise failed("b: B's alarm does not name funk: %r" % line)
			print("livecheck: b: O on beside R, said at B and at R (%s)"
			      % ", ".join("%s %.0f s" % (w.upper(), s) for w, s in sorted(when.items())))

			# c: O OFF AGAIN, and both alarms gone once the hold has passed.
			down("o")
			began = time.monotonic()
			end = began + hold + 120.0
			while twin("b", theirs) or twin("r", mine):
				if time.monotonic() > end:
					raise failed("c: O off, the alarm still stands: B %r, R %r" % (twin("b", theirs), twin("r", mine)))
				live_identity.write(socks["r"], "x/alone", "%d" % int(time.monotonic()))
				time.sleep(5.0)
			cleared = time.monotonic() - began
			end = time.monotonic() + 20.0
			while time.monotonic() < end:
				if twin("b", theirs) or twin("r", mine):
					raise failed("c: the alarm cleared and came back")
				time.sleep(2.0)
			print("livecheck: c: O off, both alarms cleared in %.0f s and stayed so" % cleared)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except socket.timeout as e:
			print("livecheck: FAILED -- a node did not answer in time: %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for who in list(started):
				started.pop(who).stop()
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
	print("livecheck: two hosts running as one, with a friend the only third, were said")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
