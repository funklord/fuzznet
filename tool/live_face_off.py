#!/usr/bin/env python3
"""A follower that can switch the machine off, behind a face that cannot: sec 2070.

Found on dl180g6-03 (diskcfgd, 20261225T1401Z): netcfgd 0.94-003 held root's store as its face,
with no way to switch the machine off; diskcfgd followed it with one, and only the face runs
hostup (sec 1943). So with `idle-off` in root's start.conf nobody acted, and nothing said so.

One machine, R, its store served by two programs with an extension each (the faults build's
ext_daemon, so they carry the same parts), and A, a member R hears from. R's start.conf gives an
idle time and no way off, and the script runs as no root, so a program has one only where it is
told `--switch-off=`: switching off is a file touched, never a machine.

    a  R0, with no way off, is the face, and says so beside its claim: `no`
    b  RF, told a way off but carrying one part fewer (FZN_TUNE_CARRIES_LESS), follows R0, says the
       face cannot switch the machine off and that nothing does, and a user asking
       `hostup switch-off` through it is told `no`
    c  RF started again carrying what R0 does: its way off counts, R0 hands it the face, and it
       says beside the claim that it switches the machine off, as R0, following now, logs and a
       user asking is told
    d  turned off, RF switches the machine off

BOUNDED FROM INSIDE: one deadline (live_trim's); each daemon in its own process group, stopped
and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_face_off.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FAULTS_EXT_DAEMON", file=sys.stderr)
		return 2

	class run:
		pass

	class ext_run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	ext_run.fuzznetd = os.path.abspath(argv[2])
	base = free_slot(44000, 4, 500, 2)
	port = {"r": str(base), "a": str(base + 1)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzo.", dir="/tmp") as sock_dir:
		run.scratch = ext_run.scratch = scratch
		run.started = ext_run.started = []
		# THE MACHINE'S SWITCH-OFF CLAIM this run's alone, never the user's own (sec 1943).
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		r_dir, a_dir = os.path.join(scratch, "r"), os.path.join(scratch, "a")
		socks = {k: os.path.join(sock_dir, k) for k in ("r0", "rf", "a")}
		off = os.path.join(scratch, "switched-off")
		face_file = os.path.join(r_dir, "face")
		off_file = os.path.join(r_dir, "face-switch-off")

		def said(sock, line):
			return ask(sock, line).strip()

		def until(what, test, within=30.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
					if got:
						return got
				except OSError:
					pass
				if time.monotonic() > end or live_trim.left() < 0.5:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def read(path):
			try:
				with open(path) as f:
					return f.read()
			except OSError:
				return ""

		def err(who):
			started[who].err.flush()
			return read(started[who].err_path)

		def r_up(who, extra=(), env=None):
			os.environ["FZN_MACHINE_ID"] = "live-face-off-r"
			saved = dict(os.environ)
			os.environ.update(env or {})
			try:
				started[who] = daemon(ext_run, who, r_dir, socks[who], extra=list(extra))
			finally:
				os.environ.clear()
				os.environ.update(saved)

		try:
			os.mkdir(r_dir)
			command(run, ["--fuzznet-dir=" + r_dir, "--new-root"], None)
			with open(os.path.join(r_dir, "start.conf"), "w") as f:
				f.write("# an idle time, and no way off: neither program is root\nidle-off 60\n")
			os.chmod(os.path.join(r_dir, "start.conf"), 0o600)
			r_up("r0", ["--udp-port=" + port["r"]])
			until("r0 never answered", lambda: said(socks["r0"], "status").startswith("ok "))
			expect(socks["r0"], "r0", "set setting host net/address 127.0.0.1 " + port["r"], "ok")

			# A, A MEMBER: R hears from it, and so has caught up (sec 1827).
			os.mkdir(a_dir)
			os.environ["FZN_MACHINE_ID"] = "live-face-off-a"
			started["a"] = daemon(run, "a", a_dir, socks["a"], extra=["--udp-port=" + port["a"]])
			got = said(socks["a"], "get prekey").split()
			card = said(socks["r0"], "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("r0: add peer answered %r" % card)
			with open(os.path.join(scratch, "card"), "w") as f:
				f.write(card[1] + "\n")
			if not said(socks["a"], "add join " + os.path.join(scratch, "card")).startswith("ok"):
				raise failed("a: add join did not take")
			until("a never answered after joining", lambda: said(socks["a"], "status").startswith("ok "))
			until("a never became a member",
			      lambda: "member,1,1,0" in said(socks["a"], "list capability").split()[2:], 60.0)
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			# a: THE FACE SAYS IT CANNOT.
			until(lambda: "a: R0 never said beside its claim that it cannot switch off: %r" % read(off_file),
			      lambda: "switches-off no\n" in read(off_file) and "pid %d\n" % started["r0"].proc.pid in read(off_file))
			print("livecheck: a: R0, the face, says beside its claim that it cannot switch the machine off")

			# b: A FOLLOWER WITH A WAY OFF AND NO MORE PARTS: it says nothing acts.
			way = ["--switch-off=touch " + off]
			r_up("rf", way, {"FZN_TUNE_CARRIES_LESS": "1"})
			until(lambda: "b: RF never followed: %r" % err("rf")[-500:], lambda: "following the face of" in err("rf"))
			until(lambda: "b: RF never said that nothing switches the machine off: %r" % err("rf")[-800:],
			      lambda: re.search(r"the face of \S+, pid %d \(fuzznet \S+, \d+ part\(s\)\), cannot switch this machine "
			                        r"off; this program can, by --switch-off=.*nothing switches this machine off"
			                        % started["r0"].proc.pid, err("rf")), 20.0)
			got = said(socks["rf"], "get hostup-user switch-off")
			if not got.startswith("ok no - ") or not got.endswith(" %d" % started["r0"].proc.pid):
				raise failed("b: a user asking through RF was told %r" % got)
			time.sleep(4.0)
			if read(face_file).strip() != socks["r0"]:
				raise failed("b: RF, carrying no more, took the face: %r" % read(face_file))
			print("livecheck: b: RF, carrying no more, follows, and says that nothing switches the machine off")

			# c: THE WAY OFF COUNTED: R0 hands RF the face.
			started.pop("rf").stop()
			r_up("rf", way)
			until(lambda: "c: R0 never handed RF the face: face %r; R0 said %r" % (read(face_file), err("r0")[-600:]),
			      lambda: read(face_file).strip() == socks["rf"], 40.0)
			until(lambda: "c: RF never said beside its claim that it switches off: %r" % read(off_file),
			      lambda: "switches-off yes\nby --switch-off=\n" in read(off_file)
			      and "pid %d\n" % started["rf"].proc.pid in read(off_file))
			until(lambda: "c: R0, following, never said RF switches the machine off: %r" % err("r0")[-600:],
			      lambda: re.search(r"the face of \S+, pid %d, switches this machine off, by --switch-off="
			                        % started["rf"].proc.pid, err("r0")), 20.0)
			got = said(socks["rf"], "get hostup-user switch-off")
			if not re.fullmatch(r"ok yes --switch-off= \d+ \S+ %d" % started["rf"].proc.pid, got):
				raise failed("c: a user asking was told %r" % got)
			print("livecheck: c: RF's way off counts: R0 handed it the face, and it says it switches the machine off")

			# d: TURNED OFF, the program that took the face switches the machine off.
			until("d: RF, the face now, never answered", lambda: said(socks["rf"], "status").startswith("ok "))
			began = time.monotonic()
			expect(socks["rf"], "rf", "set hostup self off", "ok")
			until(lambda: "d: turned off, RF never switched the machine off: %r" % err("rf")[-800:],
			      lambda: os.path.exists(off), 90.0)
			print("livecheck: d: turned off, RF switched the machine off in %.0f s" % (time.monotonic() - began))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					tail = read(os.path.join(scratch, name)).splitlines()[-25:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a follower that can switch the machine off, behind a face that cannot: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
