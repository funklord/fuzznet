#!/usr/bin/env python3
"""A host held on by what needs it, sec 1815, on real daemons.

    a  R names itself `backup` and says how it is woken (`host/wake`, a
       Wake-on-LAN packet to a port this script holds); A, a member, holds it
       by that name, and R reads the hold as its own
    b  R stops: A, finding it silent while held, sends the magic packet for
       R's MAC to that port
    c  R starts again with `host/idle-off` at its least, 60 s, and its
       `--switch-off=` command a file touched: while held it stays; let go on
       A, it runs the command once the idle time has passed and not before,
       told in FZN_HOSTUP_NEXT when a nightly hold next starts

The faults build, so A's silence threshold (3 minutes) can be cut to 5 s:
`FZN_TUNE_WAKE_SILENT_MS`. Switching off is a file touched, never a machine.

BOUNDED FROM INSIDE as live_objects.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 330.0

MAC = bytes.fromhex("aabbccddeeff")
IDLE_S = 60


def main(argv):
	if len(argv) != 2:
		print("usage: live_hostup.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43000, 4, 500, 2)
	port = {"r": str(base), "a": str(base + 1)}
	catch = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	catch.bind(("127.0.0.1", 0))
	catch.settimeout(1.0)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		off = os.path.join(scratch, "switched-off")
		started = {}

		def up(who, name=None, extra=()):
			started[who] = daemon(run, name or who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]] + list(extra))
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(who, line, test, what, wait=15.0):
			until = time.monotonic() + wait
			while True:
				got = said(who, line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got, what))
				time.sleep(0.2)

		r_extra = ["--switch-off=echo \"next=$FZN_HOSTUP_NEXT\" > " + off]
		try:
			os.mkdir(dirs["r"])
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			up("r", extra=r_extra)
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			os.mkdir(dirs["a"])
			os.environ["FZN_TUNE_WAKE_SILENT_MS"] = "5000"
			try:
				up("a")
			finally:
				del os.environ["FZN_TUNE_WAKE_SILENT_MS"]
			got = said("a", "get prekey").split()
			card = said("r", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("r: add peer answered %r" % card)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			pid = started["a"].proc.pid
			if not said("a", "add join " + path).startswith("ok"):
				raise failed("a: add join did not take")
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said("a", "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			if started["a"].proc.pid != pid:
				raise failed("a: did not start again in place")
			polled("a", "list capability", lambda g: "member,1,1,0" in g.split()[2:],
			       "not a member", 60.0)
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			# a: named and wakeable, held by name from A, read on R.
			expect(socks["r"], "r", "set setting host host/name backup", "ok")
			expect(socks["r"], "r", "set setting host host/wake lan aa:bb:cc:dd:ee:ff 127.0.0.1:%d"
			       % catch.getsockname()[1], "ok")
			polled("a", "add hostup backup job 600", lambda g: g == "ok",
			       "R's name never reached A", 70.0)
			got = said("a", "get hostup backup").split()
			if got[:2] != ["ok", "held"] or len(got) != 5 or not got[4].isdigit() or int(got[4]) > 120:
				raise failed("a: its own hold is not standing, R heard lately: %r" % got)
			polled("r", "get hostup self", lambda g: g.startswith("ok held "),
			       "A's hold never reached R", 70.0)
			rows = said("r", "list hostup").split()
			if rows[:4] != ["ok", "0", "1", "0"] or ",job," not in rows[4] or ",600,0," not in rows[4]:
				raise failed("a: R listed %r" % rows)
			print("livecheck: a: A held R by its name, and R reads the hold")

			# b: R stops; A wakes it on the port R named.
			started["r"].stop()
			began = time.monotonic()
			packet = b""
			while time.monotonic() - began < 30.0:
				try:
					packet = catch.recv(256)
					break
				except socket.timeout:
					continue
			if packet != b"\xff" * 6 + MAC * 16:
				raise failed("b: no magic packet for R's MAC in 30 s: %r" % packet[:24])
			print("livecheck: b: A woke R, silent while held, in %.1f s"
			      % (time.monotonic() - began))

			# c: up again, idle-off at its least; held, it stays; let go, it goes once idle.
			up("r", "r2", extra=r_extra)
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			expect(socks["r"], "r", "set setting host host/idle-off %d" % IDLE_S, "ok")
			# A NIGHTLY HOLD, two hours on: handed to --switch-off for the clock's alarm.
			nightly = int(time.time()) + 7200
			expect(socks["a"], "a", "add hostup backup nightly 600 at=%d every=86400" % nightly, "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok held "),
			       "not held after its start", 70.0)
			time.sleep(IDLE_S / 3)
			if os.path.exists(off):
				raise failed("c: R switched itself off while held")
			let_go = time.monotonic()
			expect(socks["a"], "a", "remove hostup backup job", "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok idle"),
			       "A's release never reached R", 70.0)
			while not os.path.exists(off):
				if time.monotonic() - let_go > IDLE_S + 70.0:
					raise failed("c: R idle past %d s never ran its --switch-off" % IDLE_S)
				time.sleep(0.5)
			waited = time.monotonic() - let_go
			time.sleep(0.5)
			with open(off) as f:
				said_next = f.read().strip()
			if said_next != "next=%d" % nightly:
				raise failed("c: --switch-off was told %r, not the nightly hold's start %d"
				             % (said_next, nightly))
			if waited < IDLE_S - 5:
				raise failed("c: R switched off %.0f s after it was let go, before its %d s"
				             % (waited, IDLE_S))
			started["r"].wait_for(re.compile(r"switching it off"),
			                      "its switching off said", 10.0)
			print("livecheck: c: R held stayed on; let go, it ran --switch-off after %.0f s, "
			      "told the nightly hold's start" % waited)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-30:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
			catch.close()
	print("livecheck: a host was held, woken and let go")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
