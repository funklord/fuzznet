#!/usr/bin/env python3
"""A host held on by what needs it, sec 1815, on real daemons.

    a  R names itself `backup` and says how it is woken (`host/wake`, a
       Wake-on-LAN packet to a port this script holds); A, a member, holds it
       by that name, and R reads the hold as its own
    b  R stops: A, finding it silent while held, sends the magic packet for
       R's MAC to that port
    e  `fuzznet hostup-run` holds R while its command runs, and lets go
    j  the plain switch: turned on, R stays on past its idle time with
       nothing holding it; turned off under a hold, it says so and stays;
       turned off with nothing holding it, it switches off at once
    m  a script's block on login1 (sec 1830, a bus of this script's own):
       turned off, R says who keeps it up and stays; the block gone, it goes
    n  that bus silent: turned off, R asks it again and goes once it answers
    i  A again with its replay window's first room 4 and growing refused:
       R's rounds fill it, an alarm; growing let be, it grows and the alarm
       goes
    f  R, off by its own `host/idle-off`, raises no silence alarm
    g  R says no more how it is woken; held again and silent, the alarm on A
       says nothing there can wake it, where it was waited on in silence
    h  A, given no --switch-off, is given an idle time: an alarm that it is
       never switched off, cleared when the idle time is taken away
    k  R started with nothing holding it, then a hold appears whose window
       began before R started -- its record late: R was woken for it, and
       once let go switches off when idle
    l  A wakes R for a hold and files the wake; the hold goes before R
       starts: R, woken by the estate though it never saw the hold,
       switches off when idle
    c  R starts again with `host/idle-off` at its least, 60 s, and its
       `--switch-off=` command a file touched: while held it stays; let go on
       A, it runs the command once the idle time has passed and not before,
       told in FZN_HOSTUP_NEXT when a nightly hold next starts
    n  one program of a machine switches it off (sec 1943): A, its way off now in its own
       start.conf, turned off with R holding the claim since it switched off, does nothing and
       says another does; R stopped, A takes the claim and acts on the request still standing. The two share the script's own
       XDG_RUNTIME_DIR, so its claim, as two root daemons of a machine share /run/fuzznet.
    o  two programs of R's machine on R's one store, as netcfgd's and diskcfgd's on root's
       (sec 666): the face is stopped, the other takes the face over, and R turned off is
       switched off by the store's start.conf -- hostup goes on whichever program serves
    p  R started again with its clock an hour ahead of A's, as a guest keeping local time is,
       and turned off from A: switched off all the same (sec 1950); on again two hours behind,
       the turn-off it obeyed already is not obeyed again (sec 2294)
    q  two programs of A's machine on stores named apart, B joined now, both find R held and
       silent: one holds the claim `wake` and sends every packet, the other says it is another's
       and sends none; the one waking stopped, the other takes the claim and wakes R (sec 1947)

The faults build, so A's silence threshold (3 minutes) can be cut to 5 s:
`FZN_TUNE_WAKE_SILENT_MS`. Switching off is a file touched, never a machine.

BOUNDED FROM INSIDE as live_objects.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import select
import shutil
import socket
import sys
import struct
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1560.0

MAC = bytes.fromhex("aabbccddeeff")
IDLE_S = 60


# A'S TUNES, the same at each of its starts.
A_TUNES = {"FZN_TUNE_WAKE_SILENT_MS": "5000", "FZN_TUNE_WAKE_ALARM_MS": "10000",
           "FZN_TUNE_ALARMS_EVERY_MS": "2000", "FZN_TUNE_SILENT_ALARM_MS": "8000",
           "FZN_TUNE_ALARM_GRACE_MS": "2000", "FZN_TUNE_SILENT_LISTEN_MS": "5000"}


class system_bus:
	"""login1 on a bus of this script's own, so neither the machine's real
	inhibitors nor its lack of them decide a phase. `blocks` is who holds the
	machine up now, read at each asking."""

	def __init__(self, path):
		self.blocks = []
		self.silent = False
		self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
		self.listener.bind(path)
		self.listener.listen(4)
		threading.Thread(target=self.run, daemon=True).start()

	def run(self):
		while True:
			try:
				c, _ = self.listener.accept()
			except OSError:
				return
			c.settimeout(5.0)
			if self.silent:
				time.sleep(2.5)
				c.close()
				continue
			try:
				with c, c.makefile("rb") as f:
					f.readline()
					c.sendall(b"OK 1234\r\n")
					f.readline()
					for _ in range(2):
						head = f.read(16)
						f.read((struct.unpack("<I", head[12:])[0] + 7) & ~7)
					rows = b""
					for who in self.blocks:
						rows += bytes(-len(rows) % 8)
						for word in ("shutdown", who, "at work", "block"):
							rows += struct.pack("<I", len(word)) + word.encode() + b"\0"
							rows += bytes(-len(rows) % 4)
						rows += struct.pack("<II", 0, 1)
					for body in (b"", struct.pack("<II", len(rows), 0) + rows):
						c.sendall(b"l\2\1\1" + struct.pack("<III", len(body), 9, 8)
						          + b"\5\1u\0\1\0\0\0" + body)
			except (OSError, struct.error):
				pass


def main(argv):
	if len(argv) != 3:
		print("usage: live_hostup.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43000, 4, 500, 3)
	port = {"r": str(base), "a": str(base + 1)}
	catch = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	catch.bind(("127.0.0.1", 0))
	catch.settimeout(1.0)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		# THE MACHINE'S SWITCH-OFF CLAIM this run's alone, never the user's own (sec 1943).
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		off = os.path.join(scratch, "switched-off")
		started = {}
		bus = system_bus(os.path.join(sock_dir, "bus"))
		os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=" + os.path.join(sock_dir, "bus")
		os.environ["FZN_TUNE_LOGIN1_AGAIN_MS"] = "4000"

		def up(who, name=None, extra=()):
			# A MACHINE EACH: the id derived from this OS's (sec 1816) made the
			# two one computer, which never wakes itself, so g and l failed.
			os.environ["FZN_MACHINE_ID"] = "live-hostup-" + who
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
			tunes = dict(A_TUNES)
			os.environ.update(tunes)
			try:
				up("a")
			finally:
				for k in tunes:
					del os.environ[k]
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
			got = said("r", "set setting host host/wake backup_plug")
			if not got.startswith("malformed") or "network card" not in got:
				raise failed("a: a way to wake it that is none was taken, or refused in no words: %r" % got)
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
			r_full = said("r", "get identity").split()[1]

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
			# BY THE MACHINE'S CLAIM, sec 1947: one program of a machine sends them.
			started["a"].wait_for(re.compile(r"this program wakes the estate's machines"), "A waking by the machine's claim", 10.0)
			print("livecheck: b: A woke R, silent while held, in %.1f s"
			      % (time.monotonic() - began))
			r_key = rows[4].split(",")[0]
			polled("a", "list alarm", lambda g: ("fzn.hostup.wake.%s,error" % r_key) in g
			       and ("fzn.silent.%s,warning" % r_key) in g,
			       "no alarms for R unanswering and silent", 40.0)
			print("livecheck: b2: R silent through its wakes raised two alarms on A")

			# c: up again, idle-off at its least; held, it stays; let go, it goes once idle.
			tunes = {"FZN_TUNE_SWITCH_OFF_ALARM_MS": "5000", "FZN_TUNE_ALARMS_EVERY_MS": "2000",
			         "FZN_TUNE_ALARM_GRACE_MS": "2000"}
			os.environ.update(tunes)
			try:
				up("r", "r2", extra=r_extra)
			finally:
				for k in tunes:
					del os.environ[k]
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			polled("a", "list alarm", lambda g: "fzn.hostup.wake." not in g and "fzn.silent." not in g,
			       "A's alarms for R not cleared once R answered", 90.0)
			print("livecheck: c0: R answering cleared A's alarms by themselves")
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

			# d: still up after switching itself off is an alarm, on R and carried to A;
			# A's client hears it filed as an event (fuzzypickles, inbox 1709Z); a hold
			# standing on R again clears it.
			ev = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			ev.settimeout(5.0)
			ev.connect(socks["a"])
			ev.sendall(b"get events\n")
			buf = b""
			while b"\n" not in buf:
				buf += ev.recv(4096)
			buf = buf.split(b"\n", 1)[1]
			polled("r", "list alarm", lambda g: "fzn.hostup.switch-off,error" in g,
			       "no alarm for running on after --switch-off", 30.0)
			polled("a", "list alarm", lambda g: "fzn.hostup.switch-off,error" in g,
			       "R's alarm never reached A", 90.0)
			until = time.monotonic() + 5.0
			while b"event alarm" not in buf and time.monotonic() < until:
				if select.select([ev], [], [], 0.2)[0]:
					got = ev.recv(4096)
					if not got:
						break
					buf += got
			ev.close()
			if b"event alarm" not in buf:
				raise failed("d: R's alarm filed on A said nothing to A's client: %r" % buf[-200:])
			expect(socks["a"], "a", "add hostup backup job 600", "ok")
			polled("r", "list alarm", lambda g: "fzn.hostup.switch-off" not in g,
			       "a hold standing again did not clear R's alarm", 90.0)
			print("livecheck: d: R running on after --switch-off raised an alarm A read; "
			      "held again, it cleared")

			# e: a script's way, sec 1818: hostup-run holds R while its command runs,
			# exits with the command's status, and lets go after.
			mark = os.path.join(scratch, "ran")
			script = ("%s hostup-get --node-socket %s --host backup > %s.during; exit 7"
			          % (cli, socks["a"], mark))
			r = __import__("subprocess").run(
				[cli, "hostup-run", "--node-socket", socks["a"], "--host", "backup", "--name", "cli",
				 "--seconds", "60", "--", "sh", "-c",
				 script],
				capture_output=True, timeout=120)
			with open(mark + ".during") as f:
				during = f.read().strip()
			if r.returncode != 7 or not during.startswith("held by 2 "):
				raise failed("e: hostup-run exited %d, its command saw %r: %r"
				             % (r.returncode, during, r.stderr[-200:]))
			rows = said("a", "list hostup").split()[4:]
			if any(",cli," in row for row in rows):
				raise failed("e: hostup-run did not let go: %r" % rows)
			print("livecheck: e: hostup-run held R while its command ran, gave its status, let go")

			# j: the plain switch (sec 1827). Turned on, R stays on past its idle
			# time with nothing holding it -- as a machine a person switched on
			# does. Turned off under a hold, it is answered so and stays up for
			# it; turned off with nothing holding it, it goes at once.
			if os.path.exists(off):
				os.unlink(off)
			expect(socks["a"], "a", "set hostup backup on", "ok")
			for row in said("a", "list hostup").split()[4:]:
				if row.split(",")[2] in ("job", "chore", "nightly"):
					expect(socks["a"], "a", "remove hostup backup %s" % row.split(",")[2], "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok idle"), "R still held", 70.0)
			time.sleep(IDLE_S + 10)
			if os.path.exists(off):
				raise failed("j: R turned on switched itself off when idle")
			expect(socks["a"], "a", "add hostup backup chore 600", "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok held "), "chore never reached R", 70.0)
			expect(socks["a"], "a", "set hostup backup off", "ok held 1")
			time.sleep(10.0)
			if os.path.exists(off):
				raise failed("j: R turned off switched itself off under a hold")
			expect(socks["a"], "a", "remove hostup backup chore", "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok idle"), "chore's release never reached R", 70.0)

			# m: a block on login1 keeps it as a hold does, and is said by name.
			bus.blocks = ["rsync"]
			expect(socks["a"], "a", "set hostup backup off", "ok")
			until = time.monotonic() + 40.0
			while "1 block(s) on login1 keep it up: rsync: at work" not in started["r"].log():
				if time.monotonic() > until:
					raise failed("m: R did not say login1's block keeps it up: %r"
					             % started["r"].log()[-400:])
				time.sleep(0.5)
			time.sleep(6.0)
			if os.path.exists(off):
				raise failed("m: R switched itself off under a script's block on login1")
			bus.blocks = []
			print("livecheck: m: turned off while a script blocks it on login1, R said who and stayed")

			# n: a bus that does not answer says nothing either way, and is asked again soon:
			# the turn-off waits for it rather than being lost (sec 2269).
			bus.silent = True
			expect(socks["a"], "a", "set hostup backup off", "ok")
			until = time.monotonic() + 40.0
			while started["r"].log().count("is not known") < 2:
				if time.monotonic() > until:
					raise failed("n: R asked a silent bus %d time(s)" % started["r"].log().count("is not known"))
				time.sleep(0.5)
			if os.path.exists(off):
				raise failed("n: R switched itself off, and nobody said it might")
			bus.silent = False
			print("livecheck: n: a silent bus is asked again, the turn-off kept")
			asked = time.monotonic()
			while not os.path.exists(off):
				if time.monotonic() - asked > 40.0:
					raise failed("j: R turned off with nothing holding it did not switch off at once")
				time.sleep(0.5)
			print("livecheck: j: turned on, R stayed past its idle time; off under a hold, it stayed; "
			      "off and free, it went in %.0f s" % (time.monotonic() - asked))

			# i: A started again with its replay window's first room 4 and its
			# growing refused: R's rounds fill it, and the alarm says every frame
			# is refused; the refusal lifted, the window grows and the alarm goes
			# (sec 1825) -- it was fixed, and full meant a node refusing everyone.
			refuse = os.path.join(scratch, "refuse")
			with open(refuse, "w") as f:
				f.write("replay.grow\n")
			started["a"].stop()
			tunes = dict(A_TUNES, FZN_TUNE_REPLAY_ENTRIES="4", FZN_FAULT_REFUSE_FILE=refuse)
			os.environ.update(tunes)
			try:
				up("a", "a3")
			finally:
				for k in tunes:
					del os.environ[k]
			polled("a", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			polled("a", "list alarm", lambda g: ",fzn.replay.full,critical," in g,
			       "no alarm for a replay window full and not growing", 90.0)
			with open(refuse, "w"):
				pass
			polled("a", "list alarm", lambda g: "fzn.replay.full" not in g,
			       "the replay window's alarm stood once it could grow", 60.0)
			print("livecheck: i: A's replay window, full and refused growth, was an alarm; grown, gone")

			# f: R, whose host/idle-off says it may be off, stopped: no silence alarm.
			# It says no more how it is woken first, for g.
			expect(socks["r"], "r", "remove setting host host/wake", "ok")
			polled("a", "get setting host=%s host/wake" % r_full, lambda g: g.startswith("ok absent"),
			       "R's host/wake still set on A", 60.0)
			started["r"].stop()
			until = time.monotonic() + 25.0
			while time.monotonic() < until:
				if ("fzn.silent.%s" % r_key) in said("a", "list alarm"):
					raise failed("f: R, off by its own word, raised a silence alarm")
				time.sleep(1.0)
			print("livecheck: f: R off by its own word raised no silence alarm")

			# g: held now, silent, and no host/wake A can use: the alarm says
			# nothing here wakes it -- it was waited on in silence (sec 1815).
			expect(socks["a"], "a", "add hostup backup nowake 600", "ok")
			# AT ONCE, not by the alarm alone (sec 2207), and once.
			said_re = re.compile(r"host %s, held for \S*nowake\S* and silent, has no host/wake" % r_key)
			started["a"].wait_for(said_re, "A saying that it cannot wake R", 60.0)
			polled("a", "list alarm", lambda g: ("fzn.hostup.wake.%s,error" % r_key) in g
			       and "never%20said%20how%20it%20is%20woken" in g,
			       "no alarm saying nothing wakes R", 60.0)
			if len(said_re.findall(started["a"].log())) != 1:
				raise failed("g: A said more than once that it cannot wake R")
			print("livecheck: g: R held with no way to wake it was said so on A")

			# h: an idle time on A, whose fuzznetd has no --switch-off: never
			# switched off, said so; the idle time taken away, the alarm goes.
			expect(socks["a"], "a", "set setting host host/idle-off 600", "ok")
			polled("a", "list alarm", lambda g: ",fzn.hostup.no-switch-off,warning," in g,
			       "no alarm for an idle time nothing acts on", 40.0)
			expect(socks["a"], "a", "remove setting host host/idle-off", "ok")
			polled("a", "list alarm", lambda g: "fzn.hostup.no-switch-off" not in g,
			       "the alarm stood after the idle time went", 40.0)
			print("livecheck: h: an idle time with no --switch-off was an alarm, gone with it")

			# k: woken for a hold whose record came late (raidcfgd, inbox
			# 20261214T0100Z). R starts with nothing holding it -- by hand, so
			# on -- then a hold appears whose window began before R started:
			# R was woken for it, and follows its holds; let go, it goes when
			# idle.
			if os.path.exists(off):
				os.unlink(off)
			# EVERY HOLD OF A'S let go first: g's still stands.
			for row in said("a", "list hostup").split()[4:]:
				said("a", "remove hostup backup %s" % row.split(",")[2])
			began = int(time.time())
			# ITS PASSES 20 s APART, so the hold comes and goes between two of
			# them: at 5 s it did so once in some runs, and R stayed on (sec
			# 2161). It has decided it was switched on by hand by the second.
			os.environ["FZN_TUNE_HOSTUP_PASS_MS"] = "20000"
			try:
				up("r", "r3", extra=r_extra)
			finally:
				del os.environ["FZN_TUNE_HOSTUP_PASS_MS"]
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			time.sleep(22.0)
			expect(socks["a"], "a", "add hostup backup late 3600 at=%d" % (began - 5), "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok held "), "the late hold never reached R", 70.0)
			expect(socks["a"], "a", "remove hostup backup late", "ok")
			polled("r", "get hostup self", lambda g: g.startswith("ok idle"), "its release never reached R", 70.0)
			freed = time.monotonic()
			while not os.path.exists(off):
				if time.monotonic() - freed > IDLE_S + 60.0:
					raise failed("k: R woken for a hold that came late stayed on when let go")
				time.sleep(0.5)
			print("livecheck: k: woken for a hold that came late, R followed it and went %.0f s after "
			      "it was let go" % (time.monotonic() - freed))

			# l: woken for a hold let go before R could read it (raidcfgd, inbox
			# 20261214T0404Z): A wakes R and files the wake; the hold goes before
			# R starts. R never sees a hold, yet was woken by the estate, not by
			# hand: once idle, it switches off.
			expect(socks["r"], "r", "set setting host host/wake lan aa:bb:cc:dd:ee:ff 127.0.0.1:%d"
			       % catch.getsockname()[1], "ok")
			polled("a", "get setting host=%s host/wake" % r_full, lambda g: g.startswith("ok ") and " lan%20" in g,
			       "R's host/wake never reached A", 60.0)
			if os.path.exists(off):
				os.unlink(off)
			started["r"].stop()
			# PACKETS LEFT FROM EARLIER PHASES drained first: one queued since
			# b was read here as this phase's wake, the hold let go before any.
			catch.setblocking(False)
			try:
				while True:
					catch.recv(256)
			except (BlockingIOError, OSError):
				pass
			catch.settimeout(1.0)
			expect(socks["a"], "a", "add hostup backup lone 600", "ok")
			packet = b""
			until = time.monotonic() + 40.0
			while time.monotonic() < until and packet != b"\xff" * 6 + MAC * 16:
				try:
					packet = catch.recv(256)
				except socket.timeout:
					pass
			if packet != b"\xff" * 6 + MAC * 16:
				raise failed("l: A sent R no wake")
			time.sleep(3.0)
			expect(socks["a"], "a", "remove hostup backup lone", "ok")
			up("r", "r4", extra=r_extra)
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			freed = time.monotonic()
			while not os.path.exists(off):
				if time.monotonic() - freed > IDLE_S + 150.0:
					# WHAT R SAID OF ITS HOLDS AND ROUNDS, for why.
					lines = []
					for root, _, files in os.walk(os.path.join(scratch, "log-r4")):
						for name in files:
							with open(os.path.join(root, name), errors="replace") as f:
								lines += [l.strip()[-160:] for l in f
								          if re.search(r"hostup|caught|woken|round|pull", l)]
					raise failed("l: R woken by the estate, its hold gone before it read it, stayed on; "
					             "R said: %s" % " | ".join(lines[-12:]))
				time.sleep(0.5)
			print("livecheck: l: woken by the estate for a hold let go before it read it, R went %.0f s "
			      "after it started" % (time.monotonic() - freed))

			# n: ONE PROGRAM SWITCHES THE MACHINE OFF, the one holding its claim (sec 1943).
			a_off = os.path.join(scratch, "a-switched-off")
			conf = os.path.join(dirs["a"], "start.conf")
			with open(conf, "w") as f:
				f.write("# how this machine switches itself off\nswitch-off touch %s\n" % a_off)
			os.chmod(conf, 0o600)
			started.pop("a").stop()
			os.environ.update(tunes)
			try:
				up("a", "a2")
			finally:
				for k in tunes:
					del os.environ[k]
			polled("a", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			# STARTED BY HAND, so kept on (sec 1827) until turned off: turned off now.
			expect(socks["a"], "a", "set hostup self off", "ok")
			started["a"].wait_for(re.compile(r"another program of this machine switches it off"),
			                      "A, turned off with R holding the claim, saying another acts", 30.0)
			if os.path.exists(a_off):
				raise failed("n: A switched the machine off while R held its claim")
			began = time.monotonic()
			started.pop("r").stop()
			while not os.path.exists(a_off):
				if time.monotonic() - began > 40.0:
					raise failed("n: R gone, A never took the claim and acted")
				time.sleep(0.5)
			started["a"].wait_for(re.compile(r"this program switches this machine off .* by start\.conf"),
			                      "A saying it acts, by its start.conf", 10.0)
			print("livecheck: n: turned off beside R, A left it to R; R gone, A acted in %.0f s, by its start.conf"
			      % (time.monotonic() - began))

			# o: HOSTUP WHICHEVER PROGRAM SERVES R's STORE, sec 666: a face and one following it.
			r_off = os.path.join(scratch, "r-switched-off")
			with open(os.path.join(dirs["r"], "start.conf"), "w") as f:
				f.write("switch-off touch %s\n" % r_off)
			os.chmod(os.path.join(dirs["r"], "start.conf"), 0o600)
			# A RUNTIME DIRECTORY OF ITS OWN: A holds this script's claim since n.
			os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run-r")
			os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
			up("r", "r5")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			follow_sock = os.path.join(sock_dir, "r-follow")
			os.environ["FZN_MACHINE_ID"] = "live-hostup-r"
			started["rf"] = daemon(run, "rf", dirs["r"], follow_sock, extra=[])
			# ITS OWN WORD, on its standard error: "following the face of ...".
			until = time.monotonic() + 30.0
			while True:
				started["rf"].err.flush()
				with open(started["rf"].err_path, errors="replace") as f:
					if "following the face of" in f.read():
						break
				if time.monotonic() > until:
					raise failed("o: the second program of R never followed its face")
				time.sleep(0.5)
			started.pop("r").stop()
			socks["r"] = follow_sock
			began = time.monotonic()
			polled("r", "status", lambda g: g.startswith("ok "), "the follower never took the face", 60.0)
			expect(socks["a"], "a", "set hostup backup off", "ok")
			while not os.path.exists(r_off):
				if time.monotonic() - began > 120.0:
					raise failed("o: R's store served by the program that took the face over, turned off, never "
					             "switched off by its start.conf")
				time.sleep(0.5)
			print("livecheck: o: the face stopped, the program following it took it over and switched R off "
			      "by the store's start.conf in %.0f s" % (time.monotonic() - began))

			# p: A CLOCK AHEAD, sec 1950: a turn-off stamped by A's clock is older than R's start by
			# R's, and was never acted on (diskcfgd's hull check). faketime, where there is one.
			# R AT ITS PORT AGAIN either way (sec 2128): what took it over was started without one,
			# so A could not find it, and q failed wherever this phase was passed over.
			ahead = "+3600s" if shutil.which("faketime") else None
			started.pop("rf").stop()
			os.unlink(r_off)
			socks["r"] = os.path.join(sock_dir, "r")
			os.environ["FZN_MACHINE_ID"] = "live-hostup-r"
			started["r"] = daemon(run, "r7", dirs["r"], socks["r"], fake=ahead,
			                      extra=["--udp-port=" + port["r"]])
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			if not ahead:
				print("livecheck: p: SKIPPED: no faketime here to put R's clock ahead")
			else:
				# CAUGHT UP FIRST: what it holds by then is what it heard while it was off.
				time.sleep(20.0)
				began = time.monotonic()
				expect(socks["a"], "a", "set hostup backup off", "ok")
				while not os.path.exists(r_off):
					if time.monotonic() - began > 120.0:
						raise failed("p: R, its clock an hour ahead of A's, turned off from A, never switched off")
					time.sleep(0.5)
				print("livecheck: p: R's clock an hour ahead of A's, turned off from A, it switched off in %.0f s"
				      % (time.monotonic() - began))
				# AND SWITCHED ON WITH ITS CLOCK TWO HOURS BEHIND, sec 2294: that turn-off, obeyed
				# already, is stamped after this start, and is not obeyed again.
				started.pop("r").stop()
				os.unlink(r_off)
				os.environ["FZN_MACHINE_ID"] = "live-hostup-r"
				started["r"] = daemon(run, "r8", dirs["r"], socks["r"], fake="-7200s",
				                      extra=["--udp-port=" + port["r"]])
				polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
				began = time.monotonic()
				while time.monotonic() - began < 30.0:
					if os.path.exists(r_off):
						raise failed("p: R, switched on with its clock behind, went off for a turn-off it had obeyed")
					time.sleep(0.5)
				if "caught up: switched on by hand" not in started["r"].log():
					raise failed("p: R, its clock behind, did not say how it was switched on: %r"
					             % [l[-200:] for l in started["r"].log().splitlines() if "node/hostup" in l][-6:])
				print("livecheck: p: R on again with its clock two hours behind: the turn-off it obeyed is not obeyed again")
			# q: TWO PROGRAMS OF A's MACHINE, stores named apart (sec 1950), both finding R held and
			# silent at once: one sends the wakes, the other says the claim is another's (sec 1947);
			# the one waking stopped, the other takes the claim and wakes. B joins only now, so no
			# phase before reads its silence.
			os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
			dirs["b"] = os.path.join(scratch, "b")
			socks["b"] = os.path.join(sock_dir, "b")
			port["b"] = str(base + 2)
			os.mkdir(dirs["b"])
			tunes = dict(A_TUNES)
			os.environ.update(tunes)
			try:
				os.environ["FZN_MACHINE_ID"] = "live-hostup-a"
				started["b"] = daemon(run, "b", dirs["b"], socks["b"], extra=["--udp-port=" + port["b"]])
			finally:
				for k in tunes:
					del os.environ[k]
			polled("b", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			got = said("b", "get prekey").split()
			card = said("r", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("q: r: add peer answered %r" % card)
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			pid = started["b"].proc.pid
			if not said("b", "add join " + path).startswith("ok"):
				raise failed("q: b: add join did not take")
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said("b", "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			if started["b"].proc.pid != pid:
				raise failed("q: b: did not start again in place")
			polled("b", "list capability", lambda g: "member,1,1,0" in g.split()[2:], "not a member", 60.0)
			# ITS MACHINE NAMED within seconds of that, sec 2244, not at the next minute's try.
			polled("b", "get setting host=%s host/machine" % said("b", "get identity").split()[1],
			       lambda g: re.search(r"[0-9a-f]{16}", g) is not None, "its machine not named within seconds", 20.0)
			expect(socks["b"], "b", "set setting host net/address 127.0.0.1 " + port["b"], "ok")
			expect(socks["a"], "a", "add hostup backup twin 600", "ok")
			polled("b", "get hostup backup", lambda g: g.startswith("ok held "), "A's hold on R never reached B", 90.0)
			polled("b", "get setting host=%s host/wake" % r_full, lambda g: g.startswith("ok ") and " lan%20" in g,
			       "R's host/wake never reached B", 60.0)
			# AND WHICH MACHINE THE OTHER IS ON, each way, sec 2244: until both read one name, A and B
			# take each other for two machines, and one waits the other's turn, 5 minutes.
			full = {k: said(k, "get identity").split()[1] for k in ("a", "b")}
			until = time.monotonic() + 130.0 # two rounds, R between them
			while True:
				names = [said(k, "get setting host=%s host/machine" % full[o]) for k in ("a", "b") for o in ("a", "b")]
				if len(set(names)) == 1 and re.search(r"[0-9a-f]{16}", names[0]):
					break
				if time.monotonic() > until:
					raise failed("q: a and b, two programs of one machine, never both read it as one: %r" % names)
				time.sleep(0.2)
			catch.setblocking(False)
			try:
				while True:
					catch.recv(256)
			except (BlockingIOError, OSError):
				pass
			catch.settimeout(1.0)
			woke_re = re.compile(r"(?:woke|could not wake) host %s" % r_key)
			mine_re = re.compile(r"this program wakes the estate's machines")
			theirs_re = re.compile(r"another program of this machine wakes the estate's machines: not this one")
			before = {k: len(woke_re.findall(started[k].log())) for k in ("a", "b")}
			started.pop("r").stop()
			packets = 0
			began = time.monotonic()
			# 25 s, or longer where the last wake was sent just before R stopped: one goes out a
			# minute at most, and at load R may have been silent 5 s while it was there.
			while time.monotonic() - began < 25.0 or (not packets and time.monotonic() - began < 80.0):
				try:
					if catch.recv(256) == b"\xff" * 6 + MAC * 16:
						packets += 1
				except socket.timeout:
					pass
			time.sleep(1.0)
			logs = {k: started[k].log() for k in ("a", "b")}
			woke = {k: len(woke_re.findall(logs[k])) - before[k] for k in ("a", "b")}
			holders = [k for k in ("a", "b") if mine_re.search(logs[k])]
			if len(holders) != 1:
				raise failed("q: %d programs of A's machine said they wake (%s), not one; woke %r"
				             % (len(holders), ",".join(holders), woke))
			holder = holders[0]
			other = "b" if holder == "a" else "a"
			if not theirs_re.search(logs[other]):
				raise failed("q: %s never said another program of its machine wakes" % other)
			if woke[other] or not woke[holder] or not packets or packets > woke[holder]:
				raise failed("q: R silent, %s holding the claim woke it %d time(s), %s %d, and %d packet(s) came"
				             % (holder, woke[holder], other, woke[other], packets))
			print("livecheck: q: R held and silent, of two programs of A's machine %s woke it (%d packet(s) "
			      "meanwhile, each its own) and %s left it to it" % (holder, packets, other))
			started.pop(holder).stop()
			began = time.monotonic()
			packet = b""
			while time.monotonic() - began < 80.0 and packet != b"\xff" * 6 + MAC * 16:
				try:
					packet = catch.recv(256)
				except socket.timeout:
					pass
			if packet != b"\xff" * 6 + MAC * 16:
				# WHAT IT SAID MEANWHILE, for why.
				lines = [l.strip()[-170:] for l in started[other].log().split("\n") if re.search(r"hostup|claim|wake", l)]
				raise failed("q: %s stopped, %s sent R no wake in 80 s; it said: %s" % (holder, other, " | ".join(lines[-14:])))
			started[other].wait_for(mine_re, "%s taking the wake claim over" % other, 10.0)
			started[other].wait_for(woke_re, "%s waking R" % other, 10.0)
			print("livecheck: q2: %s stopped, %s took the claim and woke R in %.0f s"
			      % (holder, other, time.monotonic() - began))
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
