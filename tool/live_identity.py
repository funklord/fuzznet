#!/usr/bin/env python3
"""A node's identity backed up, reset and restored: `make livecheck`, sec 620.

One store, a root, with a contact added:

    a  `put backup DIR` refuses a directory of mode 0755 and takes an empty
       one of 0700, every file of the state in it
    b  `remove identity KEY` refuses a key that is not this node's; with
       its own key, the state is wiped, the answer comes, and the node stops,
       leaving no regular file in its store
    c  the backup copied back, the node starts with the same identity and
       knows the same contact
    d  IN ONE FILE, sec 1761: `put backup-file` makes one that a fresh node
       restores, in place, as the same identity with the same contact; another
       passphrase opens nothing, and a node in use is not restored over
    e  with a second device, which holds what the first wrote after its
       backup: restored, the first takes no write until it has caught up, and
       then is heard -- no stream of either stops at a fork
    f  the second asleep past the minute it is waited for (sec 1764): the first
       goes on, its settings and a note among what it writes; the second wakes,
       and each has what the other did, what came after the backup included,
       and a write of either is there at once
    g  the same with as much written alone as was written after the backup, so
       neither has more to offer and no fork is met when they speak (sec 1776):
       the next act is met as one, and each has everything then
    h  a third device asleep while the lost one wrote after its backup, and
       awake beside it restored, takes what is written alone; once the second
       wakes and the restored one mends, the third follows the mended line,
       which holds all it has of it and more, and stops at no fork; and the
       restored one mends once, the third's copy teaching it nothing (sec 1780)

Against a daemon that does not stop on a reset, phase b times out; against
one whose backup skips a file, phase c finds another identity or no contact.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1300.0

PREKEY_HOST = slice(4, 68)
CONTACT = "ab" * 32


def regular_files(top):
	"""Every regular file under `top`, not following links."""
	found = []
	for root, dirs, names in os.walk(top):
		for n in names:
			p = os.path.join(root, n)
			if os.path.isfile(p) and not os.path.islink(p):
				found.append(p)
	return found


def restored(sock, file, key, phase):
	"""The node at `sock` restored from `file`, and answering as `key`."""
	got = ask(sock, "put restore %s correct%%20horse" % file)
	if not got.startswith("ok "):
		raise failed("%s: the restore answered %r" % (phase, got))
	end = time.monotonic() + 30.0
	while time.monotonic() < end:
		try:
			if key in ask(sock, "get identity"):
				return
		except OSError:
			pass
		time.sleep(0.1)
	raise failed("%s: restored, the node is not %s" % (phase, key[:16]))


def expect_join(socks):
	code = ask(socks[0], "add invite here").split()
	if code[:1] != ["ok"] or not ask(socks[1], "add join " + code[1]).startswith("ok"):
		raise failed("e: fixture: the second did not join: %r" % code[:1])
	time.sleep(3)


def write(sock, name, value):
	expect(sock, "first", "set setting estate %s %s" % (name, value), "ok")


def note(sock, title):
	got = ask(sock, "add note top " + title)
	if not got.startswith("ok "):
		raise failed("f: add note answered %r" % got)


def noted(sock, title, what):
	end = time.monotonic() + 150.0
	while time.monotonic() < end:
		try:
			if title in ask(sock, "list note top"):
				return
		except OSError:
			pass
		time.sleep(0.5)
	raise failed(what)


def holds(sock, name, value, what, within=150.0):
	end = time.monotonic() + within
	while time.monotonic() < end:
		try:
			if ask(sock, "get setting estate " + name) == "ok root " + value:
				return
		except OSError:
			pass
		time.sleep(0.2)
	raise failed(what)


def main(argv):
	if len(argv) != 2:
		print("usage: live_identity.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "node")
		sock = os.path.join(sock_dir, "n")
		backup = os.path.join(scratch, "backup")
		loose = os.path.join(scratch, "loose")
		os.mkdir(store)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			key = command(run, ["--fuzznet-dir=" + store, "--prekey"], None)[PREKEY_HOST]
			d = daemon(run, "n1", store, sock)
			try:
				expect(sock, "n", "add contact carol " + CONTACT, "ok")

				# a: the backup.
				os.mkdir(loose, 0o755)
				got = ask(sock, "put backup " + loose)
				if not got.startswith("error "):
					raise failed("a: a 0755 directory took a backup: %r" % got)
				os.mkdir(backup, 0o700)
				got = ask(sock, "put backup " + backup).split()
				if len(got) != 2 or got[0] != "ok" or int(got[1]) < 1:
					raise failed("a: put backup answered %r" % got)
				if len(regular_files(backup)) != int(got[1]):
					raise failed("a: the backup holds %d file(s), not the %s answered"
					             % (len(regular_files(backup)), got[1]))
				print("livecheck: a: a 0755 directory refused; %s file(s) backed up" % got[1])

				# b: the reset.
				got = ask(sock, "remove identity " + "cd" * 32)
				if not got.startswith("denied "):
					raise failed("b: a reset naming another key answered %r" % got)
				got = ask(sock, "remove identity " + key)
				if not got.startswith("ok "):
					raise failed("b: the reset answered %r" % got)
				until = time.monotonic() + 20.0
				while d.proc.poll() is None and time.monotonic() < until:
					time.sleep(0.2)
				if d.proc.poll() is None:
					raise failed("b: the node did not stop after its reset")
			finally:
				d.stop()
			left = regular_files(store)
			if left:
				raise failed("b: the reset left %d file(s): %r" % (len(left), left[:3]))
			print("livecheck: b: another key refused; the node wiped its state and stopped")

			# c: restored by copying back.
			shutil.rmtree(store)
			shutil.copytree(backup, store)
			again = command(run, ["--fuzznet-dir=" + store, "--prekey"], None)[PREKEY_HOST]
			if again != key:
				raise failed("c: the restored node is %s, not %s" % (again[:16], key[:16]))
			d = daemon(run, "n2", store, sock)
			try:
				got = ask(sock, "list contact")
				if CONTACT not in got:
					raise failed("c: the restored node lists %r" % got)
			finally:
				d.stop()
			print("livecheck: c: restored by copying back, the same identity and contact")

			# d: one file, and a fresh device.
			file = os.path.join(scratch, "one.fzb")
			fresh = os.path.join(scratch, "fresh")
			os.mkdir(fresh)
			d = daemon(run, "n3", store, sock)
			try:
				got = ask(sock, "put backup-file %s/none/b correct%%20horse" % run.scratch)
				if not got.startswith("error ") or ask(sock, "get backup") != "ok never":
					raise failed("d: a backup not made answered %r and counts as one" % got)
				got = ask(sock, "put backup-file %s correct%%20horse" % file)
				if not got.startswith("ok ") or os.stat(file).st_mode & 0o777 != 0o600:
					raise failed("d: the backup into a file answered %r" % got)
				if ask(sock, "get backup") == "ok never":
					raise failed("d: a host backed up says it never was")
				# NOT KEPT, as a window says when it could not move the file where
				# the person asked: what was said before it stands again (sec 1979).
				if ask(sock, "remove backup") != "ok" or ask(sock, "get backup") != "ok never":
					raise failed("d: a backup said not kept is still counted: %r" % ask(sock, "get backup"))
				got = ask(sock, "put backup-file %s.again correct%%20horse" % file)
				if not got.startswith("ok ") or ask(sock, "get backup") == "ok never":
					raise failed("d: a backup made again answered %r" % got)
				got = ask(sock, "put restore %s correct%%20horse" % file)
				if "in use already" not in got:
					raise failed("d: a restore over a node in use answered %r" % got)
			finally:
				d.stop()
			d = daemon(run, "n4", fresh, sock)
			try:
				other = ask(sock, "get identity")
				got = ask(sock, "put restore %s wrong%%20horse" % file)
				if "wrong passphrase" not in got or ask(sock, "get identity") != other:
					raise failed("d: another passphrase answered %r" % got)
				restored(sock, file, key, "d")
				if CONTACT not in ask(sock, "list contact"):
					raise failed("d: the restored node does not know its contact")
				# ONCE CAUGHT UP, when the restore's mark is spent: asked before,
				# `get backup` answers from the mark, and a node that never wrote
				# the time would pass.
				end = time.monotonic() + 90.0
				while "restored from a backup made at" not in d.log():
					if time.monotonic() > end:
						raise failed("d: the restored node never said when its backup was made")
					time.sleep(0.2)
				if not ask(sock, "get backup").startswith("ok 1"):
					raise failed("d: a node restored from a backup says it was never backed up: %r"
					             % ask(sock, "get backup"))
			finally:
				d.stop()
			print("livecheck: d: restored from one sealed file on a fresh device")

			# e: two devices, the first restored behind what the second holds.
			dirs = [os.path.join(scratch, n) for n in ("one", "two", "one-again")]
			socks = [os.path.join(sock_dir, n) for n in ("one", "two")]
			for p in dirs:
				os.mkdir(p)
			command(run, ["--fuzznet-dir=" + dirs[0], "--new-root"], None)
			span = ["--udp-port=span"]
			a = daemon(run, "a1", dirs[0], socks[0], extra=span)
			b = daemon(run, "b1", dirs[1], socks[1], extra=span)
			try:
				mine = ask(socks[0], "get identity").split()[1]
				expect_join(socks)
				write(socks[0], "x/before", "1")
				holds(socks[1], "x/before", "1", "e: the second never heard the first")
				file = os.path.join(scratch, "two.fzb")
				if not ask(socks[0], "put backup-file %s correct%%20horse" % file).startswith("ok "):
					raise failed("e: fixture: no backup")
				write(socks[0], "x/before", "2")
				write(socks[0], "x/after", "2")
				holds(socks[1], "x/after", "2", "e: the second never heard what came after")
				a.stop()
				a = daemon(run, "a2", dirs[2], socks[0], extra=span)
				restored(socks[0], file, mine, "e")
				refused, end = "", time.monotonic() + 90.0
				while True:
					got = ask(socks[0], "set setting estate x/early 3")
					if got == "ok":
						break
					refused = got
					if not got.startswith("error this device was restored") or time.monotonic() > end:
						raise failed("e: a write just after a restore answered %r" % got)
					time.sleep(0.2)
				if not refused:
					raise failed("e: the restored device wrote before it had caught up")
				if ask(socks[0], "get setting estate x/before") != "ok root 2":
					raise failed("e: caught up, and it has the backup's value still")
				holds(socks[1], "x/early", "3", "e: the restored device is not heard")
				write(socks[0], "x/late", "4")
				holds(socks[1], "x/late", "4", "e: and not after either")
				for who, d in (("first", a), ("second", b)):
					bad = [l for l in d.log().splitlines()
					       if "stopped at a fork" in l and ", 0 stream(s) stopped" not in l]
					if bad:
						raise failed("e: the %s: %s" % (who, bad[0][-160:]))
			finally:
				a.stop()
				b.stop()
			print("livecheck: e: restored beside another device, it caught up before it wrote")

			# f: the other asleep meanwhile, and for longer than it is waited for.
			dirs = [os.path.join(scratch, n) for n in ("early", "asleep", "early-again")]
			socks = [os.path.join(sock_dir, n) for n in ("early", "asleep")]
			for p in dirs:
				os.mkdir(p)
			command(run, ["--fuzznet-dir=" + dirs[0], "--new-root"], None)
			a = daemon(run, "f1", dirs[0], socks[0], extra=span)
			b = daemon(run, "g1", dirs[1], socks[1], extra=span)
			try:
				mine = ask(socks[0], "get identity").split()[1]
				expect_join(socks)
				write(socks[0], "x/before", "1")
				holds(socks[1], "x/before", "1", "f: fixture: the second never heard the first")
				file = os.path.join(scratch, "three.fzb")
				if not ask(socks[0], "put backup-file %s correct%%20horse" % file).startswith("ok "):
					raise failed("f: fixture: no backup")
				for i in range(3):
					write(socks[0], "x/after%d" % i, "2")
				note(socks[0], "written-after")
				holds(socks[1], "x/after2", "2", "f: fixture: the second never heard what came after")
				noted(socks[1], "written-after", "f: fixture: the second never had the note")
				b.stop()
				a.stop()
				a = daemon(run, "f2", dirs[2], socks[0], extra=span)
				restored(socks[0], file, mine, "f")
				end = time.monotonic() + 100.0
				while ask(socks[0], "set setting estate x/lonely 3") != "ok":
					if time.monotonic() > end:
						raise failed("f: with the other asleep, the restored device never takes a write")
					time.sleep(1.0)
				note(socks[0], "written-alone")
				b = daemon(run, "g2", dirs[1], socks[1], extra=span)
				holds(socks[1], "x/lonely", "3", "f: what was written alone never reached the other")
				noted(socks[1], "written-alone", "f: the note written alone never reached the other")
				holds(socks[0], "x/after2", "2", "f: what came after the backup never came back")
				noted(socks[0], "written-after", "f: the note from after the backup never came back")
				noted(socks[0], "written-alone", "f: the note written alone was lost in the mending")
				time.sleep(10.0)
				had = len(a.log())
				write(socks[0], "x/mended", "4")
				holds(socks[1], "x/mended", "4", "f: the two never spoke again", 15.0)
				write(socks[1], "x/back", "5")
				holds(socks[0], "x/back", "5", "f: the second is not heard", 15.0)
				bad = [l for l in a.log()[had:].splitlines()
				       if "fork" in l and ", 0 stream(s) stopped" not in l and ", 0 forked" not in l]
				if bad:
					raise failed("f: still forked: %s" % bad[0][-160:])
			finally:
				a.stop()
				b.stop()
			print("livecheck: f: the other device asleep past the wait, and the two one again when it woke")

			# g: two lines as long as each other, which no round tells apart.
			dirs = [os.path.join(scratch, n) for n in ("even", "even-too", "even-again")]
			socks = [os.path.join(sock_dir, n) for n in ("even", "even-too")]
			for p in dirs:
				os.mkdir(p)
			command(run, ["--fuzznet-dir=" + dirs[0], "--new-root"], None)
			a = daemon(run, "h1", dirs[0], socks[0], extra=span)
			b = daemon(run, "i1", dirs[1], socks[1], extra=span)
			try:
				mine = ask(socks[0], "get identity").split()[1]
				expect_join(socks)
				write(socks[0], "x/before", "1")
				holds(socks[1], "x/before", "1", "g: fixture: the second never heard the first")
				file = os.path.join(scratch, "even.fzb")
				if not ask(socks[0], "put backup-file %s correct%%20horse" % file).startswith("ok "):
					raise failed("g: fixture: no backup")
				write(socks[0], "x/after", "2")
				holds(socks[1], "x/after", "2", "g: fixture: the second never heard what came after")
				b.stop()
				a.stop()
				a = daemon(run, "h2", dirs[2], socks[0], extra=span)
				restored(socks[0], file, mine, "g")
				end = time.monotonic() + 100.0
				while ask(socks[0], "set setting estate x/lonely 3") != "ok":
					if time.monotonic() > end:
						raise failed("g: the restored device never takes a write")
					time.sleep(1.0)
				b = daemon(run, "i2", dirs[1], socks[1], extra=span)
				# A ROUND OR TWO between them, in which nothing is to be seen.
				time.sleep(20.0)
				write(socks[0], "x/next", "4")
				holds(socks[1], "x/next", "4", "g: the act after two even lines never reached the other")
				holds(socks[1], "x/lonely", "3", "g: what was written alone never reached the other")
				holds(socks[0], "x/after", "2", "g: what came after the backup never came back")
				# THE SETTINGS ARE NOT THE PROOF: they reach the other by a path
				# of their own, mended or not. The restored device's own line is,
				# and it is one again only where the fork was met and mended;
				# before the second start it said no other device had answered.
				end = time.monotonic() + 60.0
				while "caught up with another device" not in a.log():
					if time.monotonic() > end:
						raise failed("g: the fork the next act met was never mended")
					time.sleep(1.0)
			finally:
				a.stop()
				b.stop()
			print("livecheck: g: two lines as long as each other, and one again at the next act")

			# h: A THIRD DEVICE that took what was written alone (sec 1780): asleep
			# while the lost one wrote after its backup, awake beside it once it
			# was restored, so it holds the line written alone and not the true
			# one. Once the second wakes and the restored device mends, the third
			# follows the mended line: it holds all the third has of it, and more.
			dirs = [os.path.join(scratch, n) for n in ("lost", "keeper", "third", "lost-again")]
			socks = [os.path.join(sock_dir, n) for n in ("lost", "keeper", "third")]
			for p in dirs:
				os.mkdir(p)
			command(run, ["--fuzznet-dir=" + dirs[0], "--new-root"], None)
			a = daemon(run, "p1", dirs[0], socks[0], extra=span)
			b = daemon(run, "q1", dirs[1], socks[1], extra=span)
			c = daemon(run, "r1", dirs[2], socks[2], extra=span)
			try:
				mine = ask(socks[0], "get identity").split()[1]
				expect_join([socks[0], socks[1]])
				expect_join([socks[0], socks[2]])
				write(socks[0], "x/before", "1")
				holds(socks[1], "x/before", "1", "h: fixture: the second never heard the first")
				holds(socks[2], "x/before", "1", "h: fixture: the third never heard the first")
				file = os.path.join(scratch, "third.fzb")
				if not ask(socks[0], "put backup-file %s correct%%20horse" % file).startswith("ok "):
					raise failed("h: fixture: no backup")
				c.stop()
				write(socks[0], "x/after", "2")
				holds(socks[1], "x/after", "2", "h: fixture: the second never heard what came after")
				b.stop()
				a.stop()
				c = daemon(run, "r2", dirs[2], socks[2], extra=span)
				a = daemon(run, "p2", dirs[3], socks[0], extra=span)
				restored(socks[0], file, mine, "h")
				end = time.monotonic() + 100.0
				while ask(socks[0], "set setting estate x/lonely 3") != "ok":
					if time.monotonic() > end:
						raise failed("h: the restored device never takes a write")
					time.sleep(1.0)
				holds(socks[2], "x/lonely", "3", "h: fixture: the third never took what was written alone")
				b = daemon(run, "q2", dirs[1], socks[1], extra=span)
				# TWO LINES AS LONG AS EACH OTHER until the next act (sec 1776): it
				# is what the restored device meets the fork at, and mends.
				time.sleep(20.0)
				write(socks[0], "x/next", "4")
				# THE PROOF IS THE THIRD'S OWN WORD, the settings reaching it by a
				# way of their own whatever its journal holds: it followed, and from
				# then its rounds stop at no fork.
				written = time.monotonic()
				end = written + 150.0
				while "followed past a fork" not in c.log():
					if time.monotonic() > end:
						raise failed("h: the third never followed the mended line")
					time.sleep(1.0)
				followed = time.monotonic() - written
				time.sleep(15.0)
				had = len(c.log())
				write(socks[0], "x/later", "5")
				holds(socks[2], "x/later", "5", "h: the restored device's next act never reached the third")
				holds(socks[2], "x/after", "2", "h: what came after the backup never reached the third")
				time.sleep(15.0)
				bad = [l for l in c.log()[had:].splitlines()
				       if "fork" in l and ", 0 stream(s) stopped" not in l and ", 0 forked" not in l
				       and "followed past a fork" not in l]
				if bad:
					raise failed("h: the third still forked: %s" % bad[0][-160:])
				# ONE MENDING: the third's copy of what was written alone, met in a
				# push before the third followed, taught the restored device
				# nothing, and it did not start again for it (sec 1780).
				mendings = a.log().count("starting again to take them in")
				if mendings != 1:
					raise failed("h: the restored device mended %d time(s), not once" % mendings)
			finally:
				a.stop()
				b.stop()
				c.stop()
			print("livecheck: h: a third device that took what was written alone followed the mended line, "
			      "%.0f s after the act that met the fork" % followed)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741: a reaped daemon's pid, handed to
						# another run's daemon of the same binary, is not this run's.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a node's identity was backed up, reset and restored")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
