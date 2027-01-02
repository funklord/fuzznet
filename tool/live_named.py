#!/usr/bin/env python3
"""Named files landed where they are wanted, sec 1821, on real daemons.

    a  R publishes `block-ads`, a list of 20000 lines; A sets where it lands
       (`named/block-ads`) and finds it there, byte for byte, its sha256
       beside it, `landed` in its listing; R, which asked for it nowhere,
       lists `-`
    b  R publishes a second version: A lands it, and every read of the path
       meanwhile was the first version or the second, never part of one
    c  the estate's `named-publishers` names A alone: R's next publish is
       refused, and A lists R's standing pointer as refused
    d  A, now the publisher, wants `allow-list` in a directory not there yet:
       an alarm, `fzn.named.allow-list`, until the directory is made and the
       file lands, when its check says nothing and the alarm is cleared
       (secs 1817, 1821). The faults build, for its tunes.
    e  another program of A's machine lands block-ads at that path now (sec 1948): this script
       holds the path's lock, and A's next version waits; let go, it lands

BOUNDED FROM INSIDE as live_objects.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import fcntl
import hashlib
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

live_trim.DEADLINE = time.monotonic() + 400.0


TUNES = {"FZN_TUNE_ALARMS_EVERY_MS": "1000", "FZN_TUNE_ALARM_GRACE_MS": "2000",
         "FZN_TUNE_NAMED_FAIL_ALARM_MS": "2000", "FZN_TUNE_NAMED_EVERY_MS": "1000"}


def main(argv):
	if len(argv) != 3:
		print("usage: live_named.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	# THE FAULTS BUILD'S TUNES: a pass a second, and a name not landed an
	# alarm in two seconds where it is two minutes.
	os.environ.update(TUNES)
	base = free_slot(43000, 4, 500, 2)
	port = {"r": str(base), "a": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		# THE MACHINE'S LOCKS this run's alone, never the user's own (sec 1948).
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, name=None):
			started[who] = daemon(run, name or who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def published(who, line):
			"""`add named ...`, asked again while the node waits on a peer, as a client does."""
			until = time.monotonic() + 30.0
			while True:
				got = said(who, line)
				if got.startswith("ok") or "ask again" not in got or time.monotonic() > until:
					return got
				time.sleep(0.5)

		def polled(who, line, test, what, wait=15.0):
			until = time.monotonic() + wait
			while True:
				got = said(who, line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got, what))
				time.sleep(0.3)

		def version(n):
			path = os.path.join(scratch, "v%d.txt" % n)
			with open(path, "w") as f:
				for i in range(20000):
					f.write("ads%d.example.%d.invalid\n" % (i, n))
			with open(path, "rb") as f:
				data = f.read()
			return path, data

		try:
			os.mkdir(dirs["r"])
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			up("r")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			os.mkdir(dirs["a"])
			up("a")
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

			# a: published on R, landed on A where A asked for it.
			v1, d1 = version(1)
			got = published("r", "add named block-ads " + v1).split()
			if got[:1] != ["ok"] or got[1] != hashlib.sha256(d1).hexdigest() or got[2] != str(len(d1)):
				raise failed("a: add named answered %r" % got)
			land = os.path.join(scratch, "landed", "block-ads")
			os.mkdir(os.path.dirname(land))
			expect(socks["a"], "a", "set setting host named/block-ads " + land, "ok")
			polled("a", "list named", lambda g: "block-ads," in g and g.endswith(",landed"),
			       "not landed", 150.0)
			with open(land, "rb") as f:
				if f.read() != d1:
					raise failed("a: what landed is not what R published")
			with open(land + ".sha256") as f:
				if f.read() != hashlib.sha256(d1).hexdigest():
					raise failed("a: the sha256 beside it is not the file's")
			if not said("r", "list named").endswith(",-"):
				raise failed("a: R, wanting it nowhere, lists %r" % said("r", "list named"))
			# THE FIRST VERSION'S ROOT: R has put this one file alone.
			files = said("r", "list file").split()[3:]
			if len(files) != 1:
				raise failed("a: R lists %r, not the one file it put" % files)
			first_root = files[0].split(",")[0]
			print("livecheck: a: R published a 20000-line list and A landed it, sha256 beside it")
			listed = __import__("subprocess").run([cli, "named-list", "--node-socket", socks["a"]],
			                                       capture_output=True, timeout=30).stdout.decode()
			if "block-ads" not in listed or "landed" not in listed:
				raise failed("a2: fuzznet named-list said %r" % listed)
			print("livecheck: a2: fuzznet named-list says it landed")

			# b: a second version, and no read ever half of one.
			v2, d2 = version(2)
			got = published("r", "add named block-ads " + v2).split()
			if got[:1] != ["ok"]:
				raise failed("b: the second publish answered %r" % got)
			until = time.monotonic() + 150.0
			reads = 0
			while True:
				with open(land, "rb") as f:
					now = f.read()
				reads += 1
				if now not in (d1, d2):
					raise failed("b: a read of the path was neither version (%d bytes)" % len(now))
				if now == d2:
					break
				if time.monotonic() > until:
					raise failed("b: the second version never landed")
				time.sleep(0.05)
			print("livecheck: b: the second version landed; %d reads, each whole" % reads)
			# b2: A let go the first version it had landed; R, its publisher, keeps it.
			v1_root = first_root
			polled("a", "get file " + v1_root, lambda g: not g.startswith("ok "),
			       "A still holds the first version", 30.0)
			if not said("r", "get file " + v1_root).startswith("ok "):
				raise failed("b2: R, the publisher, let go of what it put")
			print("livecheck: b2: A let go the version before; R keeps it")

			# c: only A may publish: R refused, and R's pointer listed refused on A.
			a_key = said("a", "get identity").split()[1][:16]
			expect(socks["r"], "r", "set setting estate named-publishers " + a_key, "ok")
			polled("r", "add named block-ads " + v1, lambda g: g.startswith("denied"),
			       "R still publishes", 30.0)
			polled("a", "list named", lambda g: g.endswith(",refused"),
			       "A still takes R's pointer", 90.0)
			print("livecheck: c: with A the only publisher, R was refused and its pointer too")

			# d: a name that cannot land is an alarm, cleared by its landing
			# (secs 1817, 1821): A wants it in a directory not there yet.
			v3, d3 = version(3)
			if published("a", "add named allow-list " + v3).split()[:1] != ["ok"]:
				raise failed("d: A could not publish allow-list")
			nowhere = os.path.join(scratch, "not-yet", "allow-list")
			expect(socks["a"], "a", "set setting host named/allow-list " + nowhere, "ok")
			try:
				polled("a", "list alarm 0", lambda g: ",fzn.named.allow-list,error," in g,
				       "no alarm for a name that cannot land", 60.0)
			except failed as e:
				raise failed("%s; A lists %r, and %s %s" % (e, said("a", "list named"), nowhere,
				                                            "is there" if os.path.exists(nowhere) else "is not"))
			# AND SAID WHOLE, with nothing after the answer, sec 2317.
			why = re.findall(r"allow-list held and not written to \S+: (.*)", started["a"].log())
			if not why or any(w.strip() != "error the disk refused" for w in why):
				raise failed("d: why it cannot land reads %r" % why[:2])
			os.mkdir(os.path.dirname(nowhere))
			polled("a", "list named", lambda g: "allow-list," in g and ",landed" in g.split("allow-list,")[1].split()[0],
			       "allow-list did not land once it could", 60.0)
			polled("a", "list alarm 0", lambda g: "fzn.named.allow-list" not in g,
			       "the alarm stood after the file landed", 60.0)
			print("livecheck: d: a name that could not land was an alarm, cleared when it landed")

			# e: ONE PROGRAM LANDS A PATH AT A TIME, sec 1948: the path's lock held here, as
			# another program of A's machine would while it lands there.
			digest = 1469598103934665603
			for byte in land.encode():
				digest = ((digest ^ byte) * 1099511628211) % (1 << 64)
			# WHERE THE DAEMON TAKES IT: the machine's for root, this run's runtime directory else.
			lock_dir = "/run/fuzznet" if os.geteuid() == 0 else os.path.join(os.environ["XDG_RUNTIME_DIR"], "fuzznet")
			os.makedirs(lock_dir, exist_ok=True)
			lock = open(os.path.join(lock_dir, "named-%016x.lock" % digest), "w")
			fcntl.flock(lock, fcntl.LOCK_EX)
			try:
				v3, d3 = version(3)
				got = published("a", "add named block-ads " + v3)
				if not got.startswith("ok"):
					raise failed("e: the third publish answered %r" % got)
				time.sleep(15.0)
				with open(land, "rb") as f:
					if f.read() == d3:
						raise failed("e: A landed at a path another program of its machine was landing at")
			finally:
				lock.close()
			until = time.monotonic() + 60.0
			while True:
				with open(land, "rb") as f:
					if f.read() == d3:
						break
				if time.monotonic() > until:
					raise failed("e: the lock let go, the third version never landed")
				time.sleep(0.5)
			print("livecheck: e: with the path's lock held elsewhere A waited, and landed once it was let go")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-30:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			# AND THE REASON AGAIN, last: live_all shows a failure's last lines, and the daemons'
			# tails hid it (the NAS gate of 2026-12-23 said only what A logged).
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: named files landed where they were wanted")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
