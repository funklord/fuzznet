#!/usr/bin/env python3
"""A host that was away does not wake again what was served, nor say it never answered: sec 2213.

Three stores over loopback, a machine each: R a root, H, and T the target. Run against `make
fuzznetd-faults`' daemon, whose rounds, silence, turns and alarm are made short; the packet is
caught on a port of this script's.

    a  T turned on by R while it is off, H knowing it; H stopped, T up, and stopped by hand: H
       back, it wakes T no more, T having said that it was served
    b  T turned on, and never up: woken for as long as an `on` is waited on, and no longer
    c  T held by H, woken without answering, and let go; held again later, it is not said to have
       been silent through its wakes until it has been, this time -- and then it is

Against a daemon from before, each of a, b and c fails; a second argument says where to begin.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline, each
daemon in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0
MAC = bytes.fromhex("aabbccddeeff")
MAGIC = b"\xff" * 6 + MAC * 16
ON_WAKES_S = 40
ALARM_S = 25
TUNES = {"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_WAKE_SILENT_MS": "4000", "FZN_TUNE_HOSTUP_PASS_MS": "1000",
         "FZN_TUNE_WAKE_TURN_MS": "5000", "FZN_TUNE_LATELY_READ_MS": "1000",
         "FZN_TUNE_WAKE_ALARM_MS": str(ALARM_S * 1000), "FZN_TUNE_ALARMS_EVERY_MS": "1000", "FZN_TUNE_ALARM_GRACE_MS": "1000",
         "FZN_TUNE_SPEAK_STEP_MS": "1000"}


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_wake_again.py PATH_TO_FUZZNETD [a|b|c]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update(TUNES)
	who = ["r", "h", "t"]
	begin = argv[2] if len(argv) == 3 else "a"
	base = free_slot(44000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	catch = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	catch.bind(("127.0.0.1", 0))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, times = {}, []

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
			os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run-" + k)
			os.makedirs(os.environ["XDG_RUNTIME_DIR"], 0o700, exist_ok=True)
			times.append(k)
			started[k] = daemon(run, "%s-%d" % (k, len(times)), dirs[k], socks[k], extra=extra)
			until(lambda: "%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def packets(seconds):
			"""How many magic packets come in so long."""
			n, end = 0, time.monotonic() + seconds
			while (left := end - time.monotonic()) > 0:
				catch.settimeout(left)
				try:
					n += catch.recv(256) == MAGIC
				except socket.timeout:
					break
			return n

		def alarmed():
			return "fzn.hostup.wake." in ask(socks["h"], "list alarm")

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in who[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
			t = ask(socks["t"], "get identity").split()[1]
			expect(socks["t"], "t", "set setting host host/wake lan %s 127.0.0.1:%d"
			       % (":".join("%02x" % b for b in MAC), catch.getsockname()[1]), "ok")
			for k in ("r", "h"):
				until("how T is woken never reached %s" % k,
				      lambda: " lan%20" in ask(socks[k], "get setting host=%s host/wake" % t), 60.0)

			def turned_on(k):
				return t[:16] in ask(socks[k], "list listed hoston")

			if begin == "a":
				# a: H knows of the `on` and was off when T was up.
				started["t"].stop()
				expect(socks["r"], "r", "set hostup %s on" % t[:16], "ok")
				until(lambda: "a: the on never reached H: %r" % ask(socks["h"], "list listed hoston"), lambda: turned_on("h"), 40.0)
				started["h"].stop()
				up("t")
				time.sleep(12.0)
				until("a: R never heard T", lambda: ask(socks["r"], "get hostup " + t[:16]).startswith("ok"), 20.0)
				started["t"].stop()
				packets(0.5)
				if packets(6.0):
					raise failed("a: R itself woke T again")
				up("h")
				n = packets(15.0)
				if n:
					raise failed("a: H, away while T was up, woke it again: %d packet(s)" % n)
				print("livecheck: a: one away while the target was up did not wake it again")
			elif begin != "c":
				started["t"].stop()
			if begin != "c":
				# b: an `on` nobody serves is waited on so long, and no longer.
				for k in ("r", "h"):
					started[k].stop()
				os.environ["FZN_TUNE_ON_WAKES_MS"] = str(ON_WAKES_S * 1000)
				for k in ("r", "h"):
					up(k)
				time.sleep(4.0)
				packets(0.5)
				expect(socks["r"], "r", "set hostup %s on" % t[:16], "ok")
				if not packets(ON_WAKES_S - 5.0):
					raise failed("b: T turned on was woken by none")
				packets(15.0)
				n = packets(70.0)
				if n:
					raise failed("b: an on nobody served woke T for longer than it is waited on: %d packet(s)" % n)
				print("livecheck: b: an on that nobody serves ends by itself")
			else:
				started["t"].stop()

			# c: ONE SILENCE IS NOT THE NEXT ONE'S. R is stopped, so that H is the one to wake it.
			started["r"].stop()
			time.sleep(5.0)
			expect(socks["h"], "h", "add hostup %s night 3600" % t[:16], "ok")
			if not packets(20.0):
				raise failed("c: T held and silent was not woken")
			expect(socks["h"], "h", "remove hostup %s night" % t[:16], "ok")
			time.sleep(ALARM_S + 5.0)
			expect(socks["h"], "h", "add hostup %s night 3600" % t[:16], "ok")
			end = time.monotonic() + ALARM_S - 10.0
			while time.monotonic() < end:
				if alarmed():
					raise failed("c: held again, T was at once said never to have answered")
				time.sleep(0.5)
			until("c: T silent through its wakes was not said", alarmed, 60.0)
			print("livecheck: c: held anew, it was given its time to answer")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
			catch.close()
	print("livecheck: a host that was away wakes again nothing that was served")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
