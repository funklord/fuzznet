#!/usr/bin/env python3
"""A machine needed and silent is woken by one of the others at a time: sec 2213.

Five stores over loopback, a machine each: R a root and four members joined to it, T the target
one of them. Every machine of an estate sent the wake, once a minute, and in an estate past a round's
siblings most of them called a machine that was up silent. Run against `make fuzznetd-faults`'
daemon, whose rounds, silence and turns are made short; the packet is caught on a port of this
script's.

    a  T held by one and stopped: of four machines one sends the packet, and no other does for as
       long as its turn lasts
    b  that one stopped too: the next sends it, a turn after, and no other
    c  T up again, and each of the five asking one sibling a round, an estate past a turn: T is held, is
       silent to each of them for longer than a silence, and is woken by none
    d  T stopped: woken by one, once it was asked and did not answer

Against a daemon where each wakes for itself, a counts four packets; `up` as a second argument
passes a and b by, and c counts them.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline, each
daemon in its own process group, and every daemon checked gone.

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

live_trim.DEADLINE = time.monotonic() + 420.0
MAC = bytes.fromhex("aabbccddeeff")
MAGIC = b"\xff" * 6 + MAC * 16
TURN_S = 25
TUNES = {"FZN_TUNE_PULL_EVERY": "3", "FZN_TUNE_WAKE_SILENT_MS": "15000", "FZN_TUNE_HOSTUP_PASS_MS": "1000",
         "FZN_TUNE_WAKE_TURN_MS": str(TURN_S * 1000), "FZN_TUNE_LATELY_READ_MS": "1000"}
WOKE_RE = re.compile(r"(?:woke|could not wake) host ")


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_wake_once.py PATH_TO_FUZZNETD [up]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update(TUNES)
	who = ["r", "t", "m1", "m2", "m3"]
	members = [k for k in who if k != "t"]
	base = free_slot(42000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	catch = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	catch.bind(("127.0.0.1", 0))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, keys, logs, woke = {}, {}, [], {}

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			# A MACHINE EACH, and a runtime directory: the claim `wake` is a machine's.
			os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
			os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run-" + k)
			os.makedirs(os.environ["XDG_RUNTIME_DIR"], 0o700, exist_ok=True)
			logs.append(k)
			started[k] = daemon(run, "%s-%d" % (k, len(logs)), dirs[k], socks[k], extra=extra)

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def answering(ks):
			for k in ks:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)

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

		def first_packet(what, wait):
			if not packets_until(wait):
				raise failed(what)

		def packets_until(wait):
			end = time.monotonic() + wait
			while (left := end - time.monotonic()) > 0:
				catch.settimeout(left)
				try:
					if catch.recv(256) == MAGIC:
						return True
				except socket.timeout:
					break
			return False

		def wakers(ks):
			return [k for k in ks if len(WOKE_RE.findall(started[k].log())) > woke.get(k, 0)]

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in who[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
			answering(who)
			for k in who:
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
			keys["r"] = ask(socks["r"], "get identity").split()[1]
			expect(socks["t"], "t", "set setting host host/wake lan %s 127.0.0.1:%d"
			       % (":".join("%02x" % b for b in MAC), catch.getsockname()[1]), "ok")
			expect(socks["m1"], "m1", "add hostup %s job 3600" % keys["t"][:16], "ok")
			until("the hold, how T is woken and each one's machine never reached every member",
			      lambda: all(ask(socks[k], "get hostup " + keys["t"][:16]).startswith("ok held")
			                  and " lan%20" in ask(socks[k], "get setting host=%s host/wake" % keys["t"])
			                  and all(ask(socks[k], "get setting host=%s host/machine" % keys[o]).startswith("ok ")
			                          and "absent" not in ask(socks[k], "get setting host=%s host/machine" % keys[o])
			                          for o in members)
			                  for k in members), 90.0)
			time.sleep(6.0)
			left = list(members)
			if len(argv) == 2:
				# a: one sends it. WHAT WAS SENT BEFORE, as the hosts came up and T was slow, is not counted.
				packets(0.5)
				woke.update((k, len(WOKE_RE.findall(started[k].log()))) for k in left)
				started["t"].stop()
				first_packet("a: T held and silent was woken by none", 60.0)
				more = packets(TURN_S - 8.0)
				time.sleep(1.0)
				did = wakers(left)
				if more or len(did) != 1:
					raise failed("a: of %d machines %r woke T, %d packets" % (len(left), did, more + 1))
				print("livecheck: a: of %d machines one woke the one needed, a packet in its turn" % len(left))

				# b: the next, where that one is gone.
				started[did[0]].stop()
				left.remove(did[0])
				first_packet("b: the first gone, no other woke T", 2.0 * TURN_S + 20.0)
				more = packets(TURN_S - 12.0)
				time.sleep(1.0)
				if more or len(wakers(left)) != 1:
					raise failed("b: of %d machines %r woke T, %d packets" % (len(left), wakers(left), more + 1))
				print("livecheck: b: that one gone too, the next woke it")

			# c: past a round's siblings, one that is up is silent to most, and woken by none.
			for k in who:
				started[k].stop()
			os.environ["FZN_TUNE_SIBLINGS_A_ROUND"] = "1"
			os.environ["FZN_TUNE_PULL_EVERY"] = "6"
			left = list(members)
			for k in who:
				up(k)
			answering(who)
			time.sleep(20.0)
			packets(0.5)
			woken = packets(80.0)
			if woken:
				raise failed("c: T up, and %d packet(s) sent to wake it, by %r" % (woken, wakers(left)))
			print("livecheck: c: one that is up, and heard once in a turn of many, is woken by none")

			# d: and once it is off, by one, having asked it.
			started["t"].stop()
			first_packet("d: T held and off was woken by none", 90.0)
			print("livecheck: d: stopped, it was asked, and woken")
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
	print("livecheck: a machine needed and silent is woken by one of the others at a time")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
