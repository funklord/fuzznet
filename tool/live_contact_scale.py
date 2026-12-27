#!/usr/bin/env python3
"""A contact whose estate is large: every host of it learned, by sums. Sec 2140.

Two stores over loopback, each a root: B, whose estate has MEMBERS more hosts,
each run for a round so that B holds its prekey and stopped, and advertises them; and A, its contact. Rounds of 3 s.
Run against `make fuzznetd-faults`' daemon.

    a  A comes to hold every host of B's: past 255, where the plain listing's
       place in the list ended, a byte, and the offers alone brought the rest
    b  over WINDOW_ROUNDS of A's rounds, nothing changing, what the two tell each
       other of devices is bounded by STANDING_KIB a round: every device was
       offered and listed every round, some 0.4 KiB each both ways here
    c  one more host, joined since, is known to A within SOON of B's rounds

Against a daemon that lists every device each round, b fails: 123 KiB, measured
2026-12-27, where by sums it is 8.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_estate_sums import answering, transfer  # noqa: E402
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 800.0

MEMBERS = 300
ROUND_S = "3"
WINDOW_ROUNDS = 8
STANDING_KIB = 24.0
SOON = 12


def main(argv):
	if len(argv) != 2:
		print("usage: live_contact_scale.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	base = free_slot(20000, 400, 30, 400)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ("a", "b")}
		socks = {k: os.path.join(sock_dir, k) for k in ("a", "b")}
		port = {"a": base, "b": base + 1}
		started, prekeys = {}, {}

		def member(i):
			"""A host's prekey, its store made."""
			d = os.path.join(scratch, "m%d" % i)
			os.mkdir(d)
			return command(run, ["--fuzznet-dir=" + d, "--prekey"], None)

		def once(i):
			"""Member `i` run until its first round is over, which carries its
			prekey to B, and stopped."""
			tag = "m%d" % i
			m = daemon(run, tag, os.path.join(scratch, tag), os.path.join(sock_dir, tag),
			           extra=["--udp-port=%d" % (base + 2 + i), "--root-at", "127.0.0.1", str(port["b"])])
			try:
				m.wait_for(ROUND_DONE_RE, tag + "'s first round")
			finally:
				m.stop()

		def up(k, tag):
			started[k] = daemon(run, tag, dirs[k], socks[k], extra=["--udp-port=%d" % port[k]])
			until = time.monotonic() + 120.0
			while not answering(socks[k]):
				if time.monotonic() > until:
					raise failed("%s: not answering" % k)
				time.sleep(0.2)

		def rounds(k):
			return len(ROUND_DONE_RE.findall(started[k].log()))

		def held():
			"""How many of B's hosts A holds."""
			words = ask(socks["a"], "list device bea").split()
			return int(words[1]) if len(words) > 1 and words[0] == "ok" else 0

		try:
			for k in ("a", "b"):
				os.mkdir(dirs[k])
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				prekeys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
			with ThreadPoolExecutor(max_workers=8) as pool:
				hosts = list(pool.map(member, range(MEMBERS + 1)))
			for i, prekey in enumerate(hosts):
				card = command(run, ["--fuzznet-dir=" + dirs["b"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + os.path.join(scratch, "m%d" % i), "--accept=" + card,
				              "--join"], None)
			for k in ("a", "b"):
				up(k, k + "1")
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
				expect(socks[k], k, "set setting estate routing/advertise 1", "ok")
			with ThreadPoolExecutor(max_workers=12) as pool:
				list(pool.map(once, range(MEMBERS)))
			print("livecheck: %d hosts of B's joined and run a round" % MEMBERS)
			expect(socks["b"], "b", "add contact ann " + prekeys["a"][4:68], "ok")
			expect(socks["a"], "a", "add contact bea " + prekeys["b"][4:68], "ok")
			card = ask(socks["b"], "grant share ann " + prekeys["a"])
			if not card.startswith("ok "):
				raise failed("grant share answered %r" % card)
			card_path = os.path.join(scratch, "card")
			with open(card_path, "w") as f:
				f.write(card.split(" ", 1)[1])
			expect(socks["a"], "a", "add received bea 127.0.0.1 %d %s" % (port["b"], card_path), "ok")

			# a: all of them, B itself among them.
			began, until = time.monotonic(), time.monotonic() + 240.0
			while held() != MEMBERS + 1:
				if time.monotonic() > until:
					raise failed("a: A holds %d of B's %d hosts after %.0f s"
					             % (held(), MEMBERS + 1, time.monotonic() - began))
				time.sleep(1.0)
			print("livecheck: a: A holds all %d of B's hosts, in %.0f s"
			      % (MEMBERS + 1, time.monotonic() - began))

			# b: nothing changing.
			time.sleep(3 * float(ROUND_S))
			at, before = rounds("a"), transfer(socks["a"]).get("contact-devices", 0)
			until = time.monotonic() + 240.0
			while rounds("a") - at < WINDOW_ROUNDS:
				if time.monotonic() > until:
					raise failed("b: A ran %d rounds of %d" % (rounds("a") - at, WINDOW_ROUNDS))
				time.sleep(0.5)
			ran = rounds("a") - at
			kib = (transfer(socks["a"]).get("contact-devices", 0) - before) / 1024.0 / ran
			print("livecheck: b: %.1f KiB a round of contacts' devices, over %d rounds (bound %.1f)"
			      % (kib, ran, STANDING_KIB))
			if not 0.0 < kib <= STANDING_KIB:
				raise failed("b: %.1f KiB a round of contacts' devices, not above 0 and within %.1f"
				             % (kib, STANDING_KIB))

			# c: one more.
			once(MEMBERS)
			at = rounds("b")
			while held() != MEMBERS + 2:
				if rounds("b") - at > SOON:
					raise failed("c: A holds %d of B's %d hosts after %d of B's rounds"
					             % (held(), MEMBERS + 2, rounds("b") - at))
				time.sleep(0.5)
			print("livecheck: c: a host joined since was known to A within %d of B's rounds"
			      % max(1, rounds("b") - at))
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for d in started.values():
				print("%s: %s" % (d.tag, "\n  ".join(d.log().splitlines()[-12:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a contact's %d hosts are learned whole and cost sums alone" % (MEMBERS + 2))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
