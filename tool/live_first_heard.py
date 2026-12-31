#!/usr/bin/env python3
"""A host first heard is asked again at once: `make livecheck`, sec 2008, vscp's
(20261224T1330Z).

    B is of A's estate and stopped. A asks it a call until A's rounds have found
    it silent, and goes on asking as a view does, which starts a round of A's
    that looks for B and misses it. B is started 4 s after that round, asked
    of nothing meanwhile: A's next call of it, asked every second, is answered
    within 3 s of B's start

Against a daemon that leaves a host its rounds found silent alone until a round
of its own hears it, the call is refused "did not answer its last rounds" until
the next round A starts for being asked of it, half as long after the last as B
has been silent (sec 2260), or its timed one, up to a minute.

BOUNDED: one deadline; each daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0
# A host that answers has no such procedure, and says so.
ANSWERED = "error no procedure ask there"
# B STARTED AFTER THE ROUND THAT LOOKED FOR IT ENDED, once what that round asked
# of it has been given up (3 s), and nothing asked of it meanwhile: B answering an
# ask still being sent again would be heard as an answer, which is not what is
# tested. B's own first round asks A at its start.
AFTER_S = 4.0
WITHIN_S = 3.0


def main(argv):
	if len(argv) != 2:
		print("usage: live_first_heard.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43000, 1, 5000, 2)
	ports = {"a": base, "b": base + 1}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in ports}
		up, runs = {}, [0]

		def start(who):
			runs[0] += 1
			up[who] = daemon(run, "%s%d" % (who, runs[0]), os.path.join(scratch, who), socks[who],
			                 extra=["--udp-port=%d" % ports[who]])

		def until(what, test, within, every=2.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except OSError:
					pass	# starting again in place
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def reached_at(who):
			until("fixture: %s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 %d" % ports[who]) == "ok", 20.0)

		def call_b():
			return ask(socks["a"], "rrpc ask at %s auth none" % b)

		def rounds():
			return sum("a round with " in l for l in up["a"].log().splitlines())

		def round_ended(had):
			"""Whether a round begun after the first `had` has ended."""
			lines = up["a"].log().splitlines()
			began = [i for i, l in enumerate(lines) if "a round with " in l]
			return len(began) > had and any("a round's end" in l for l in lines[began[-1]:])

		try:
			for who in ports:
				os.mkdir(os.path.join(scratch, who))
			command(run, ["--fuzznet-dir=" + os.path.join(scratch, "a"), "--new-root"], None)
			for who in ports:
				start(who)
				reached_at(who)
			root = key("a", 2)
			code = ask(socks["a"], "add invite delegable").split()
			if code[:1] != ["ok"] or not ask(socks["b"], "add join " + code[1]).startswith("ok"):
				raise failed("fixture: B did not ask A: %r" % code[:1])
			until("fixture: B never joined A", lambda: key("b", 2) == root, 60.0)
			reached_at("b")
			b = key("b")
			until("fixture: A never reached B", lambda: call_b() == ANSWERED, 90.0)

			up.pop("b").stop()
			until("fixture: with B stopped, A's rounds never found it silent",
			      lambda: "did not answer its last rounds" in call_b(), 120.0)
			# THE ROUND THAT BEING ASKED STARTS, which misses B, and its end.
			had = rounds()
			until("fixture: asked of B, A never looked for it",
			      lambda: "did not answer its last rounds" in call_b() and round_ended(had), 90.0, 1.0)
			time.sleep(AFTER_S)
			start("b")
			began = time.monotonic()
			until("B started, and A still says it did not answer %.0f s later" % WITHIN_S,
			      lambda: call_b() == ANSWERED, WITHIN_S, 1.0)
			print("livecheck: a host started after it was looked for is reached in %.1f s"
			      % (time.monotonic() - began))
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in up.values():
				d.stop()
	print("livecheck: a host first heard is asked again at once")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
