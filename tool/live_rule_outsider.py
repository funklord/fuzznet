#!/usr/bin/env python3
"""A rule's load is not a contact's to make, nor a refused sender's: sec 2131.

Three stores over loopback: A a root, B a device of A's estate, C another person's. B and C
name a rule in everything they ask A (FZN_TUNE_NAMES_RULE, the fault build's: an id of eight
equal bytes, 11 for B and 22 for C), as a host that lies would.
Run against `make fuzznetd-faults`' daemon.

    a  C a contact of A's, its requests served: not counted for the rule they name
    b  B's, of the estate, are
    c  B taken out, and asking on: refused, and counted no more

Against a daemon that counts what any request names, a and c fail: a contact, or a device
taken out, then has any rule whose text can be guessed suspended for the estate.

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0
# A PREKEY'S HOST KEY, in its hex.
PREKEY_HOST = slice(4, 68)
RULE = {"b": 0x11, "c": 0x22}
UNCOUNTED = "names the rule %s and is not counted for it: %s"


def main(argv):
	if len(argv) != 2:
		print("usage: live_rule_outsider.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "2"
	who = ["a", "b", "c"]
	base = free_slot(39000, 64, 15, len(who))
	port = {k: str(base + i) for i, k in enumerate(who)}
	rid = {k: "%02x" % v * 8 for k, v in RULE.items()}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}

		def said(k, line):
			return ask(socks[k], line).strip()

		def does(k, line):
			got = said(k, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (k, got[:300], line))
			return got

		def polled(test, what, within=60.0):
			until = time.monotonic() + within
			while not test():
				if time.monotonic() > until:
					raise failed(what())
				time.sleep(0.3)

		def served(k):
			"""How many of the requests naming K's rule A counts as served for it."""
			cost = said("a", "get rule-cost " + rid[k]).split()
			return int(cost[5].split(",")[3]) if len(cost) > 5 and cost[0] == "ok" else 0

		def up(k):
			if k in RULE:
				os.environ["FZN_TUNE_NAMES_RULE"] = str(RULE[k])
			try:
				started[k] = daemon(run, k, dirs[k], socks[k], extra=["--udp-port=" + port[k]])
			finally:
				os.environ.pop("FZN_TUNE_NAMES_RULE", None)
			return started[k]

		def uncounted(k, why):
			return started["a"].log().count(UNCOUNTED % (rid[k], why))

		try:
			for k in who:
				os.mkdir(dirs[k])
				if k != "b":
					command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				up(k)
				if k != "b":
					started[k].wait_for(ROUND_DONE_RE, "%s's first round" % k)
					does(k, "set setting host net/address 127.0.0.1 " + port[k])

			# a: C a contact.
			does("c", "add contact alice " + does("a", "get card alice").split(" ", 1)[1] + " as carol")
			c_key = does("c", "get identity").split()[2]
			polled(lambda: c_key in said("a", "list request"), lambda: "a: A never had C's request")
			does("a", "grant request %s carol" % c_key)
			polled(lambda: uncounted("c", "its sender is a contact") >= 3,
			       lambda: "a: A served %d request(s) of C's naming a rule"
			               % uncounted("c", "its sender is a contact"), 90.0)
			if served("c"):
				raise failed("a: %d of a contact's requests counted for the rule they name" % served("c"))
			print("livecheck: a: %d of C's requests served as a contact's, none counted for the rule they name"
			      % uncounted("c", "its sender is a contact"))

			# b: B of the estate.
			code = does("a", "add invite delegable").split()[1]
			polled(lambda: said("b", "add join " + code).startswith("ok"), lambda: "b: B never joined A", 20.0)
			polled(lambda: said("b", "status").startswith("ok "), lambda: "b: B not answering")
			expect(socks["b"], "b", "set setting host net/address 127.0.0.1 " + port["b"], "ok")
			polled(lambda: served("b") >= 3, lambda: "b: %d of B's requests counted for the rule they name"
			       % served("b"), 90.0)
			print("livecheck: b: %d of B's requests, a device's of the estate, counted" % served("b"))

			# c: B taken out. What it asked before A refused it is counted; then no more.
			b_key = does("b", "get prekey").split()[1][PREKEY_HOST]
			does("a", "revoke peer " + b_key)
			polled(lambda: uncounted("b", "it was refused") > 0,
			       lambda: "c: A refused no request of B's naming a rule; %d counted" % served("b"), 90.0)
			before, refused = served("b"), uncounted("b", "it was refused")
			polled(lambda: uncounted("b", "it was refused") >= refused + 3,
			       lambda: "c: B, taken out, asked no more", 90.0)
			if served("b") != before:
				raise failed("c: %d refused requests counted for the rule they name" % (served("b") - before))
			print("livecheck: c: B taken out, %d of its requests refused and none counted"
			      % uncounted("b", "it was refused"))
		except (failed, OSError, IndexError) as e:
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
	print("livecheck: only a host of the estate, its request granted, is counted for the rule it names")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
