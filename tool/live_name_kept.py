#!/usr/bin/env python3
"""What a host said of itself while it was alone, once it is put in charge: `make livecheck`, sec 2257.

A made the estate. B was a host of its own first and gave itself a name; it joined, took another
name, and was then put in charge by A. C joined after that, and has all of it at once.

    a  B goes by its later name at B, A and C, though the first was given at a rank it holds again
    b  taken out of charge and named once more, it goes by that at all three
    c  and none of them holds a row of it that another lacks

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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

live_trim.DEADLINE = time.monotonic() + 270.0
WHO = ("a", "b", "c")
NAME = "host/name"


def main(argv):
	if len(argv) != 2:
		print("usage: live_name_kept.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(33600, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def names():
			"""What each has B go by."""
			return [said(who, "get setting host=%s %s" % (key["b"], NAME)).split()[-1] for who in WHO if who in started]

		def comes(who):
			code = does("a", "add invite delegable").split()[1]
			until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
			until("%s never joined" % who, lambda: me(who, 2) == me("a", 2))

		def rounds(who, n):
			seen = started[who].log().count("a round's end, ")
			until("%s had no rounds" % who, lambda: started[who].log().count("a round's end, ") >= seen + n)

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "name-" + who
			os.mkdir(dirs[who])
			if who != "c":
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			key[who] = me(who)

		try:
			up("a")
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			up("b")
			does("b", "set setting host %s first" % NAME)
			comes("b")
			until("B took no address", lambda: said("b", "set setting host net/address 127.0.0.1 " + port["b"]) == "ok")
			until(lambda: "A never had B's first name: %r" % names(), lambda: names()[0] == "first")
			time.sleep(1.1)
			does("b", "set setting host %s second" % NAME)
			until(lambda: "B's second name did not hold: %r" % names(), lambda: names() == ["second"] * 2)
			does("a", "add root " + key["b"])
			until("B never knew it was in charge", lambda: key["b"] in said("b", "list root"))
			up("c")
			comes("c")
			until("C never had B's name", lambda: names()[2] in ("first", "second"))
			for who in WHO:
				rounds(who, 3)
			if names() != ["second"] * 3:
				raise failed("a: put in charge, B goes by %r at A, B and C" % names())
			print("livecheck: a: a host put in charge goes by the name it took last")

			does("a", "remove root " + key["b"])
			until("B never knew it was out of charge", lambda: key["b"] not in said("b", "list root"))
			time.sleep(1.1)
			does("b", "set setting host %s third" % NAME)
			until(lambda: "b: out of charge and named again, B goes by %r at A, B and C" % names(),
			      lambda: names() == ["third"] * 3)
			print("livecheck: b: and by the one it takes after it is out of charge")

			def rows(who):
				"""The setting rows of B's own that `who` holds."""
				out = {}
				for n in os.listdir(dirs[who]):
					if n.startswith("38-"):
						with open(os.path.join(dirs[who], n), "rb") as f:
							at = f.read()
						if bytes.fromhex(key["b"]) in at and at[:1] in (b"\x80", b"\x81", b"\x82"):
							out[n] = at[9:]
				return out

			until(lambda: "c: rows of B's settings differ: %r" % [sorted(k[:11] for k in rows(w)) for w in WHO],
			      lambda: rows("a") == rows("b") == rows("c"))
			print("livecheck: c: and each holds the same of it")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
