#!/usr/bin/env python3
"""A device joins two that are over sixty days old, and knows both: `make livecheck`, sec 2340.

    python3 tool/live_join_late.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

A and B are one person's two devices, begun 62 days ago by their clocks, and each said its key
in its stream that day, which the journal's window of 60 days has let go of since. C joins now.

    a  C lists A and B, and is paired to each
    b  with A off, what B says of itself comes to C, and what C does to B

Against a daemon from before this, C lists neither, and hears nothing of B but by A.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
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

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("a", "b", "c")
LONG_AGO = "@" + time.strftime("%Y-%m-%d", time.gmtime(time.time() - 62 * 86400)) + " 12:00:00"


def main(argv):
	if len(argv) != 2:
		print("usage: live_join_late.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	base = free_slot(44640, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzo.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def start(who, fake=None):
			os.environ["FZN_MACHINE_ID"] = "late-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], fake=fake, extra=["--udp-port=" + port[who]])

		def same_estate(who):
			return said(who, "get identity").split()[2] == said("a", "get identity").split()[2]

		def joins(who):
			code = does("a", "add invite delegable").split()[1]
			until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 30.0)
			until("%s never joined" % who, lambda: same_estate(who))

		def address(who):
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)

		def paired(who):
			"""The devices WHO lists and is paired to."""
			return {w.split(",")[0] for w in does(who, "list sibling").split()[3:] if w.split(",")[2] == "paired"}

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			for who in "ab":
				start(who, fake=LONG_AGO)
				if who == "b":
					joins(who)
				address(who)
			key = {who: does(who, "get identity").split()[1] for who in "ab"}
			until("fixture: A and B never paired", lambda: paired("a") == {key["b"]} and paired("b") == {key["a"]})
			for who in "ab":
				started[who].stop()
			for who in "ab":
				start(who)
			for who in "ab":
				until("fixture: %s cut nothing older than the window" % who,
				      lambda: "record(s) older than the window cut" in started[who].log())
			start("c")
			joins("c")
			address("c")
			key["c"] = does("c", "get identity").split()[1]
			until(lambda: "a: C lists %s" % said("c", "list sibling"), lambda: paired("c") == {key["a"], key["b"]}, 60.0)
			print("livecheck: a: a device that joins is paired to both of over sixty days ago", flush=True)

			started["a"].stop()
			does("b", "set setting host late/word fromb")
			does("c", "set setting host late/word fromc")
			for there, of, word in (("c", "b", "fromb"), ("b", "c", "fromc")):
				until("b: with A off, what %s said never came to %s" % (of.upper(), there.upper()),
				      lambda: word in said(there, "get setting host=%s late/word" % key[of]), 60.0)
			print("livecheck: b: with the first device off, the other two tell each other", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a device that joins two of long standing knows both")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
