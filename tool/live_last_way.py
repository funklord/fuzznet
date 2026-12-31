#!/usr/bin/env python3
"""A device met again where it was last heard: `make livecheck`, sec 2218.

A new person's phone and tablet over loopback, each a machine of its own, their
rounds a minute apart as they are. The tablet joined by the phone's code and was
never asked for an address, so nothing but its hello says where it is.

    a  the phone, started again, asks the tablet at once where it was last heard:
       a line written on it is on the tablet within 10 s, and it says so in its log
    b  the phone's backup restored on another, at another port, the first one
       stopped: a line written there is on the tablet within 30 s, with nothing
       typed, and `list sibling` there says where the tablet is
    c  the tablet's address set there by hand to where it is not, and that phone
       restored on a third: asked there it does not answer, and is asked in turn
       where it was last heard, a line on it within 200 s
    d  the tablet taken out of the estate: where it was heard is forgotten

Against a daemon that keeps no way, a's phone does not ask before the tablet's own
round, and in b neither meets the other.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_identity import restored  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("phone", "tablet", "new", "third")
CAROL = "ab" * 32


def main(argv):
	if len(argv) != 2:
		print("usage: live_last_way.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(54200, 4, 60, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			try:
				return ask(socks[who], line).strip()
			except OSError:
				return ""

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within):
			began = time.monotonic()
			while not test():
				if time.monotonic() - began > within:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.1)
			return time.monotonic() - began

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "last-way-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def writes(who, word):
			line = "add message %s out %s %s" % (CAROL, os.urandom(16).hex(), word)
			# A PHONE RESTORED writes nothing until it has heard from another of its own.
			until("%s would not take %r: %r" % (who, word, said(who, "status")[:80]),
			      lambda: said(who, line).startswith("ok"), 150.0)

		def reaches(word, what, within):
			return until("%s: the tablet has not %r" % (what, word),
			             lambda: word in said("tablet", "list message " + CAROL), within)

		def tablet_at(who):
			"""Where `who` says the tablet is, "-" for nowhere known."""
			rows = [w.split(",") for w in said(who, "list sibling").split() if w.startswith(tablet)]
			return rows[0][1] if rows else None

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			command(run, ["--fuzznet-dir=" + dirs["phone"], "--new-root"], None)
			up("phone")
			does("phone", "set setting host net/address 127.0.0.1 " + port["phone"])
			up("tablet")
			tablet = said("tablet", "get identity").split()[1]
			phone = said("phone", "get identity").split()[1]
			person = said("phone", "get identity").split()[2]
			code = does("phone", "add invite here").split()[1]
			does("tablet", "add join " + code)
			until("the tablet never joined", lambda: said("tablet", "get identity").split()[2:3] == [person], 60.0)
			does("phone", "add contact carol " + CAROL)
			writes("phone", "first-line")
			reaches("first-line", "setup", 90.0)
			kept = re.compile(r"was last heard at 127\.0\.0\.1 port %s, by its" % port["tablet"])
			started["phone"].wait_for(kept, "the phone keeping where the tablet was heard", within=60.0)

			started["phone"].stop()
			up("phone")
			writes("phone", "after-a-start")
			took = reaches("after-a-start", "a", 10.0)
			started["phone"].wait_for(re.compile(r"%s is asked where it was last heard" % tablet[:8]),
			                          "a: the phone asking the tablet where it was last heard", within=5.0)
			print("livecheck: a: started again, the phone's line was on the tablet in %.1f s" % took)

			backup = os.path.join(scratch, "phone.fzb")
			does("phone", "put backup-file %s correct%%20horse" % backup)
			started["phone"].stop()
			up("new")
			restored(socks["new"], backup, phone, "b")
			began = time.monotonic()
			writes("new", "from-the-new-phone")
			reaches("from-the-new-phone", "b", 30.0)
			took = time.monotonic() - began
			if took > 40.0:
				raise failed("b: the new phone's line took %.0f s" % took)
			if tablet_at("new") != "127.0.0.1:" + port["tablet"]:
				raise failed("b: the new phone says the tablet is at %r" % tablet_at("new"))
			print("livecheck: b: restored on another, its line was on the tablet in %.1f s, nothing typed" % took)

			does("new", "set setting host=%s net/address 127.0.0.1 9" % tablet)
			os.remove(backup)
			does("new", "put backup-file %s correct%%20horse" % backup)
			started["new"].stop()
			up("third")
			restored(socks["third"], backup, phone, "c")
			began = time.monotonic()
			writes("third", "past-a-wrong-address")
			reaches("past-a-wrong-address", "c", 60.0)
			took = time.monotonic() - began
			started["third"].wait_for(re.compile(r"%s is asked where it was last heard" % tablet[:8]),
			                          "c: the third asking the tablet where it was last heard", within=5.0)
			print("livecheck: c: past a wrong address, its line was on the tablet in %.1f s" % took)

			does("third", "revoke peer " + tablet)
			started["third"].wait_for(re.compile(r"%s is of this estate no more: where it was last heard is forgotten" % tablet[:8]),
			                        "d: the third phone forgetting where the tablet was", within=100.0)
			print("livecheck: d: taken out, where it was heard is forgotten")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a device met again where it was last heard: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
