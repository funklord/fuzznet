#!/usr/bin/env python3
"""A note whose text comes after its record is looked at again: `make livecheck`, sec 2340.

    python3 tool/live_text_late.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N and L are one person's two devices. A note's record comes first, in a round, and its text
after, which is all that says when an event's alarm is and what stands on a list.

    a  an event made at N is known at L by its alarm too, nothing else having been written
       there, and L says the alarm as it comes
    b  a list changed on both while neither could hear the other is made one

Against a daemon from before this, L never says the alarm, and says that there is none.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0
WHO = ("n", "l")
TOP = "0" * 64


def main(argv):
	if len(argv) != 2:
		print("usage: live_text_late.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	base = free_slot(43400, 2, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzt.", dir="/tmp") as sock_dir:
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

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.2)

		def start(who, again=""):
			os.environ["FZN_MACHINE_ID"] = "late-" + who
			started[who] = daemon(run, who + again, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def event_in(who, seconds, name):
			"""An event whose alarm is `seconds` off."""
			when = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() + seconds))
			ics = os.path.join(scratch, name + ".ics")
			with open(ics, "w") as f:
				f.write("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20300101T120000Z\r\n"
				        "SUMMARY:%s\r\nBEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:%s\r\n"
				        "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n" % (name, when))
			does(who, "add import %s %s" % (TOP, ics))

		def items(who, note):
			return said(who, "get note %s items" % note)

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["n"], "--new-root"], None)
			for who in WHO:
				start(who)
			does("n", "set setting host net/address 127.0.0.1 " + port["n"])
			code = does("n", "add invite delegable").split()[1]
			until("L's asking was not taken", lambda: said("l", "add join " + code).startswith("ok"))
			until("L never joined", lambda: said("l", "get identity").split()[2] == said("n", "get identity").split()[2])
			until("L took no address", lambda: said("l", "set setting host net/address 127.0.0.1 " + port["l"]) == "ok")
			bread = does("n", "add list top food").split()[1]
			for word in ("milk", "eggs", "bread"):
				does("n", "add item %s %s" % (bread, word))
			until("L never had the list", lambda: "bread" in items("l", bread))
			# QUIET: what joining wrote is behind them.
			time.sleep(8.0)

			sub = subscriber(socks["l"], "s")
			event_in("n", 30, "dentist")
			event = does("n", "get alarm").split()
			until(lambda: "a: N's event rings at %s, and L says %r" % (event, said("l", "get alarm")),
			      lambda: said("l", "get alarm").split() == event, 20.0)
			rung = [x for x in sub.lines_within(40.0) if x.startswith("event alarm")]
			if rung != ["event alarm " + event[2]] and rung != ["event alarm " + event[1]]:
				raise failed("a: L said of N's event %r, whose alarm is %s" % (rung, event))
			print("livecheck: a: an event made on one device rings on the other, its text having come after it", flush=True)

			started.pop("l").stop()
			does("n", "set note %s item 0 check" % bread)
			started.pop("n").stop()
			start("l", "-apart")
			does("l", "set note %s item 2 check" % bread)
			start("n", "-again")
			want = None
			for who in WHO:
				until(lambda: "b: at %s the list is %r, and the note %r" % (who, items(who, bread), said(who, "get note " + bread)),
				      lambda: "1,milk" in items(who, bread) and "1,bread" in items(who, bread))
				want = want or items(who, bread)
				if items(who, bread) != want:
					raise failed("b: the two have not one list: %r, %r" % (want, items(who, bread)))
			print("livecheck: b: a list changed on two devices apart is one again on both", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a note whose text comes after its record is looked at again")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
