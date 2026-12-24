#!/usr/bin/env python3
"""A note's alarm across a clock set back and set forward (fuzzypickles, 2026-12-24).

    python3 tool/live_alarm_clock.py PATH_TO_FUZZNETD

One host under libfaketime, its clock read from a file this script rewrites, so it can be set
while the host runs. Its monotonic clock is left alone, as a real one is.

    a  an alarm four seconds off is said, the clock as it is
    b  the clock set back an hour: an alarm a few seconds off by the new clock is said, where
       before every alarm waited for the clock to catch up, silent
    c  the clock set forward an hour: an alarm that fell inside the hour passed over is not
       said, one a few seconds off is, and the step is in the log
    d  an offer to be found for ten minutes, the clock set back an hour: ten minutes left

Skipped, exit 0, where libfaketime is not installed. Every wait ends: 150 s for the whole.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_events import subscriber  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 150.0
LIBFAKETIME = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"


def main(argv):
	if len(argv) != 2:
		print("usage: live_alarm_clock.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not os.path.exists(LIBFAKETIME):
		print("livecheck: live_alarm_clock: no libfaketime here (skipped)")
		return 0

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "n")
		sock = os.path.join(sock_dir, "n")
		clock = os.path.join(scratch, "clock")
		os.mkdir(store)
		offset = [0]

		def set_clock(seconds):
			"""The host's clock this many seconds off the real one."""
			offset[0] = seconds
			with open(clock + ".new", "w") as f:
				f.write("%+ds\n" % seconds)
			os.replace(clock + ".new", clock)

		def alarm_in(seconds, name):
			"""An event whose alarm is `seconds` off by the host's clock; its note's id."""
			when = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() + offset[0] + seconds))
			ics = os.path.join(scratch, name + ".ics")
			with open(ics, "w") as f:
				f.write("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20300101T120000Z\r\n"
				        "SUMMARY:%s\r\nBEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:%s\r\n"
				        "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n" % (name, when))
			reply = ask(sock, "add import %s %s" % ("0" * 64, ics))
			if not reply.startswith("ok 1 "):
				raise failed("%s: the calendar imported answered %r" % (name, reply))
			return reply

		def said(sub, seconds):
			return [line for line in sub.lines_within(seconds) if line.startswith("event alarm")]

		set_clock(0)
		saved = {k: os.environ.get(k) for k in ("LD_PRELOAD", "FAKETIME_TIMESTAMP_FILE", "FAKETIME_NO_CACHE",
		                                         "FAKETIME_DONT_FAKE_MONOTONIC")}
		d = None
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			os.environ.update(LD_PRELOAD=LIBFAKETIME, FAKETIME_TIMESTAMP_FILE=clock, FAKETIME_NO_CACHE="1",
			                  FAKETIME_DONT_FAKE_MONOTONIC="1")
			d = daemon(run, "n", store, sock)
			for k, v in saved.items():
				if v is None:
					os.environ.pop(k, None)
				else:
					os.environ[k] = v
			sub = subscriber(sock, "s")
			if sub.first != "ok events":
				raise failed("a: `get events` answered %r" % sub.first)

			alarm_in(4, "a-soon")
			got = said(sub, 12.0)
			if len(got) != 1:
				raise failed("a: an alarm four seconds off was not said once: %r" % got)
			a_id = got[0].split()[2]
			print("livecheck: a: an alarm was said as it came")

			set_clock(-3600)
			time.sleep(2.0)
			alarm_in(5, "b-after-back")
			got = said(sub, 15.0)
			if len(got) != 1:
				raise failed("b: the clock set back an hour, an alarm five seconds off was said %r" % got)
			if "set back" not in d.log():
				raise failed("b: the step back is not in the log")
			print("livecheck: b: the clock set back an hour, an alarm by the new clock was said")

			# THE SOONEST ALARM, just imported half an hour on: its note's id.
			alarm_in(1800, "c-passed-over")
			passed = ask(sock, "get alarm").split()
			if len(passed) != 4 or passed[0] != "ok":
				raise failed("c: get alarm answered %r" % passed)
			set_clock(0)
			time.sleep(2.0)
			alarm_in(5, "c-after-forward")
			got = [line.split()[2] for line in said(sub, 15.0)]
			# A'S ALARM MAY COME AGAIN: the clock set back made its instant a future one, and it
			# fell within the last minute of the hour passed over -- a step back starts the count
			# from the new now, as was asked.
			new = [i for i in got if i != a_id]
			if passed[2] in got or len(new) != 1:
				raise failed("c: the clock set forward an hour, the alarms said were %r; the log says %r" % (
				             got, [line[-140:] for line in d.log().splitlines() if "notes/alarm" in line or "clock was set" in line]))
			if "set forward" not in d.log():
				raise failed("c: the step forward is not in the log")
			print("livecheck: c: the clock set forward an hour, the alarm it passed over was not said, "
			      "the one after it was")
			# d: HOW LONG A HOST LETS ITSELF BE FOUND, by the monotonic clock (fuzzypickles,
			# 2026-12-24): set back an hour, one offered for ten minutes was found for seventy.
			ask(sock, "set setting host net/address 127.0.0.1 1")
			got = ask(sock, "add offer 600")
			if not got.startswith("ok "):
				raise failed("d: add offer answered %r" % got)
			set_clock(-3600)
			time.sleep(2.0)
			left = ask(sock, "get offer").split()
			if len(left) != 3 or left[:2] != ["ok", "open"] or not 0 < int(left[2]) <= 600:
				raise failed("d: the clock set back an hour, the offer of ten minutes has %r left" % left)
			ask(sock, "remove offer")
			print("livecheck: d: the clock set back an hour, an offer of ten minutes kept its ten minutes")
			sub.close()
			print("livecheck: a note's alarm across a clock step: passed")
			return 0
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for k, v in saved.items():
				if v is None:
					os.environ.pop(k, None)
				else:
					os.environ[k] = v
			if d is not None:
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
